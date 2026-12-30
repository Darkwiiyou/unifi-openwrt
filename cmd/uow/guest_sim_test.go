// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
	"github.com/antoniocosta/unifi-openwrt/internal/unifiapi"
)

// simAP is an AP with two radios on a clock of its own. UCI, netifd's report
// and the air differ while a radio restarts. The SSID of a guest WLAN starts
// with G, that of an ordinary one with O. One with F is what the controller
// says now, on the radios where it is.
type simAP struct {
	t      int // seconds
	rnd    *rand.Rand
	slow   bool // radios can take a minute to restart, or to get on the air
	uci    []simSection
	radios map[string]*simRadio
	table  bool // the guest rules are loaded, for ifs
	ifs    []string
	marker string
	rules  string // the ruleset that is loaded next
	loaded string
	sched  []string // sections with a schedule
	wlans  []simWLAN
	n      int

	broken, sick, stuck bool            // nft loads fail, the radios stay down after an apply, the apply reports an error
	blind               bool            // the interfaces cannot be read
	noBridge            bool            // no kmod-nft-bridge
	noRadios            bool            // netifd lists no radio, whatever is on the air
	noPlan              bool            // the same after a reload, only for a plan
	planWait, planAt    int             // the plan's retry
	weak                bool            // rules were loaded that do not block the LAN
	grants              string          // the last ones set
	guest               map[string]bool // SSIDs with F
	backup              []simSection
	reloads, reads      int
	open, covered       int // seconds with a guest WLAN on the air without rules, or an ordinary one with them
	applyTime           int
	rollbackTime        int
	rolledBack          int   // when the last rollback was done
	late                []int // for the next restart: down, named, up

	// survive: Stations stay associated while a radio restarts, and the kernel
	// renames the interfaces after netifd reports the new names. air has the
	// kernel's names.
	survive   bool
	syncing   bool            // syncAP runs
	clearings int             // times the learned sets were emptied
	kickedAt  map[string]int  // the clearing that a guest WLAN was last disconnected for
	unbound   map[string]bool // guest WLANs with stations that lost their bindings
	kicks     []string        // interface and SSID
	bad       []string        // disconnects that should not be

	log  bytes.Buffer
	run  *guestRuntime
	path string
}

var simSchedule = regexp.MustCompile(`(unifi_\w+) off - 0 0`)

type simSection struct {
	name, kind string
	opt        map[string]string
}
type simBSS struct{ sec, name, ssid string }
type simRadio struct {
	air, names []simBSS // on the air, as netifd has them
	at         []int    // when a restart takes the old ones down, names the new ones, has them on the air
}
type simWLAN struct {
	ssid      string
	slot      int
	on, sched bool
	radios    [2]bool
}

func (s *simAP) find(name string) *simSection {
	i := slices.IndexFunc(s.uci, func(x simSection) bool { return x.name == name })
	if i < 0 {
		return nil
	}
	return &s.uci[i]
}

func (s *simAP) show() (uci, ids string) {
	for _, x := range s.uci {
		uci += "wireless." + x.name + "=" + x.kind + "\n"
		if x.kind == "wifi-iface" {
			ids += x.name + "\n"
		}
		for k, v := range x.opt {
			uci += fmt.Sprintf("wireless.%s.%s='%s'\n", x.name, k, v)
		}
	}
	return uci, ids
}

// bsses are the interfaces that UCI asks for, named as OpenWrt does it.
func (s *simAP) bsses(dev string) (out []simBSS) {
	for _, x := range s.uci {
		if x.kind == "wifi-iface" && s.find(dev).opt["disabled"] != "1" && x.opt["device"] == dev && x.opt["disabled"] != "1" {
			out = append(out, simBSS{x.name, fmt.Sprintf("phy%s-ap%d", dev[5:], len(out)), x.opt["ssid"]})
		}
	}
	return out
}

func (s *simAP) reload(all bool) {
	s.reloads++
	for _, dev := range []string{"radio0", "radio1"} {
		r := s.radios[dev]
		if !all && r.at == nil && slices.Equal(s.bsses(dev), r.air) {
			continue
		}
		down := s.t + s.rnd.Intn(4)
		if s.slow && s.rnd.Intn(3) == 0 {
			down += 35 + s.rnd.Intn(20)
		}
		named := down + 1 + s.rnd.Intn(5)
		up := named + s.rnd.Intn(2)
		if s.survive {
			up = named + s.rnd.Intn(int(guestCalm/time.Second))
		}
		if s.slow && s.rnd.Intn(2) == 0 {
			up = named + 62 // radar check
		}
		r.at = []int{down, named, up}
		if s.late != nil {
			r.at = []int{s.t + s.late[0], s.t + s.late[1], s.t + s.late[2]}
		}
	}
}

func (s *simAP) step() {
	s.t++
	for dev, r := range s.radios {
		if r.at == nil || s.t < r.at[0] {
			continue
		}
		r.names = s.bsses(dev)
		if !s.survive {
			for _, b := range r.air {
				delete(s.unbound, dev+" "+b.ssid)
			}
			r.air = nil
		}
		if s.t < r.at[1] {
			for i := range r.names {
				r.names[i].name = ""
			}
		}
		if s.t >= r.at[2] {
			for _, b := range r.air {
				if !slices.ContainsFunc(r.names, func(n simBSS) bool { return n.ssid == b.ssid }) {
					delete(s.unbound, dev+" "+b.ssid)
				}
			}
			r.air, r.at = r.names, nil
		}
	}
	w := s.wrong()
	if slices.ContainsFunc(w, func(w string) bool { return w[0] == 'G' }) {
		s.open++
	}
	if slices.ContainsFunc(w, func(w string) bool { return w[0] == 'O' }) {
		s.covered++
	}
}

// guestSSID returns the kind of a WLAN. known is false for one with F where
// the controller does not have it.
func (s *simAP) guestSSID(ssid, dev string) (guest, known bool) {
	if ssid[0] != 'F' {
		return ssid[0] == 'G', true
	}
	return s.guest[ssid], slices.ContainsFunc(s.wlans, func(w simWLAN) bool { return w.ssid == ssid && w.radios[dev[5]-'0'] })
}

// cleared: The learned sets are empty now. Every guest that is associated
// needs a new lease.
func (s *simAP) cleared() {
	s.clearings++
	for dev, r := range s.radios {
		for _, b := range r.air {
			if guest, known := s.guestSSID(b.ssid, dev); guest && known {
				s.unbound[dev+" "+b.ssid] = true
			}
		}
	}
}

var simKick = regexp.MustCompile(`hostapd\.([\w.-]+) (get_clients|del_client)`)

// hostapd answers the two scripts of KickGuests. Its objects have the
// kernel's names. Each interface has one station.
func (s *simAP) hostapd(cmd string) string {
	m := simKick.FindStringSubmatch(cmd)
	for dev, r := range s.radios {
		for _, b := range r.air {
			if b.name != m[1] {
				continue
			}
			if m[2] == "get_clients" {
				return `{"ssid":"` + b.ssid + `"}` + "\n=== clients\n" + `{"clients":{"02:00:00:00:00:0a":{}}}`
			}
			key := dev + " " + b.ssid
			if guest, known := s.guestSSID(b.ssid, dev); s.syncing || known && !guest || s.kickedAt[key] == s.clearings {
				s.bad = append(s.bad, fmt.Sprintf("%s on %s at %d: during an apply %v, guest %v, clearing %d", b.ssid, b.name, s.t, s.syncing, guest, s.clearings))
			}
			s.kickedAt[key] = s.clearings
			s.kicks = append(s.kicks, b.name+" "+b.ssid)
			delete(s.unbound, key)
			return "1\n"
		}
	}
	return "none\n"
}

// wrong lists the interfaces on the air that break a rule: A guest WLAN
// without the guest rules, or an ordinary one with them.
func (s *simAP) wrong() (out []string) {
	for dev, r := range s.radios {
		for _, b := range r.air {
			guest, known := s.guestSSID(b.ssid, dev)
			if covered := s.table && slices.Contains(s.ifs, b.name); known && covered != guest {
				out = append(out, map[bool]string{true: "G", false: "O"}[guest]+": "+b.ssid+" on "+b.name)
			}
		}
	}
	return out
}

func (s *simAP) status() string {
	if s.noRadios {
		return "{}"
	}
	m := map[string]any{}
	for dev, r := range s.radios {
		ifs := []any{}
		for _, b := range r.names {
			ifs = append(ifs, map[string]any{"section": b.sec, "ifname": b.name, "config": map[string]any{"mode": "ap", "ssid": b.ssid}})
		}
		m[dev] = map[string]any{"up": !s.sick, "disabled": s.find(dev).opt["disabled"] == "1", "config": map[string]any{"band": s.find(dev).opt["band"]}, "interfaces": ifs}
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// quoted returns the strings in double quotes.
func quoted(s string) (out []string) {
	for i, p := range strings.Split(s, `"`) {
		if i%2 == 1 {
			out = append(out, p)
		}
	}
	return out
}

// stations returns the station dump: One guest, on G1.
func (s *simAP) stations() string {
	out := "00000000-0000-4000-8000-000000000001\n192.0.2.3 0x1 0x2 02:00:00:00:00:0a * br-lan\n"
	for _, r := range s.radios {
		for _, b := range r.air {
			clients, dump := "", ""
			if b.ssid == "G1" {
				clients = `"02:00:00:00:00:0a":{"assoc":true,"authorized":true}`
				dump = "Station 02:00:00:00:00:0a (on " + b.name + ")\n\tassociated at [boottime]: 123.001s\n"
			}
			out += "\nBSS " + b.name + "\n{\"clients\":{" + clients + "}}\nIW\n" + dump
		}
	}
	return out
}

func (s *simAP) command(cmd string, in []byte) ([]byte, error) {
	uci, ids := s.show()
	stdin := string(in)
	if strings.Contains(stdin, "flush set bridge unifi_guest guest_leases") {
		s.cleared()
	}
	switch {
	case strings.HasPrefix(cmd, "t=$(nft list tables bridge)"):
		if s.broken {
			return nil, errors.New("nft: busy")
		}
		if !s.table {
			return nil, nil
		}
		return []byte("table\n" + strings.Join(s.ifs, "\n") + "\n"), nil
	case strings.Contains(cmd, "random/boot_id"):
		return []byte(s.stations()), nil
	case strings.HasPrefix(stdin, "flush set bridge unifi_guest authorized"):
		s.grants = stdin
	case simKick.MatchString(cmd) && !strings.Contains(cmd, "for o"):
		return []byte(s.hostapd(cmd)), nil
	case s.blind && (strings.Contains(cmd, "=== ids") || strings.Contains(cmd, "=== devphy")):
		return nil, errors.New("ubus: not found")
	case strings.Contains(cmd, "=== ids"):
		s.reads++
		return []byte(uci + "=== ids\n" + ids + "=== status\n" + s.status()), nil
	case strings.HasPrefix(cmd, "uci show wireless"):
		return []byte(uci), nil
	case strings.Contains(cmd, "=== devphy"):
		if s.noPlan && s.reloads > 0 {
			return []byte("=== board\n{}\n=== wstatus\n{}\n"), nil
		}
		return []byte("=== board\n{}\n=== wstatus\n" + s.status() + "\n=== devphy\nradio0 phy0\nradio1 phy1\n"), nil
	case strings.Contains(cmd, `echo "=== hostapd"`):
		return []byte(s.status()), nil
	case strings.Contains(cmd, "brforward"):
		out := "ip 192.0.2.2\nnet 192.0.2.2/24\nmac 02:00:00:00:00:02\ngateway 192.0.2.1 02:00:00:00:00:01\nport lan1 0x0003\n020000000001 3 0 12 0\n"
		if s.table {
			out += "marker " + s.marker + "\ncovered " + strings.Join(s.ifs, "\ncovered ") + "\n"
		}
		for _, r := range s.radios {
			for _, b := range r.air {
				out += "live " + b.name + "\n"
			}
		}
		return []byte(out), nil
	case strings.Contains(cmd, "cat > /var/run/unifi-openwrt/guest.nft"):
		s.rules = stdin
	case strings.Contains(cmd, "nft_meta_bridge"):
		return []byte(map[bool]string{false: "yes\n"}[s.noBridge]), nil
	case strings.Contains(cmd, "nft -f /var/run"):
		if s.broken {
			return nil, errors.New("nft: busy")
		}
		s.loaded = s.rules
		if strings.Contains(s.rules, "\ndelete table ") {
			s.cleared()
		}
		_, l, _ := strings.Cut(s.rules, "set guest_ifs {")
		l, _, _ = strings.Cut(l, "\n")
		_, m, _ := strings.Cut(s.rules, "chain guest_policy_") // the closed rules have none
		m, _, _ = strings.Cut(m, " ")
		s.table, s.ifs, s.marker = true, quoted(l), "guest_policy_"+m
		s.weak = s.weak || m != "" && !strings.Contains(s.rules, "192.168.0.0/16")
	case cmd == "nft -f -" && strings.Contains(stdin, "guest_ifs"):
		if !s.table || s.broken {
			return nil, errors.New("no table")
		}
		s.ifs = quoted(stdin)
	case strings.Contains(cmd, "nft delete table bridge unifi_guest"):
		s.table, s.ifs = false, nil
	case strings.Contains(cmd, "schedule.sh.new"):
		s.sched = nil
		for _, m := range simSchedule.FindAllStringSubmatch(cmd, -1) {
			s.sched = append(s.sched, m[1])
		}
	case strings.Contains(cmd, "uci batch"):
		s.backup = nil
		for _, x := range s.uci {
			s.backup = append(s.backup, simSection{x.name, x.kind, maps.Clone(x.opt)})
		}
		for l := range strings.SplitSeq(stdin, "\n") {
			key, val, set := strings.Cut(strings.TrimPrefix(l, "set wireless."), "=")
			sec, opt, isOpt := strings.Cut(strings.TrimPrefix(key, "delete wireless."), ".")
			switch x := s.find(sec); {
			case set && !isOpt && x == nil:
				s.uci = append(s.uci, simSection{sec, strings.Trim(val, "'"), map[string]string{}})
			case set && isOpt && x != nil:
				x.opt[opt] = strings.Trim(val, "'")
			case isOpt && x != nil:
				delete(x.opt, opt)
			case x != nil && strings.HasPrefix(l, "delete "):
				s.uci = slices.DeleteFunc(s.uci, func(x simSection) bool { return x.name == sec })
			}
		}
		sleep(time.Duration(s.applyTime) * time.Second)
		s.reload(false)
		if s.stuck {
			return nil, errors.New("timeout")
		}
		return []byte("applied\n"), nil
	case strings.Contains(cmd, "for p in wireless system network"):
		s.uci, s.sick = s.backup, false
		s.reload(true)
		sleep(time.Duration(s.rollbackTime) * time.Second)
		s.rolledBack = s.t
	}
	return nil, nil
}

func (s *simAP) config() string {
	out := "radio.1.phyname=wifi0\nradio.1.ieee_mode=11nght20\nradio.2.phyname=wifi1\nradio.2.ieee_mode=11naht20\n"
	for _, w := range s.wlans {
		for r, on := range w.radios {
			if !on {
				continue
			}
			n, status := w.slot*2+r+1, "enabled"
			if !w.on {
				status = "disabled"
			}
			guest, _ := s.guestSSID(w.ssid, "radio0")
			out += fmt.Sprintf("wireless.%[1]d.ssid=%[2]s\nwireless.%[1]d.parent=wifi%[3]d\nwireless.%[1]d.devname=ath%[1]d\nwireless.%[1]d.security=none\nwireless.%[1]d.status=%[4]s\naaa.%[1]d.devname=ath%[1]d\naaa.%[1]d.wpa=0\naaa.%[1]d.is_guest=%[5]v\n", n, w.ssid, r, status, guest)
			if w.sched {
				out += fmt.Sprintf("wireless.%d.schedule_enabled=enabled\n", n)
			}
		}
	}
	return out
}

// change alters one WLAN of the controller.
func (s *simAP) change() string {
	s.n++
	ssid := fmt.Sprintf("%c%d", "GGOOF"[s.rnd.Intn(5)], s.n)
	s.guest[ssid] = s.rnd.Intn(2) == 0
	if len(s.wlans) == 0 || s.rnd.Intn(4) == 0 && len(s.wlans) < 4 {
		slot := 0
		for slices.ContainsFunc(s.wlans, func(w simWLAN) bool { return w.slot == slot }) {
			slot++
		}
		s.wlans = append(s.wlans, simWLAN{ssid, slot, true, s.rnd.Intn(4) == 0, [2]bool{true, s.rnd.Intn(2) == 0}})
		return "add " + ssid
	}
	i := s.rnd.Intn(len(s.wlans))
	w := &s.wlans[i]
	old := w.ssid
	switch s.rnd.Intn(5) {
	case 0:
		s.wlans = slices.Delete(s.wlans, i, i+1)
		return "remove " + old
	case 1:
		w.ssid = ssid // the same section, of either kind
		return "rename " + old + " " + ssid
	case 2:
		w.on = !w.on
		return fmt.Sprintf("%s on=%v", old, w.on)
	case 3:
		s.guest[old] = !s.guest[old]
		return fmt.Sprintf("%s guest=%v", old, s.guest[old])
	}
	w.radios[1] = !w.radios[1]
	return fmt.Sprintf("%s radio1=%v", old, w.radios[1])
}

func newSim(t *testing.T, seed int64) *simAP {
	s := &simAP{rnd: rand.New(rand.NewSource(seed)), guest: map[string]bool{}, kickedAt: map[string]int{}, unbound: map[string]bool{}, radios: map[string]*simRadio{"radio0": {}, "radio1": {}}}
	s.uci = []simSection{{"radio0", "wifi-device", map[string]string{"band": "2g"}}, {"radio1", "wifi-device", map[string]string{"band": "5g"}}}
	acls := aclsSynced
	log.SetOutput(&s.log)
	t.Cleanup(func() { log.SetOutput(os.Stderr); now, sleep, aclsSynced = time.Now, time.Sleep, acls; resetWait() })
	now = func() time.Time { return time.Unix(1e9+int64(s.t), 0) }
	sleep = func(d time.Duration) {
		for range int(d / time.Second) {
			s.step()
		}
	}
	r, _ := newGuestRuntime(t, true)
	s.run = &guestRuntime{session: r.session}
	s.path = filepath.Join(r.session.StateDir, "system_cfg.txt")
	s.restart()
	return s
}

// restart starts the daemon again. It forgets the guests that it still had to
// disconnect.
func (s *simAP) restart() {
	clear(s.unbound)
	resetWait()
	s.run = &guestRuntime{ap: openwrt.NewFuncClient(s.command), session: s.run.session, apply: true}
}

func (s *simAP) sync() {
	s.syncing = true
	syncAP(openwrt.NewFuncClient(s.command), s.run, s.path, true, nil, unifiapi.Health{}, "", nil)
	s.syncing = false
	s.run.synced()
}

// send has the controller send these WLANs.
func (s *simAP) send(wlans ...simWLAN) {
	s.wlans = wlans
	os.WriteFile(s.path, []byte(s.config()), 0o600)
	s.sync()
}

// idle is the main loop.
func (s *simAP) idle(seconds int) {
	for i := range seconds {
		s.step()
		if i%2 == 0 {
			s.run.tick()
		}
		if i%10 == 0 && s.run.due() {
			s.sync()
		}
		if i%10 == 0 {
			s.retry()
		}
	}
}

// retry plans again after a read without radios, as the main loop does. That
// timer is on the real clock, so this one follows it here.
func (s *simAP) retry() {
	if enterpriseWait == 0 {
		s.planWait = 0
		return
	}
	if s.planWait == 0 {
		s.planWait = int(enterpriseWaitMin / time.Second)
		s.planAt = s.t + s.planWait
	}
	if s.t < s.planAt && !enterpriseNext.IsZero() {
		return
	}
	enterpriseNext = time.Time{}
	s.planWait = min(2*s.planWait, int(enterpriseWaitMax/time.Second))
	s.planAt = s.t + s.planWait
	if checkEnterprise(openwrt.NewFuncClient(s.command), s.path, s.run) {
		s.sync()
	}
}

func (s *simAP) onAir() (out []string) {
	for _, dev := range []string{"radio0", "radio1"} {
		for _, b := range s.radios[dev].air {
			out = append(out, b.ssid)
		}
	}
	return out
}

func simOn(ssid string, slot int) simWLAN {
	return simWLAN{ssid, slot, true, false, [2]bool{true, false}}
}

// Cases that random changes seldom meet. The guest WLANs on the air have the
// rules at any time, not only in the end.
func TestGuestNeverOpen(t *testing.T) {
	for name, run := range map[string]func(s *simAP) []string{
		"section deleted by hand": func(s *simAP) []string {
			s.send(simOn("O1", 0), simOn("G1", 1))
			s.idle(60)
			s.uci = slices.DeleteFunc(s.uci, func(x simSection) bool { return x.opt["ssid"] == "G1" })
			return []string{"O1", "G1"}
		},
		"last guest WLAN removed, rolled back": func(s *simAP) []string {
			s.send(simOn("G1", 0))
			s.sick = true
			s.send(simOn("O1", 1))
			return []string{"G1"}
		},
		"guest WLAN renamed, the apply fails": func(s *simAP) []string {
			s.send(simOn("O1", 0), simOn("G1", 1))
			s.stuck = true
			s.send(simOn("G2", 1))
			return []string{"O1", "G1"}
		},
		"radio switched on by hand": func(s *simAP) []string {
			s.find("radio0").opt["disabled"] = "1"
			s.send(simOn("G9", 3)) // on radio1, which is wifi0 now
			s.find("radio0").opt["disabled"] = "0"
			s.reload(true)
			s.idle(60)
			s.send(simOn("O1", 0), simOn("G1", 1))
			return []string{"O1", "G1"}
		},
		"old names for 45 s": func(s *simAP) []string {
			s.send(simOn("O1", 0), simOn("G1", 1), simOn("O2", 2))
			s.idle(60)
			s.late = []int{45, 46, 47}
			s.send(simOn("G1", 1), simOn("O2", 2))
			return []string{"G1", "O2"}
		},
		"slow apply, an ordinary WLAN gives up its name": func(s *simAP) []string {
			guest := simOn("G1", 0)
			s.send(guest, simOn("O1", 1))
			guest.on = false
			s.send(guest, simOn("O1", 1))
			s.idle(60)
			s.applyTime, s.late = 31, []int{3, 3, 3}
			s.send(simOn("G1", 0), simOn("O1", 1))
			return []string{"G1", "O1"}
		},
		"last guest WLAN gone, nft loads fail, rolled back": func(s *simAP) []string {
			guest := simOn("G1", 0)
			s.send(guest, simOn("O1", 1))
			s.idle(60)
			s.broken, s.sick, guest.on = true, true, false
			s.send(guest, simOn("O1", 1))
			return []string{"G1", "O1"}
		},
		"names move back with a rollback": func(s *simAP) []string {
			s.send(simOn("O1", 0), simOn("G1", 1), simOn("O2", 2))
			s.idle(60)
			s.sick, s.late = true, []int{3, 3, 3}
			s.send(simOn("G1", 1), simOn("O2", 2))
			return []string{"O1", "G1", "O2"}
		},
		"radio of the section changed by hand": func(s *simAP) []string {
			s.send(simOn("G1", 0))
			s.idle(60)
			s.find("unifi_radio0_1").opt["device"] = "radio1"
			return []string{"G1"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSim(t, 1)
			want := run(s)
			s.idle(1000)
			if got := s.onAir(); !slices.Equal(got, want) || s.wrong() != nil || s.open > 0 {
				t.Errorf("on the air %v, want %v. Wrong: %v. Without rules for %d s", got, want, s.wrong(), s.open)
			}
			if !strings.Contains(s.loaded, "192.168.0.0/16") {
				t.Errorf("the LAN is not restricted:\n%s", s.loaded)
			}
		})
	}
}

// An ordinary WLAN with a password gets the SSID of an open guest WLAN on the
// same radio, and the apply is rolled back. The controller's settings have both
// then, and the AP has the guest WLAN: It keeps its rules.
func TestGuestSameSSIDRolledBack(t *testing.T) {
	s := newSim(t, 1)
	s.wlans = []simWLAN{simOn("G1", 0)}
	open := strings.ReplaceAll(s.config(), "aaa.1.wpa=0\n", "")
	os.WriteFile(s.path, []byte(open), 0o600)
	s.sync()
	s.idle(60)
	s.sick = true
	os.WriteFile(s.path, []byte(open+"wireless.9.ssid=G1\nwireless.9.parent=wifi0\nwireless.9.devname=ath9\nwireless.9.status=enabled\n"+
		"aaa.9.devname=ath9\naaa.9.wpa=2\naaa.9.wpa.key.1.mgmt=WPA-PSK\naaa.9.wpa.psk=password-one\naaa.9.is_guest=false\n"), 0o600)
	s.sync()
	s.idle(600)
	if s.rolledBack == 0 || !slices.Equal(s.onAir(), []string{"G1"}) || s.find("unifi_radio0_1").opt["encryption"] != "none" {
		t.Fatalf("no rollback to the guest WLAN: On the air %v, %v", s.onAir(), s.uci)
	}
	if s.wrong() != nil || s.open > 0 || !slices.Equal(s.ifs, []string{"phy0-ap0"}) {
		t.Errorf("without rules for %d s, rules on %v", s.open, s.ifs)
	}
}

// netifd restarts and lists no radio for 10 minutes, while the guest WLAN stays
// on the air. Nothing happens to the rules, the bindings and the login.
func TestGuestNoRadios(t *testing.T) {
	t.Run("plain", func(t *testing.T) { testGuestNoRadios(t, false) })
	// UCI has a new section, so it promises the guest WLAN another name
	t.Run("changed by hand, no reload yet", func(t *testing.T) { testGuestNoRadios(t, true) })
}

func testGuestNoRadios(t *testing.T, byHand bool) {
	s := newSim(t, 1)
	s.wlans = []simWLAN{simOn("G1", 0), simOn("O1", 1)}
	cfg := s.config() + "redirector.status=enabled\nredirector.url=http://192.0.2.1/guest/\n"
	os.WriteFile(s.path, []byte(cfg), 0o600)
	s.run.session.S.SystemCfgN = 1
	s.sync()
	s.idle(60)
	const mac = "02:00:00:00:00:0a"
	x := &s.run.session.S
	x.Guests = map[string]int64{mac: time.Now().Unix() + 3600}
	runAction(nil, "guest-auth:"+mac, s.run)
	login := x.GuestBindings[mac]
	if login == "" || !strings.Contains(s.grants, mac) {
		t.Fatalf("no login: %q, %q", login, s.log.String())
	}
	if byHand {
		s.uci = slices.Insert(s.uci, 2, simSection{"hand", "wifi-iface", map[string]string{"device": "radio0", "mode": "ap", "ssid": "hand"}})
		s.idle(60)
	}
	s.kicks, s.open = nil, 0
	rules, ifs, clearings, reloads := s.loaded, slices.Clone(s.ifs), s.clearings, s.reloads
	same := func(when string) {
		t.Helper()
		if !s.table || s.loaded != rules || !slices.Equal(s.ifs, ifs) || s.clearings != clearings || s.reloads != reloads || s.kicks != nil || s.open > 0 {
			t.Errorf("%s: rules on %v, want %v, the same: %v, %d clearings, disconnected %v, open for %d s", when, s.ifs, ifs, s.loaded == rules, s.clearings-clearings, s.kicks, s.open)
		}
		if x.GuestBindings[mac] != login || !strings.Contains(s.grants, mac) || len(s.run.ifaces) == 0 {
			t.Errorf("%s: the login is gone: %q, grants %q", when, x.GuestBindings, s.grants)
		}
	}
	s.noRadios = true
	s.sync()
	same("empty read")
	if s.run.failing {
		t.Error("the names are not followed while the plan waits")
	}
	for range 30 {
		s.idle(20)
		same("while waiting")
	}
	s.sync()
	same("second empty read")
	s.run.syncGuests(true) // as after a failure
	same("retry")
	s.noRadios = false
	s.idle(20)
	same("the radios are back")
	s.sync()
	s.idle(300)
	if !slices.Equal(s.ifs, ifs) || s.clearings != clearings || s.kicks != nil || s.open > 0 || x.GuestBindings[mac] != login || !strings.Contains(s.grants, mac) {
		t.Errorf("next plan: rules on %v, %d clearings, disconnected %v, open for %d s, login %q", s.ifs, s.clearings-clearings, s.kicks, s.open, x.GuestBindings)
	}
}

// The daemon starts with an empty read. After an AP reboot it does not wait for
// the next plan to load the rules. After its own restart it leaves the rules
// that are there.
func TestGuestNoRadiosAtStart(t *testing.T) {
	for _, reboot := range []bool{true, false} {
		s := newSim(t, 1)
		s.send(simOn("G1", 0))
		s.idle(60)
		if reboot {
			s.table, s.ifs, s.marker = false, nil, ""
		}
		ifs := slices.Clone(s.ifs)
		s.noRadios, s.open = true, 0
		s.restart()
		s.sync()
		if want := now().Add(guestRetry); !s.run.nextLook.Equal(want) {
			t.Errorf("reboot %v: the next try is at %v, want %v", reboot, s.run.nextLook, want)
		}
		s.idle(100)
		if s.table == reboot || !slices.Equal(s.ifs, ifs) || !reboot && s.open > 0 {
			t.Errorf("reboot %v: rules on %v, open for %d s", reboot, s.ifs, s.open)
		}
		s.noRadios, s.open = false, 0
		s.idle(120)
		if s.run.inherited {
			t.Error("the names still count as those of an earlier run")
		}
		if !slices.Equal(s.ifs, []string{"phy0-ap0"}) || s.open > int(guestRetry/time.Second)+2 || !reboot && s.open > 0 {
			t.Errorf("reboot %v: The radios are back: Rules on %v, open for %d s", reboot, s.ifs, s.open)
		}
	}
}

// An open guest WLAN becomes an ordinary one with a password while the AP
// reports no radios. The open one is on the air until the plan has run, so it
// keeps the guest rules until then, not only until the radios are back.
func TestGuestNoRadiosOrdinary(t *testing.T) {
	for _, empty := range []int{5, 60, 600} {
		for _, confirmed := range []bool{false, true} {
			s := newSim(t, 1)
			s.guest["F1"] = true
			s.wlans = []simWLAN{simOn("F1", 0), simOn("O2", 1)}
			open := strings.ReplaceAll(s.config(), "aaa.1.wpa=0\n", "")
			os.WriteFile(s.path, []byte(open), 0o600)
			s.sync()
			s.idle(100)
			s.noRadios = true
			os.WriteFile(s.path, []byte(strings.NewReplacer("aaa.1.is_guest=true", "aaa.1.is_guest=false\naaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=WPA-PSK\naaa.1.wpa.psk=password-one", "wireless.1.security=none\n", "").Replace(open)), 0o600)
			s.guest["F1"] = false
			s.sync()
			if confirmed { // the controller sends the settings once more
				s.run.sync()
			}
			exposed := 0
			for i := range empty + 700 {
				s.noRadios = i < empty
				if s.step(); i%2 == 0 {
					s.run.tick()
				}
				if i%10 == 0 {
					s.retry()
				}
				for _, b := range s.radios["radio0"].air {
					if b.ssid == "F1" && s.find(b.sec).opt["encryption"] == "none" && !(s.table && slices.Contains(s.ifs, b.name)) {
						exposed++
					}
				}
			}
			if exposed > 0 {
				t.Errorf("empty for %d s, confirmed %v: the open WLAN has no rules for %d s", empty, confirmed, exposed)
			}
			if e := s.find("unifi_radio0_1").opt["encryption"]; e == "none" || s.wrong() != nil || len(s.ifs) > 0 {
				t.Errorf("empty for %d s, confirmed %v: in the end %s, wrong %v, rules on %v", empty, confirmed, e, s.wrong(), s.ifs)
			}
		}
	}
}

// The controller removes a guest WLAN while the AP reports no radios, and the
// daemon restarts. The rules of the earlier run stay until the plan has taken
// the WLAN off the air, also when another guest WLAN needs rules then, when the
// radio is slow, and when nft does not answer for a while.
func TestGuestNoRadiosRestart(t *testing.T) {
	for _, empty := range []int{0, 5, 60, 600} {
		for name, wlans := range map[string][]simWLAN{"no guest WLAN left": {simOn("O2", 1)}, "another one left": {simOn("O2", 1), simOn("G3", 2)}} {
			for _, broken := range []bool{false, true} {
				if broken && empty == 0 {
					continue
				}
				s := newSim(t, 1)
				s.survive, s.late = true, []int{1, 3, 4}
				s.send(simOn("G1", 0), simOn("O2", 1), simOn("G3", 2))
				s.idle(100)
				rules, ifs := s.loaded, slices.Clone(s.ifs)
				s.noRadios, s.open, s.late, s.broken = true, 0, []int{1, 12, 16}, broken
				s.send(wlans...)
				s.restart()
				s.sync()
				if empty > 0 {
					s.idle(empty)
				}
				if !s.table || s.loaded != rules || !slices.Equal(s.ifs, ifs) {
					t.Errorf("%s, empty for %d s, nft fails %v: the rules are not those of before, on %v", name, empty, broken, s.ifs)
				}
				s.noRadios = false
				if empty == 0 { // the controller sends something at once
					s.sync()
				}
				s.broken = false
				s.idle(60)
				if s.open > 0 || slices.Contains(s.onAir(), "G1") {
					t.Errorf("%s, empty for %d s, nft fails %v: without rules for %d s, a minute later on the air %v", name, empty, broken, s.open, s.onAir())
				}
				s.idle(300)
				if s.open > 0 || s.wrong() != nil || s.table != (len(wlans) == 2) || s.weak || s.run.inherited {
					t.Errorf("%s, empty for %d s, nft fails %v: in the end without rules for %d s, rules on %v, wrong %v, weak %v", name, empty, broken, s.open, s.ifs, s.wrong(), s.weak)
				}
			}
		}
	}
}

// Random changes by the controller, rollbacks and restarts of the daemon while
// the AP reports no radios for a time. No guest WLAN is on the air without
// rules for longer than in the same sequence with good reads. Not in here: A
// schedule or a change by hand, and an ordinary WLAN that becomes a guest one.
// Its first rules need a read that shows the radios.
func TestGuestNoRadiosSequences(t *testing.T) {
	run := func(seed int64, empty bool) (open int, trace []string) {
		s := newSim(t, seed)
		rnd := rand.New(rand.NewSource(seed))
		s.survive = rnd.Intn(2) == 0
		named := 1 + rnd.Intn(3)
		s.late = []int{named - 1, named, named + 1 + rnd.Intn(2)}
		s.n = 10
		s.send(simOn("O8", 0), simWLAN{"G1", 1, true, false, [2]bool{true, rnd.Intn(2) == 0}}, simWLAN{"G9", 2, true, false, [2]bool{true, true}})
		s.idle(60)
		s.open = 0
		for range 1 + rnd.Intn(2) {
			s.noRadios = empty
			for range 1 + rnd.Intn(3) {
				switch rnd.Intn(5) {
				case 0:
					trace = append(trace, "restart")
					s.restart()
				case 1:
					trace = append(trace, "read")
				default:
					s.rnd = rand.New(rand.NewSource(rnd.Int63()))
					guest := maps.Clone(s.guest)
					trace = append(trace, s.change())
					for f, g := range s.guest {
						s.guest[f] = g && guest[f]
					}
					s.sick = rnd.Intn(4) == 0
				}
				s.send(s.wlans...)
				s.sick = false
				s.idle([]int{2, 35, 70}[rnd.Intn(3)])
			}
			s.noRadios = false
			s.sick = rnd.Intn(4) == 0 // the plan that waited is rolled back
			s.idle(40)
			s.sick = false
			s.idle(200)
		}
		if s.weak {
			t.Errorf("seed %d: rules that do not block the LAN, after %v", seed, trace)
		}
		return s.open, append(trace, fmt.Sprint(s.wrong()))
	}
	for seed := range int64(300) {
		bad, trace := run(seed, true)
		if bad == 0 {
			continue
		}
		if good, _ := run(seed, false); bad > good {
			t.Errorf("seed %d: guests without rules for %d s, with good reads %d s, after %v", seed, bad, good, trace)
		}
	}
}

// A wired-only apply must not touch schedules, guest policy or Wi-Fi, even
// when the device does not answer the health check and we roll back.
func TestWiredOnlyApply(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "confirm", true: "rollback"}[fail], func(t *testing.T) {
			s := newSim(t, 1)
			s.run.loaded, s.run.waiting = true, true
			s.run.guests = []string{"phy0-ap0"}
			s.noRadios = true
			if err := os.WriteFile(s.path, []byte(s.config()+"system.timezone=UTC0\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			waitForRadios()
			s.t += int(radioWaitMax / time.Second)
			var applied, confirmed, rolledBack bool
			checks := 0
			ap := openwrt.NewFuncClient(func(cmd string, in []byte) ([]byte, error) {
				switch {
				case strings.HasPrefix(cmd, "uci show wireless"):
					uci := "system.@system[0]=system\n"
					if applied {
						uci += "system.@system[0].timezone='UTC0'\n"
					}
					return []byte(uci), nil
				case strings.Contains(cmd, "uci batch"):
					if strings.TrimSpace(string(in)) != "set system.@system[0].timezone='UTC0'" || strings.Contains(cmd, "wifi reload") || !strings.Contains(cmd, "sleep 300") {
						t.Errorf("unexpected wired apply: %q\n%s", in, cmd)
					}
					applied = true
					return []byte("applied\n"), nil
				case cmd == "ubus call system board >/dev/null":
					checks++
					if fail {
						return nil, errors.New("no answer")
					}
				case strings.Contains(cmd, "for p in wireless system network"):
					rolledBack = true
					if strings.Contains(cmd, "wifi") || !strings.Contains(cmd, "/etc/init.d/network reload") {
						t.Errorf("unexpected wired rollback: %s", cmd)
					}
				case strings.Contains(cmd, "touch /var/run/unifi-openwrt/ok-"):
					confirmed = true
				case strings.Contains(cmd, `echo "=== hostapd"`), strings.Contains(cmd, "schedule.sh"), strings.Contains(cmd, "nft "), strings.Contains(cmd, "wifi reload"):
					t.Errorf("unexpected wireless or guest command: %s", cmd)
				default:
					return s.command(cmd, in)
				}
				return nil, nil
			})
			s.run.ap = ap
			syncAP(ap, s.run, s.path, true, nil, unifiapi.Health{}, "", nil)
			s.run.synced()
			if !applied || confirmed == fail || rolledBack != fail || checks != map[bool]int{true: 4, false: 1}[fail] ||
				!s.run.waiting || !s.run.loaded || !slices.Equal(s.run.guests, []string{"phy0-ap0"}) {
				t.Fatalf("applied %v, confirmed %v, rolled back %v, checks %d, guests %v\n%s", applied, confirmed, rolledBack, checks, s.run.guests, s.log.String())
			}
		})
	}
}

// A wired-only change from a static address to DHCP goes through apply. The
// device does not answer after it, so the old address comes back, all without
// a Wi-Fi reload.
func TestWiredOnlyAddressRollback(t *testing.T) {
	s := newSim(t, 1)
	s.noRadios = true
	if err := os.WriteFile(s.path, []byte(s.config()+"netconf.status=enabled\nnetconf.1.devname=br0\ndhcpc.1.devname=br0\ndhcpc.1.status=enabled\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitForRadios()
	s.t += int(radioWaitMax / time.Second)
	const static = "network.lan=interface\nnetwork.lan.proto='static'\nnetwork.lan.ipaddr='192.0.2.10'\nnetwork.lan.netmask='255.255.255.0'\n"
	uci := static
	applies, checks, rollbacks := 0, 0, 0
	ap := openwrt.NewFuncClient(func(cmd string, in []byte) ([]byte, error) {
		if regexp.MustCompile(`(^|[^/\w.-])wifi($|[^/\w.-])`).MatchString(cmd) {
			t.Errorf("unexpected Wi-Fi command: %s", cmd)
		}
		switch {
		case strings.HasPrefix(cmd, "uci show wireless"):
			return []byte(uci), nil
		case strings.Contains(cmd, "uci batch"):
			applies++
			for _, want := range []string{"cp -p /etc/config/network /etc/config/network.pre-unifi-", "/etc/init.d/network reload", "sleep 300"} {
				if !strings.Contains(cmd, want) {
					t.Errorf("the apply lacks %q: %s", want, cmd)
				}
			}
			if got := strings.Split(strings.TrimSpace(string(in)), "\n"); !slices.Equal(got, []string{"delete network.lan.ipaddr", "delete network.lan.netmask", "set network.lan.proto='dhcp'"}) {
				t.Errorf("batch: %q", got)
			}
			uci = "network.lan=interface\nnetwork.lan.proto='dhcp'\n"
			return []byte("applied\n"), nil
		case cmd == "ubus call system board >/dev/null":
			checks++
			return nil, errors.New("no answer")
		case strings.Contains(cmd, "for p in wireless system network"):
			rollbacks++
			if !strings.Contains(cmd, "/etc/init.d/network reload") {
				t.Errorf("the rollback does not reload the network: %s", cmd)
			}
			uci = static
		case strings.Contains(cmd, "touch /var/run/unifi-openwrt/ok-"):
			t.Error("confirmed a failed check")
		default:
			return s.command(cmd, in)
		}
		return nil, nil
	})
	s.run.ap = ap
	syncAP(ap, s.run, s.path, true, nil, unifiapi.Health{}, "", nil)
	if applies != 1 || checks != 4 || rollbacks != 1 || uci != static {
		t.Fatalf("%d applies, %d checks, %d rollbacks, uci %q\n%s", applies, checks, rollbacks, uci, s.log.String())
	}
}

// The read after an apply shows no radios: The check is tried again.
func TestGuestNoRadiosAfterApply(t *testing.T) {
	s := newSim(t, 1)
	s.noPlan = true
	s.send(simOn("G1", 0))
	if s.reloads == 0 || !waitingForRadios || !afterApplyWait {
		t.Errorf("%d reloads, waiting %v, check owed %v", s.reloads, waitingForRadios, afterApplyWait)
	}
}

// Rules that this run has loaded follow new settings as soon as a read shows
// the radios. The plan keeps its own pace then.
func TestGuestNoRadiosLoaded(t *testing.T) {
	s := newSim(t, 1)
	s.send(simOn("G1", 0))
	s.idle(60)
	waitForRadios()
	os.WriteFile(s.path, []byte(s.config()+"redirector.status=enabled\nredirector.url=http://192.0.2.1/guest/\n"), 0o600)
	s.run.sync()
	if !s.run.policy.Portal || !strings.Contains(s.loaded, "authorized ip daddr") || enterpriseNext.IsZero() {
		t.Errorf("portal %v, the plan is due %v", s.run.policy.Portal, enterpriseNext)
	}
	// A new run after an AP reboot: Nothing is there that could be lost
	s.table, s.ifs, s.marker = false, nil, ""
	s.restart()
	waitForRadios()
	if s.run.sync(); !s.table || !slices.Equal(s.ifs, []string{"phy0-ap0"}) {
		t.Errorf("after a reboot: rules on %v", s.ifs)
	}
}

// Radios that are all switched off are a good read.
func TestGuestRadiosOff(t *testing.T) {
	s := newSim(t, 1)
	s.find("radio0").opt["disabled"], s.find("radio1").opt["disabled"] = "1", "1"
	if err := s.run.readRadios(); err != nil {
		t.Error(err)
	}
}

// netifd restarts between the two reads of a sync. Without rules yet, the names
// come from UCI.
func TestGuestNoRadiosForeseen(t *testing.T) {
	s := newSim(t, 1)
	s.send(simOn("G1", 0))
	s.idle(60)
	s.run.loaded, s.run.guests, s.noRadios = false, nil, true
	cfg, _, err := s.run.config()
	if err != nil {
		t.Fatal(err)
	}
	if ifs, _, err := s.run.names(cfg); err != nil || !slices.Equal(ifs, []string{"phy0-ap0"}) {
		t.Errorf("%v, %v", ifs, err)
	}
}

// In log-only mode nothing is tried again while the plan waits.
func TestGuestNoRadiosLogOnly(t *testing.T) {
	s := newSim(t, 1)
	waitForRadios()
	s.run.apply = false
	if s.run.synced(); s.run.failing {
		t.Error("a retry is due")
	}
}

// An ordinary WLAN moves to the name a guest WLAN had. It loses the guest
// rules 5 seconds after netifd has the new names, not only after the apply.
func TestGuestOrdinaryFreedSoon(t *testing.T) {
	s := newSim(t, 1)
	s.send(simOn("O1", 0), simOn("G1", 1), simOn("O2", 2))
	s.idle(60)
	s.covered, s.late = 0, []int{2, 3, 4}
	s.send(simOn("G1", 1), simOn("O2", 2))
	if s.covered > 10 || s.wrong() != nil {
		t.Errorf("guest rules for %d s, in the end on %v", s.covered, s.wrong())
	}
}

// While nft fails, a new guest WLAN stays off, also one that a schedule could
// switch on. Everything else is applied, once. The log says why, once. When
// nft works again the guest WLANs come on the air.
func TestGuestKeptOff(t *testing.T) {
	s := newSim(t, 1)
	s.send(simOn("O1", 0))
	s.idle(60)
	s.broken = true
	timed := simOn("G2", 2)
	timed.sched = true
	reloads := s.reloads
	s.log.Reset()
	s.send(simOn("O2", 0), simOn("G1", 1), timed)
	s.idle(3600)
	if got := s.onAir(); !slices.Equal(got, []string{"O2"}) || s.open > 0 || len(s.sched) > 0 {
		t.Errorf("on the air: %v, schedules %v", got, s.sched)
	}
	if n, l, p := s.reloads-reloads, strings.Count(s.log.String(), "stay off"), strings.Count(s.log.String(), "PLAN ("); n != 1 || l != 1 || p != 1 {
		t.Errorf("%d reloads, said %d times, %d plans", n, l, p)
	}
	s.broken = false
	s.idle(120)
	if got := s.onAir(); !slices.Equal(got, []string{"O2", "G1"}) || s.wrong() != nil || s.open > 0 || len(s.sched) != 1 {
		t.Errorf("nft works: On the air %v, wrong %v, schedules %v", got, s.wrong(), s.sched)
	}
}

// The rules load again, but the apply that brings the guest WLAN on the air is
// rolled back. It is tried again, not at once.
func TestGuestKeptOffRetry(t *testing.T) {
	s := newSim(t, 1)
	s.broken = true
	s.send(simOn("O1", 0), simOn("G1", 1))
	s.broken, s.sick = false, true
	reloads := s.reloads
	s.idle(300)
	if got := s.onAir(); !slices.Equal(got, []string{"O1"}) || s.reloads != reloads+2 {
		t.Errorf("rolled back: On the air %v, %d reloads", got, s.reloads-reloads)
	}
	s.idle(300)
	if got := s.onAir(); !slices.Equal(got, []string{"O1", "G1"}) || s.wrong() != nil || s.open > 0 || s.run.waiting {
		t.Errorf("tried again: On the air %v, wrong %v", got, s.wrong())
	}
}

// Without kmod-nft-bridge the rules never load, and nothing waits for them.
func TestGuestNoBridgeNoWait(t *testing.T) {
	s := newSim(t, 1)
	s.broken, s.noBridge = true, true
	s.send(simOn("G1", 0))
	s.idle(60)
	if got := s.onAir(); !slices.Equal(got, []string{"G1"}) || s.run.waiting {
		t.Errorf("on the air %v, waiting %v", got, s.run.waiting)
	}
}

// A guest WLAN that is an ordinary one now loses the rules soon after the sync.
// One that the controller took away is forgotten when a rollback is no longer
// possible: Switched on by hand after that, it is an ordinary one.
func TestGuestForgotten(t *testing.T) {
	s := newSim(t, 1)
	s.guest["F1"] = true
	s.send(simOn("F1", 0))
	s.idle(60)
	s.guest["F1"] = false
	s.send(simOn("F1", 0))
	s.idle(10)
	if s.wrong() != nil || len(s.run.known) > 0 {
		t.Errorf("rules on %v, known %v", s.ifs, s.run.known)
	}
	s.send(simOn("G1", 0))
	s.idle(60)
	s.send(simOn("O1", 1))
	s.idle(300)
	if len(s.run.known) != 1 {
		t.Errorf("forgotten too soon: %v", s.run.known)
	}
	s.idle(120)
	if len(s.run.known) != 0 {
		t.Errorf("not forgotten: %v", s.run.known)
	}
}

// While netifd lags behind UCI the names are read every 2 seconds, after 5
// minutes of it every 10.
func TestGuestLookPace(t *testing.T) {
	s := newSim(t, 1)
	s.send(simOn("G1", 0))
	s.idle(60)
	if d := s.run.every(); d != guestEvery {
		t.Errorf("settled: %v", d)
	}
	s.uci = append(s.uci, simSection{"hand", "wifi-iface", map[string]string{"device": "radio7", "ssid": "O1"}})
	s.idle(60)
	if d := s.run.every(); d != guestSoon {
		t.Errorf("lagging: %v", d)
	}
	s.idle(300)
	s.reads = 0
	s.idle(60)
	if s.reads < 5 || s.reads > 7 {
		t.Errorf("after 5 minutes: %d readings in a minute", s.reads)
	}
}

// Random changes by the controller, by a schedule and by hand, and restarts
// of the daemon. Two minutes after each, every guest WLAN on the air has the
// guest rules and no ordinary one does. In every third sequence an apply can
// meet nft failing, radios that stay down, or an AP that cannot be read. In
// others the stations survive a restart of the radio: Then no guest WLAN is on
// the air without the rules for a second. Guests are never disconnected during
// an apply, nor twice for one clearing, and none is left without a binding.
func TestGuestSequences(t *testing.T) {
	kicks, renamed := 0, 0
	defer func() {
		if kicks < 30 || renamed < 10 {
			t.Errorf("only %d disconnects, %d with stations that survive a restart", kicks, renamed)
		}
	}()
	for seed := range int64(180) {
		s := newSim(t, seed)
		s.slow = seed%3 == 1
		s.survive = !s.slow && seed%2 == 0
		s.uci = append(s.uci, simSection{"default_radio0", "wifi-iface", map[string]string{"device": "radio0", "mode": "ap", "ssid": "OpenWrt"}})
		s.reload(true)
		var trace []string
		for range 1 + s.rnd.Intn(6) {
			switch k := s.rnd.Intn(10); {
			case k < 6:
				trace = append(trace, s.change(), s.change())
				if seed%3 == 2 {
					s.broken, s.sick, s.blind = s.rnd.Intn(4) == 0, s.rnd.Intn(4) == 0, s.rnd.Intn(4) == 0
					trace = append(trace, fmt.Sprintf("broken=%v sick=%v blind=%v", s.broken, s.sick, s.blind))
				}
				s.send(s.wlans...)
				s.idle(s.rnd.Intn(20))
				s.broken, s.sick, s.blind = false, false, false
			case k < 8 && len(s.sched) > 0:
				sec := s.sched[s.rnd.Intn(len(s.sched))]
				trace = append(trace, "schedule "+sec)
				if x := s.find(sec); x != nil { // nil: rolled back
					x.opt["disabled"] = map[bool]string{true: "0", false: "1"}[x.opt["disabled"] == "1"]
					s.reload(false)
				}
			case k < 9:
				trace = append(trace, "wifi by hand")
				s.reload(true)
			default:
				trace = append(trace, "daemon restart")
				s.restart()
				s.sync()
			}
			s.idle(130)
			if w := s.wrong(); w != nil || len(s.bad) > 0 || len(s.unbound) > 0 || len(s.run.rejoin) > 0 {
				t.Errorf("seed %d: %v, rules on %v, disconnected %v, without a binding %v, owed %v, after %v", seed, w, s.ifs, s.bad, s.unbound, s.run.rejoin, trace)
				break
			}
		}
		if seed%6 == 0 && s.open > 0 {
			t.Errorf("seed %d: guests without rules for %d s, after %v", seed, s.open, trace)
		}
		kicks += len(s.kicks)
		if s.survive {
			renamed += len(s.kicks)
		}
	}
}

// The rename that was seen on hardware, second by second: The stations stay
// associated, and the kernel has the old name for 4 seconds after netifd
// reports the new one.
func TestGuestRenameSurvived(t *testing.T) {
	off := simOn("O2", 1)
	off.on = false
	for name, tc := range map[string]struct {
		without []simWLAN
		back    string // G1's name when O2 is on again
	}{
		"off": {[]simWLAN{simOn("O1", 0), off, simOn("G1", 2)}, "phy0-ap2"},
		// its section comes back behind that of G1
		"deleted": {[]simWLAN{simOn("O1", 0), simOn("G1", 2)}, "phy0-ap1"},
	} {
		s := newSim(t, 1)
		s.survive = true
		s.send(simOn("O1", 0), simOn("O2", 1), simOn("G1", 2))
		s.idle(60)
		s.kicks, s.late, s.open = nil, []int{2, 3, 7}, 0
		clearings := s.clearings
		s.send(tc.without...)
		s.idle(300)
		if s.clearings != clearings+1 || !slices.Equal(s.kicks, []string{"phy0-ap1 G1"}) || s.bad != nil || s.open > 0 || len(s.unbound) > 0 || !slices.Equal(s.ifs, []string{"phy0-ap1"}) {
			t.Errorf("%s: %d clearings, disconnected %v %v, without rules for %d s, without a binding %v, rules on %v", name, s.clearings-clearings, s.kicks, s.bad, s.open, s.unbound, s.ifs)
		}
		// the other direction clears nothing
		s.kicks = nil
		s.send(simOn("O1", 0), simOn("O2", 1), simOn("G1", 2))
		s.idle(300)
		if s.clearings != clearings+1 || s.kicks != nil || s.open > 0 || !slices.Equal(s.ifs, []string{tc.back}) {
			t.Errorf("%s, back: %d clearings, disconnected %v, without rules for %d s, rules on %v", name, s.clearings-clearings, s.kicks, s.open, s.ifs)
		}
	}
}

// The daemon restarts between a clearing and the disconnect. The rules are
// there, so it does not know that guests are to be disconnected.
func TestGuestRejoinRestart(t *testing.T) {
	s := newSim(t, 1)
	s.send(simOn("G1", 0))
	s.idle(60)
	s.kicks, s.marker = nil, "other"
	s.run.reloading() // not calm
	s.run.sync()
	if len(s.run.rejoin) != 1 || s.kicks != nil {
		t.Fatalf("owed %v, disconnected %v", s.run.rejoin, s.kicks)
	}
	s.restart()
	s.sync()
	s.idle(300)
	if s.kicks != nil {
		t.Errorf("disconnected %v", s.kicks)
	}
}

// The wait for the names starts at the end of a rollback, which restarts the
// Wi-Fi once more.
func TestGuestRollbackSettles(t *testing.T) {
	for _, stuck := range []bool{false, true} {
		s := newSim(t, 1)
		s.send(simOn("O1", 0), simOn("G1", 1))
		s.idle(60)
		s.stuck, s.sick, s.rollbackTime = stuck, !stuck, 10
		s.send(simOn("G1", 1))
		if want := time.Unix(1e9+int64(s.rolledBack), 0).Add(guestSettle); s.rolledBack == 0 || !s.run.settleBy.Equal(want) {
			t.Errorf("stuck %v: the wait ends at %v, want %v", stuck, s.run.settleBy, want)
		}
	}
}
