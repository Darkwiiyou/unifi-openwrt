// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/antoniocosta/unifi-openwrt/internal/translate"
)

// The guest rules match interfaces by name, so they can be loaded before an
// interface exists. OpenWrt (23.05 and later) numbers a radio's AP
// interfaces in the order of their UCI sections and skips the disabled ones:
// phy0-ap0, phy0-ap1. A WLAN that is switched on or off renames those behind
// it, and a guest WLAN can get the name an ordinary one had.

// WifiState is the Wi-Fi configuration in UCI and the AP interfaces that
// netifd has set up. During a reload these can still be the old ones.
type WifiState struct {
	uci   translate.UCI
	order []string             // wifi-iface sections as they stand in the file
	up    map[string]wifiIface // by section, also one that is gone from UCI
	empty bool                 // netifd listed no radio
}

// NoRadios: Netifd is restarting and says nothing about the interfaces.
func (w *WifiState) NoRadios() bool { return w.empty }

// wifiIface has no name while it starts.
type wifiIface struct{ name, ssid, device string }

// uci calls a section without a name @wifi-iface[0], as Plan does. netifd
// calls it as uci -X does. The two lists have the same order.
const wifiStateScript = `uci show wireless && echo "=== ids" && uci -X show wireless | sed -n 's/^wireless\.\([^.]*\)=wifi-iface$/\1/p' && echo "=== status" && ubus call network.wireless status`

// WifiState reads both. It is much less than Collect, so it can be read often.
func (cl *Client) WifiState() (*WifiState, error) {
	out, err := cl.Run(wifiStateScript)
	if err != nil {
		return nil, fmt.Errorf("wireless state: %w", err)
	}
	return ParseWifiState(string(out))
}

// ParseWifiState reads the output of the script (separate for tests).
func ParseWifiState(out string) (*WifiState, error) {
	uci, rest, _ := strings.Cut(out, "=== ids\n")
	ids, js, ok := strings.Cut(rest, "=== status\n")
	if !ok {
		return nil, errors.New("wireless state: No status")
	}
	w := &WifiState{uci: translate.ParseUCI(uci), up: map[string]wifiIface{}}
	for line := range strings.SplitSeq(uci, "\n") {
		if sec, ok := strings.CutSuffix(line, "=wifi-iface"); ok {
			w.order = append(w.order, strings.TrimPrefix(sec, "wireless."))
		}
	}
	id := strings.Fields(ids)
	if len(id) != len(w.order) {
		return nil, errors.New("wireless state: UCI changed while it was read")
	}
	var radios map[string]struct {
		Interfaces []struct {
			Section, Ifname string
			Config          struct{ Mode, SSID string }
		}
	}
	if err := json.Unmarshal([]byte(js), &radios); err != nil {
		return nil, fmt.Errorf("wireless state: %w", err)
	}
	w.empty = len(radios) == 0
	for dev, r := range radios {
		for _, i := range r.Interfaces {
			sec := i.Section
			if n := slices.Index(id, sec); n >= 0 {
				sec = w.order[n]
			}
			if i.Config.Mode == "ap" {
				w.up[sec] = wifiIface{i.Ifname, i.Config.SSID, dev}
			}
		}
	}
	return w, nil
}

func (w *WifiState) get(sec, opt string) string { return w.uci["wireless."+sec+"."+opt] }

// ssid undoes what ParseUCI leaves of a value with a quote in it.
func (w *WifiState) ssid(sec string) string {
	v := w.get(sec, "ssid")
	if strings.Contains(v, `'\''`) {
		v = strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(v, "'"), "'"), `'\''`, "'")
	}
	return v
}

// device is the section's radio. For an interface that is there netifd knows
// it, whatever UCI says since.
func (w *WifiState) device(sec string) string {
	if i := w.up[sec]; i.name != "" {
		return i.device
	}
	return w.get(sec, "device")
}

// on: An AP section that OpenWrt brings up.
func (w *WifiState) on(sec string) bool {
	return w.ap(sec) && w.get(sec, "disabled") != "1" && w.get(w.get(sec, "device"), "disabled") != "1"
}

func (w *WifiState) ap(sec string) bool {
	m := w.get(sec, "mode")
	return slices.Contains(w.order, sec) && (m == "ap" || m == "")
}

// guest returns the guest WLAN of a section, or nil. The SSID and the radio
// decide, as netifd has them for its interface, or else in UCI. A section
// without a name gets another number when one before it is deleted, so for its
// interface UCI says nothing.
func (w *WifiState) guest(guests []translate.VAP, sec string) *translate.VAP {
	up := w.up[sec]
	for i, g := range guests {
		if up.name != "" && g.SSID == up.ssid && g.Device == up.device ||
			(up.name == "" || sec[0] != '@') && g.SSID == w.ssid(sec) && g.Device == w.get(sec, "device") {
			return &guests[i]
		}
	}
	return nil
}

// WLANs returns those that have one of these interfaces, as guest WLANs.
func (w *WifiState) WLANs(ifnames []string) (out []translate.VAP) {
	for _, i := range w.up {
		if slices.Contains(ifnames, i.name) {
			out = append(out, translate.VAP{SSID: i.ssid, Device: i.device, Guest: true})
		}
	}
	return out
}

// Has reports whether a WLAN is on in UCI or has an interface.
func (w *WifiState) Has(v translate.VAP) bool {
	return slices.ContainsFunc(w.sections(), func(sec string) bool {
		return w.guest([]translate.VAP{v}, sec) != nil && (w.on(sec) || w.up[sec].name != "")
	})
}

// sections lists those in UCI and those that only netifd still has.
func (w *WifiState) sections() []string {
	out := slices.Clone(w.order)
	for sec := range w.up {
		if !slices.Contains(w.order, sec) {
			out = append(out, sec)
		}
	}
	return out
}

// ordinary: The names that WLANs other than guests' hold now, without those
// that next switches off or makes guests'. An interface whose section is gone
// can be one without a section name that got another number, so it counts. Not
// one of the daemon's own sections: Plan deleted that with its WLAN.
func (w *WifiState) ordinary(next *WifiState, guests []translate.VAP) map[string]bool {
	m := map[string]bool{}
	for sec, i := range w.up {
		if i.name != "" && w.guest(guests, sec) == nil && next.guest(guests, sec) == nil && (next.on(sec) || !slices.Contains(w.order, sec) && !strings.HasPrefix(sec, "unifi_")) {
			m[i.name] = true
		}
	}
	return m
}

// GuestIfnames returns the interfaces of the guest WLANs (live) and, for one
// that has none (it is starting, or off by its schedule) or gets another one,
// the names it can get that no ordinary WLAN holds (foreseen). settled is
// false while netifd has yet to catch up with UCI. phys has the wiphy of each
// wifi-device.
func (w *WifiState) GuestIfnames(guests []translate.VAP, phys map[string]string) (live, foreseen []string, settled bool) {
	numbers := map[string]string{}
	for dev := range phys {
		maps.Copy(numbers, w.number(dev, w.prefix(dev, phys), w.on))
	}
	settled, waiting, moving := true, false, false
	for _, sec := range w.sections() {
		i, g, n := w.up[sec], w.guest(guests, sec), numbers[sec]
		moves := i.name != "" && n != "" && n != i.name
		if w.on(sec) != (i.name != "") || i.name != "" && i.ssid != w.ssid(sec) || moves {
			settled = false
		}
		if g == nil {
			continue
		}
		if i.name != "" {
			live = append(live, i.name)
		}
		moving = moving || moves
		waiting = waiting || i.name == "" && (w.on(sec) || g.Scheduled)
	}
	if waiting || moving {
		held := w.ordinary(w, guests)
		foreseen = slices.DeleteFunc(w.expect(w, guests, phys, waiting), func(n string) bool { return held[n] })
	}
	return uniq(live), uniq(foreseen), settled
}

// GuestBSS returns the guest WLAN (SSID and Device only) of each interface that
// one has now, as netifd reports it, and those that are on in UCI and have no
// interface name yet (starting). Unlike GuestIfnames it leaves out an interface
// that still has an ordinary WLAN's SSID.
func (w *WifiState) GuestBSS(guests []translate.VAP) (bss map[string]translate.VAP, starting []translate.VAP) {
	bss = map[string]translate.VAP{}
	for _, up := range w.up {
		if up.name != "" && slices.ContainsFunc(guests, func(g translate.VAP) bool { return g.SSID == up.ssid && g.Device == up.device }) {
			bss[up.name] = translate.VAP{SSID: up.ssid, Device: up.device}
		}
	}
	for _, sec := range w.order {
		if g := w.guest(guests, sec); g != nil && w.on(sec) && w.up[sec].name == "" {
			starting = append(starting, translate.VAP{SSID: g.SSID, Device: g.Device})
		}
	}
	return bss, starting
}

// after is the state with ops in UCI and nothing on the air.
func (w *WifiState) after(ops []translate.Op) *WifiState {
	next := &WifiState{uci: maps.Clone(w.uci), order: slices.Clone(w.order)}
	for _, op := range ops {
		if op.Value == "wifi-iface" {
			next.order = append(next.order, strings.TrimPrefix(op.Key, "wireless."))
		}
		if op.Del {
			next.order = slices.DeleteFunc(next.order, func(sec string) bool { return "wireless."+sec == op.Key })
		}
		next.uci[op.Key] = op.Value // "" for an option that goes
	}
	return next
}

// GuestIfnamesAfter returns the names that guest WLANs get by ops.
func (w *WifiState) GuestIfnamesAfter(ops []translate.Op, guests []translate.VAP, phys map[string]string) []string {
	return uniq(w.expect(w.after(ops), guests, phys, true))
}

// Uncovered returns the sections of guest WLANs that ops, or a schedule,
// bring on the air under a name that is not in covered. Those that are on the
// air and keep their name are left out. Every one that stays off can change
// the names of the others.
func (w *WifiState) Uncovered(ops []translate.Op, guests []translate.VAP, phys map[string]string, covered []string) (secs []string) {
	next := w.after(ops)
	for i := 0; i < len(next.order); i++ {
		sec := next.order[i]
		dev, now := next.device(sec), w.up[sec].name
		name := next.number(dev, w.prefix(dev, phys), next.possible(guests))[sec]
		stays := now != "" && w.guest(guests, sec) != nil && (now == name || !w.numbered(dev, phys))
		if name == "" || next.guest(guests, sec) == nil || stays || slices.Contains(covered, name) {
			continue
		}
		secs = append(secs, sec)
		next.uci["wireless."+sec+".mode"] = "none"
		i = -1
	}
	return secs
}

// Off reports whether a section is switched off in UCI.
func (w *WifiState) Off(sec string) bool { return w.get(sec, "disabled") == "1" }

// possible: The sections that are on, and the guest WLANs that a schedule can
// switch on.
func (w *WifiState) possible(guests []translate.VAP) func(string) bool {
	return func(sec string) bool {
		g := w.guest(guests, sec)
		return w.on(sec) || g != nil && g.Scheduled && w.ap(sec)
	}
}

// numbered: The names a radio has now are those that number gives.
func (w *WifiState) numbered(dev string, phys map[string]string) bool {
	now := w.number(dev, w.prefix(dev, phys), w.on)
	for sec, i := range w.up {
		if i.name != "" && w.device(sec) == dev && now[sec] != i.name {
			return false
		}
	}
	return true
}

// maxAPs: More AP interfaces than a UniFi controller puts on a radio.
const maxAPs = 16

// expect works out the names of the guest WLANs under next as OpenWrt does,
// with the schedule's WLANs off and on. With all, where that does not give
// the names a radio has now, it adds all names that no ordinary WLAN holds.
func (w *WifiState) expect(next *WifiState, guests []translate.VAP, phys map[string]string, all bool) (out []string) {
	for dev, phy := range phys {
		if phy == "" {
			continue
		}
		prefix, found := w.prefix(dev, phys), false
		for _, on := range []func(string) bool{next.on, next.possible(guests)} {
			for sec, name := range next.number(dev, prefix, on) {
				if next.guest(guests, sec) != nil && ifnameOK.MatchString(name) {
					out, found = append(out, name), true
				}
			}
		}
		if !all || !found || w.numbered(dev, phys) {
			continue
		}
		held := w.ordinary(next, guests)
		for i := range maxAPs {
			if n := fmt.Sprint(prefix, i); !held[n] {
				out = append(out, n)
			}
		}
	}
	return out
}

// number gives each AP section of dev that is on the name OpenWrt gives it.
func (w *WifiState) number(dev, prefix string, on func(string) bool) map[string]string {
	out, n := map[string]string{}, 0
	for _, sec := range w.order {
		if w.get(sec, "device") != dev || !on(sec) {
			continue
		}
		if own := w.get(sec, "ifname"); own != "" {
			out[sec] = own
			continue
		}
		out[sec] = fmt.Sprint(prefix, n)
		n++
	}
	return out
}

// prefix is what the names of dev's AP interfaces start with.
func (w *WifiState) prefix(dev string, phys map[string]string) string {
	if n := w.get(dev, "radio"); n != "" {
		return phys[dev] + "." + n + "-ap" // one of several radios on the wiphy
	}
	return phys[dev] + "-ap"
}

func uniq(v []string) []string {
	slices.Sort(v)
	return slices.Compact(v)
}

// SetGuestIfs changes the interfaces of the loaded guest rules and nothing
// else, in one transaction. It fails when there are no rules. forget empties
// the learned sets too: A guest WLAN was on the air without rules, and its
// guests could have put something in them. SetGuest has to follow, it adds
// the servers that are known without learning again.
func (cl *Client) SetGuestIfs(ifnames []string, forget bool) error {
	return setGuestIfs(cl, ifnames, forget)
}

func setGuestIfs(cl guestRunner, ifnames []string, forget bool) error {
	rules := "flush set bridge unifi_guest guest_ifs\n"
	if forget {
		for _, set := range []string{"guest_leases", "guest_lease_caps", "guest_servers", "vlan_hosts"} {
			rules += "flush set bridge unifi_guest " + set + "\n"
		}
	}
	for _, n := range ifnames {
		if !ifnameOK.MatchString(n) {
			return fmt.Errorf("bad interface name %q", n)
		}
		rules += fmt.Sprintf("add element bridge unifi_guest guest_ifs { %q }\n", n)
	}
	_, err := cl.RunStdin("nft -f -", []byte(rules))
	return err
}
