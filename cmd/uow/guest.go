// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"cmp"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
	"github.com/antoniocosta/unifi-openwrt/internal/translate"
)

// guestEvery: How often tick looks at the names of the guest interfaces, and
// guestSoon while netifd has not caught up with UCI, for guestWatch at most.
// guestRetry: The wait after a failure. guestSettle: How long after a reload
// names in the rules are kept. guestUndo: An apply can be rolled back so long.
// guestRejoin: How long after a clearing, or the apply around it, a guest WLAN
// can still get its interface name and have its guests disconnected.
// guestCalm: See calm.
const (
	guestEvery  = 10 * time.Second
	guestSoon   = 2 * time.Second
	guestWatch  = 5 * time.Minute
	guestRetry  = 30 * time.Second
	guestSettle = 30 * time.Second
	guestUndo   = 6 * time.Minute
	guestRejoin = 2 * time.Minute
	guestCalm   = 5 * time.Second
)

// guestProbe is no interface. While guest WLANs are kept off it is in the
// rules that are tried, so that there is something to load.
const guestProbe = "uow-guest-wait"

// now and sleep are those of package time, but for tests.
var now, sleep = time.Now, time.Sleep

// config reads the controller's settings. The guest WLANs that it has just
// taken away keep the last settings while they are on the air.
func (r *guestRuntime) config() (translate.Cfg, translate.Guest, error) {
	b, err := os.ReadFile(filepath.Join(r.session.StateDir, "system_cfg.txt"))
	if err != nil {
		return nil, translate.Guest{}, err
	}
	cfg := translate.ParseCfg(string(b))
	g := translate.GuestPolicy(cfg)
	if len(g.Devnames) == 0 && len(r.policy.Devnames) > 0 {
		g = r.policy
	}
	return cfg, g, nil
}

// readRadios reads which wifi-device each reported radio name stands for. The
// names are positions, so they change when a radio is switched on or off.
func (r *guestRuntime) readRadios() error {
	snap, err := r.ap.Collect()
	if err != nil {
		return err
	}
	if len(snap.Radios) == 0 && len(snap.OffRadios) == 0 {
		return errors.New("The AP reported no radios")
	}
	sections, phys := snap.RadioSections(), map[string]string{}
	if len(sections) == 0 && len(snap.Radios) > 0 {
		return errors.New("The wifi-devices of the radios are not known")
	}
	for _, x := range snap.Radios {
		if x.Section != "" {
			phys[x.Section] = cmp.Or(x.Phy, r.phys[x.Section])
		}
	}
	r.sections, r.phys = sections, phys
	return nil
}

// reloading: The Wi-Fi restarts now. netifd still reports the old names for a
// while, so names gives up none until all have been as UCI has them for a
// moment (calm).
func (r *guestRuntime) reloading() {
	r.settleBy, r.undoBy, r.unsettled, r.settledAt = now().Add(guestSettle), now().Add(guestUndo), time.Time{}, time.Time{}
}

// wifi reads the interfaces and lists the guest WLANs: The controller's, and
// those it had before until neither UCI nor the air has them. A rollback can
// bring these back. Without any of them it reads nothing.
func (r *guestRuntime) wifi(cfg translate.Cfg) (*openwrt.WifiState, []translate.VAP, error) {
	known := r.known
	for _, v := range translate.VAPs(cfg, r.sections) {
		// also when it is an ordinary WLAN now
		known = slices.DeleteFunc(slices.Clone(known), func(k translate.VAP) bool { return k.SSID == v.SSID && k.Device == v.Device })
		if v.Guest {
			known = append(known, v)
		}
	}
	if len(known)+len(r.guests) == 0 {
		return nil, nil, nil
	}
	st, err := r.ap.WifiState()
	if err != nil {
		return nil, nil, err
	}
	r.known = slices.DeleteFunc(known, func(k translate.VAP) bool { return now().After(r.undoBy) && !st.Has(k) })
	return st, known, nil
}

// names returns the interfaces for the guest rules. fresh: One of them is on
// the air and has no rules yet.
func (r *guestRuntime) names(cfg translate.Cfg) (ifs []string, fresh bool, err error) {
	st, vaps, err := r.wifi(cfg)
	if err != nil {
		return nil, false, err
	}
	var live, foreseen []string
	settled := true
	r.onAir, r.starting = nil, nil
	if st != nil {
		r.onAir, r.starting = st.GuestBSS(vaps)
		live, foreseen, settled = st.GuestIfnames(vaps, r.phys)
	}
	ifs = union(live, foreseen)
	// The names change without an apply too: By a schedule or by hand
	moved := !slices.Equal(live, r.live)
	r.live = live
	if (moved || !settled && r.unsettled.IsZero()) && !now().Before(r.settleBy) {
		r.settleBy = now().Add(guestSettle)
	}
	if !settled {
		r.settledAt = time.Time{}
		if r.unsettled.IsZero() {
			r.unsettled = now()
		}
	} else {
		r.unsettled = time.Time{}
		if moved || r.settledAt.IsZero() {
			r.settledAt = now()
		}
	}
	if r.loaded && st != nil && st.NoRadios() {
		ifs = r.guests // netifd restarts and says nothing about the names
	} else if !r.calm() || waitingForRadios {
		// While a plan is owed, the WLANs on the air can still be those of
		// the settings before, also when the radios are back.
		ifs = union(ifs, r.guests)
	} else {
		r.inherited = false
	}
	if r.waiting {
		ifs = union(ifs, []string{guestProbe})
	}
	return ifs, !subset(live, r.guests), nil
}

// every is the wait until the next look at the names.
func (r *guestRuntime) every() time.Duration {
	if !r.unsettled.IsZero() && now().Sub(r.unsettled) < guestWatch || !r.calm() || len(r.rejoin) > 0 && !r.cleared {
		return guestSoon
	}
	return guestEvery
}

// load installs the rules. On an error SetGuest has tried to cut ifs off.
// When that failed too, the AP has what it had before.
func (r *guestRuntime) load(ifs []string, g translate.Guest) error {
	cleared, err := r.ap.SetGuest(ifs, g)
	r.cleared = r.cleared || cleared
	r.loaded = err == nil || errors.Is(err, openwrt.ErrGuestGateway) || errors.Is(err, openwrt.ErrGuestPortalVLAN)
	if r.loaded || len(ifs) > 0 && !errors.Is(err, openwrt.ErrGuestOpen) {
		r.inRules(ifs)
		r.policy = g
	}
	// Without the gateway no guest gets a lease yet
	if !r.loaded || errors.Is(err, openwrt.ErrGuestGateway) {
		r.cleared = r.cleared || len(r.rejoin) > 0
	} else if r.cleared {
		r.cleared = false
		r.owe()
	}
	return err
}

// guestOwed: The guests of a WLAN are to be disconnected, until then. done are
// the interfaces where that is over.
type guestOwed struct {
	until time.Time
	done  []string
}

// owe notes the guest WLANs whose guests lost their bindings. They keep using
// their lease and would have no access until they renew it.
func (r *guestRuntime) owe() {
	vaps := slices.Concat(slices.Collect(maps.Keys(r.rejoin)), slices.Collect(maps.Values(r.onAir)), r.starting)
	r.rejoin = map[translate.VAP]guestOwed{}
	for _, v := range vaps {
		r.rejoin[v] = guestOwed{until: now().Add(guestRejoin)}
	}
}

// applied ends what before began, also when nothing was applied or it was
// rolled back. The time to disconnect guests starts now: A radar check can
// have taken longer.
func (r *guestRuntime) applied() {
	if r.applying {
		r.applying = false
		for v, o := range r.rejoin {
			o.until = now().Add(guestRejoin)
			r.rejoin[v] = o
		}
	}
}

// calm: netifd has reported the same guest interfaces, as UCI has them, for
// guestCalm, or there was no such time until settleBy. The kernel can rename an
// interface later than netifd reports it, and with some drivers the stations
// stay associated meanwhile.
func (r *guestRuntime) calm() bool {
	return !r.settledAt.IsZero() && now().Sub(r.settledAt) >= guestCalm || !now().Before(r.settleBy)
}

// disconnect makes the guests rejoin once after their DHCP bindings were
// cleared, when no apply is under way and the names have settled: A station
// that rejoins before a rename can get its lease where no rule sees it. Until
// guestRejoin a WLAN waits for its interface name, and for hostapd to have it.
func (r *guestRuntime) disconnect() {
	if len(r.rejoin) == 0 || r.applying || r.cleared || !r.loaded || !r.calm() {
		return
	}
	n, notes := 0, []string{}
	for v, o := range r.rejoin {
		late, wait, ifs := !now().Before(o.until), false, 0
		for iface, on := range r.onAir {
			if on != v {
				continue
			}
			ifs++
			if slices.Contains(o.done, iface) {
				continue
			}
			k, err := r.ap.KickGuests(iface, v.SSID)
			n += k
			if !late && (errors.Is(err, openwrt.ErrGuestNotServed) || errors.Is(err, openwrt.ErrGuestOtherSSID)) {
				wait = true
				continue
			}
			o.done = append(o.done, iface)
			if err != nil {
				notes = append(notes, iface+": "+err.Error())
			}
		}
		starting := ifs == 0 && slices.Contains(r.starting, v)
		switch {
		case wait || starting && !late:
			r.rejoin[v] = o
			continue
		case starting:
			notes = append(notes, fmt.Sprintf("%q: no interface name in time", v.SSID))
		case ifs == 0:
			notes = append(notes, fmt.Sprintf("%q: off or gone", v.SSID))
		}
		delete(r.rejoin, v)
	}
	slices.Sort(notes)
	why := strings.Join(notes, ", ")
	switch {
	case n > 0 && why != "":
		log.Printf("GUEST: The DHCP bindings were cleared, %d guests disconnected to ask for a lease again (%s)", n, why)
	case n > 0:
		log.Printf("GUEST: The DHCP bindings were cleared, %d guests disconnected to ask for a lease again", n)
	case why != "":
		log.Printf("GUEST: The DHCP bindings were cleared, nobody was disconnected (%s)", why)
	}
}

// inRules notes the interfaces that the rules name now.
func (r *guestRuntime) inRules(ifs []string) {
	if !slices.Equal(ifs, r.guests) {
		log.Printf("GUEST: The rules name %v now, before %v", ifs, r.guests)
	}
	r.guests = ifs
}

// synced follows every syncAP. When that found no radios, rules that are loaded
// stay as they are, with their bindings and grants, until the next plan. After
// a start there are none yet: They are tried again every guestRetry, as the
// next plan can take longer.
func (r *guestRuntime) synced() {
	if !waitingForRadios {
		r.sync()
	} else if r.apply && !r.loaded {
		r.keeps()
		r.failing, r.nextLook = true, now().Add(guestRetry)
	}
}

// keeps: While a plan is owed, rules that this run has not loaded stay. Their
// guest WLANs can be on the air, though the controller has none of them any
// more. Their names count as known from then on. Without a table there is
// nothing to lose.
func (r *guestRuntime) keeps() bool {
	if !waitingForRadios || r.loaded {
		return false
	}
	table, names, err := r.ap.GuestTable()
	r.guests = union(r.guests, names)
	r.inherited = r.inherited || len(names) > 0
	return err != nil || table
}

// learn finds the WLANs behind the names of an earlier run while they are still
// there. A rollback can bring them back.
func (r *guestRuntime) learn() {
	if !r.inherited {
		return
	}
	if st, err := r.ap.WifiState(); err == nil {
		r.known = append(r.known, st.WLANs(r.guests)...)
		r.inherited = false
	}
}

// foreign: The rules for ifs are from an earlier run, and there are no guest
// settings now (see config). New rules would not block the LAN, so the old ones
// stay while ifs are left.
func (r *guestRuntime) foreign(ifs []string, g translate.Guest) bool {
	return len(ifs) > 0 && len(g.Devnames) == 0
}

// before loads the rules ahead of an apply of p: For the guest interfaces
// there are and for the names that guest WLANs get by it. When these can
// neither get their rules nor be cut off, p keeps those guest WLANs off that
// it would bring on the air, until the rules load, and before returns true.
// No guest is disconnected until applied.
func (r *guestRuntime) before(p *translate.Result) (kept bool) {
	r.applying = true
	r.reloading()
	r.learn()
	cfg, g, err := r.config()
	if err == nil && len(g.Devnames) == 0 {
		return false
	}
	var st *openwrt.WifiState
	var vaps []translate.VAP
	if err == nil {
		err = r.readRadios()
	}
	if err == nil {
		st, vaps, err = r.wifi(cfg)
	}
	if err != nil {
		r.unreadable(false, g, err)
		return false
	}
	if st == nil {
		return false
	}
	r.onAir, r.starting = st.GuestBSS(vaps)
	live, foreseen, _ := st.GuestIfnames(vaps, r.phys)
	ifs := union(r.guests, union(live, union(foreseen, st.GuestIfnamesAfter(p.Ops, vaps, r.phys))))
	if len(ifs) == 0 || r.current(g) && slices.Equal(ifs, r.guests) {
		return false
	}
	err = r.load(ifs, g)
	if r.loaded {
		r.keptOff = nil
		return false
	}
	r.failed(false, "GUEST FAILED: %v", err)
	if !errors.Is(err, openwrt.ErrGuestOpen) || !r.ap.GuestBridge() {
		return false
	}
	secs := st.Uncovered(p.Ops, vaps, r.phys, r.guests)
	for _, sec := range secs {
		key := "wireless." + sec + ".disabled"
		p.Ops = slices.DeleteFunc(p.Ops, func(op translate.Op) bool { return op.Key == key })
		if !st.Off(sec) {
			p.Ops = append(p.Ops, translate.Op{Key: key, Value: "1"})
		}
		p.Schedules = slices.DeleteFunc(p.Schedules, func(s translate.Schedule) bool { return s.Section == sec })
	}
	kept = len(secs) > 0
	if kept {
		translate.SortOps(p.Ops)
		r.waiting, r.nextDue = true, time.Time{}
	}
	if kept && !slices.Equal(secs, r.keptOff) {
		log.Printf("GUEST: %v stay off: Their rules cannot be loaded, and they could not be cut off either. They are switched on when the rules load", secs)
	}
	r.keptOff = secs
	return kept
}

// due: The rules load again, so the guest WLANs that were kept off can go on.
// When that apply fails, the next one is due after guestUndo.
func (r *guestRuntime) due() bool {
	if !r.waiting || !r.loaded || now().Before(r.nextDue) {
		return false
	}
	r.nextDue = now().Add(guestUndo)
	return true
}

// current: The rules on the AP are those of g.
func (r *guestRuntime) current(g translate.Guest) bool {
	return r.loaded && reflect.DeepEqual(g, r.policy)
}

// unreadable: err hides the settings or the interfaces. Rules of the same
// settings stay. Otherwise the guest interfaces known from before are cut
// off until a retry works.
func (r *guestRuntime) unreadable(retry bool, g translate.Guest, err error) {
	r.failed(retry, "guest: %v", err)
	if !r.apply {
		return
	}
	r.failing, r.nextLook = true, now().Add(guestRetry)
	if r.keeps() || len(r.guests) == 0 || r.current(g) {
		return
	}
	r.loaded = false
	if err := r.ap.CloseGuest(r.guests); err != nil {
		r.failed(retry, "GUEST FAILED: Cutting the guests off: %v", err)
	}
}

// track gives the loaded rules the present names of the guest interfaces.
// The other rules and the DHCP bindings stay as they are. Rules that failed
// to load are loaded.
func (r *guestRuntime) track() (changed bool) {
	cfg, g, err := r.config()
	if !r.apply || err != nil {
		return false
	}
	ifs, fresh, err := r.names(cfg)
	if err != nil {
		return false // the names in force stay
	}
	changed = r.rename(ifs, g, fresh)
	r.disconnect()
	return changed
}

func (r *guestRuntime) rename(ifs []string, g translate.Guest, fresh bool) bool {
	if slices.Equal(ifs, r.guests) && (r.loaded || len(ifs) == 0) || r.foreign(ifs, g) {
		return false
	}
	if r.loaded && len(r.guests) > 0 {
		err := r.ap.SetGuestIfs(ifs, fresh)
		if err == nil {
			r.inRules(ifs)
			if !fresh {
				return true
			}
			// the learned sets are empty: load adds the known servers again
			r.cleared = true
		} else {
			r.failed(true, "GUEST FAILED: %v", err)
		}
	}
	if len(ifs) == 0 {
		return true // sync removes the table. A rollback may need it until then
	}
	if err := r.load(ifs, g); !r.loaded {
		r.failed(true, "GUEST FAILED: %v", err)
	}
	return true
}

// follow waits for d while the Wi-Fi restarts and tracks the names.
func (r *guestRuntime) follow(d time.Duration) {
	end := now().Add(d)
	for ; d > 0 && now().Before(end); d -= time.Second {
		sleep(min(d, time.Second))
		r.track()
	}
}

// restore adds the names from before an apply, ahead of its rollback.
func (r *guestRuntime) restore(names []string) {
	r.reloading()
	r.rename(union(r.guests, names), r.policy, false)
}

// look runs from tick. It tries a failed sync again and follows names that
// change without the daemon (a WLAN schedule, a Wi-Fi restart by hand).
func (r *guestRuntime) look() {
	if !r.apply || now().Before(r.nextLook) {
		return
	}
	if r.failing || r.track() {
		r.syncGuests(true) // a new interface may need the gateway or a VLAN
		r.refreshGrants(false)
	}
	if !r.failing {
		r.nextLook = now().Add(r.every())
	}
}

func subset(a, b []string) bool {
	return !slices.ContainsFunc(a, func(s string) bool { return !slices.Contains(b, s) })
}

// union merges name lists, sorted and without doubles.
func union(a, b []string) []string {
	out := slices.Concat(a, b)
	slices.Sort(out)
	return slices.Compact(out)
}
