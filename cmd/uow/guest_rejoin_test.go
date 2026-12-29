// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
	"github.com/antoniocosta/unifi-openwrt/internal/translate"
	"github.com/antoniocosta/unifi-openwrt/internal/unifiapi"
)

func (a *fakeGuestAP) wantKicks(t *testing.T, what string, want ...string) {
	t.Helper()
	if !slices.Equal(a.kicks, want) {
		t.Errorf("%s: disconnected %q, want %q", what, a.kicks, want)
	}
	a.kicks = nil
}

// rejoinTest is guestTest on a clock that follow and wait move on.
type rejoinTest struct {
	*guestRuntime
	ap  *fakeGuestAP
	at  time.Time
	log *bytes.Buffer
}

func newRejoinTest(t *testing.T, wifi ...string) *rejoinTest {
	t.Helper()
	r, ap := guestTest(t, wifi...)
	x := &rejoinTest{r, ap, time.Unix(1e9, 0), captureLog(t)}
	now = func() time.Time { return x.at }
	sleep = func(d time.Duration) { x.at = x.at.Add(d) }
	t.Cleanup(func() { now = time.Now })
	ap.kicked = 1
	return x
}

// wait is the main loop.
func (x *rejoinTest) wait(d time.Duration) {
	for end := x.at.Add(d); x.at.Before(end); {
		x.at = x.at.Add(time.Second)
		x.tick()
	}
}

// clearing is a sync that clears the bindings.
func (x *rejoinTest) clearing() {
	x.ap.clears = true
	x.sync()
	x.ap.clears = false
}

func (x *rejoinTest) logged(t *testing.T, what string, want ...string) {
	t.Helper()
	var got []string
	for l := range strings.Lines(x.log.String()) {
		if _, l, ok := strings.Cut(l, "The DHCP bindings were cleared, "); ok {
			got = append(got, strings.TrimSpace(l))
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s: logged %q, want %q", what, got, want)
	}
	x.log.Reset()
}

const oneGone = "1 guests disconnected to ask for a lease again"

// Guests are disconnected when their bindings were cleared and netifd has
// had the same names for a while, and only then.
func TestGuestRejoin(t *testing.T) {
	x := newRejoinTest(t, "a Home phy0-ap0", "g Guests phy0-ap1")
	x.clearing()
	x.wait(guestCalm - time.Second)
	x.ap.wantKicks(t, "the first rules, too soon")
	x.wait(3 * time.Second)
	x.ap.wantKicks(t, "the first rules", "phy0-ap1 Guests")
	x.logged(t, "the first rules", oneGone)
	x.sync()
	x.wait(5 * time.Minute)
	x.ap.wantKicks(t, "an identical sync")
	x.logged(t, "an identical sync")
	if len(x.rejoin) != 0 {
		t.Errorf("kept %v", x.rejoin)
	}
	x.ap.kickErr = errors.New("no ubus")
	x.clearing()
	x.wait(5 * time.Minute)
	x.ap.wantKicks(t, "a failure is not tried again", "phy0-ap1 Guests")
	x.logged(t, "a failure", oneGone+" (phy0-ap1: no ubus)")
}

// The order of events that was seen on hardware: The ordinary WLAN ahead of the
// guest WLAN is paused. Its interface is there without rules when both names
// get them, so the bindings are cleared before the apply.
func TestGuestRejoinRename(t *testing.T) {
	x := newRejoinTest(t, "a Home phy0-ap0", "b Office phy0-ap1", "g Guests phy0-ap2")
	x.sync()
	x.wait(time.Minute)
	x.ap.calls, x.ap.clears = nil, true
	x.log.Reset()
	x.before(plan1(setOp("b.disabled", "1")))
	x.ap.clears = false
	x.ap.want(t, "before the apply", "load phy0-ap1 phy0-ap2")
	x.ap.wifi = []string{"a Home phy0-ap0", "b Office off:phy0-ap1", "g Guests phy0-ap2"}
	x.follow(3 * time.Second)
	x.ap.wantKicks(t, "before the reload")
	// netifd has the new name. The kernel can still have the old one
	x.ap.wifi = []string{"a Home phy0-ap0", "b Office off", "g Guests phy0-ap1"}
	x.follow(guestCalm)
	x.ap.want(t, "the old name is kept")
	if !slices.Contains(x.guests, "phy0-ap2") {
		t.Errorf("rules on %v", x.guests)
	}
	x.follow(time.Second)
	x.ap.want(t, "5 s after netifd settled", "names phy0-ap1")
	x.follow(11 * time.Second)
	x.ap.wantKicks(t, "while the apply is checked")
	x.applied()
	x.sync()
	x.ap.wantKicks(t, "after the apply", "phy0-ap1 Guests")
	x.sync()
	x.wait(5 * time.Minute)
	x.ap.wantKicks(t, "later")
	names := 0
	for l := range strings.Lines(x.log.String()) {
		if strings.Contains(l, "GUEST: The rules name [phy0-ap1] now, before [phy0-ap1 phy0-ap2]") {
			names++
		}
	}
	if names != 1 {
		t.Errorf("the change of names is logged %d times:\n%s", names, x.log)
	}
	x.logged(t, "rename", oneGone)

	// The other direction clears nothing
	x.before(plan1(setOp("b.disabled", "0")))
	x.ap.wifi = []string{"a Home phy0-ap0", "b Office phy0-ap1", "g Guests phy0-ap2"}
	x.follow(20 * time.Second)
	x.applied()
	x.sync()
	x.wait(5 * time.Minute)
	x.ap.wantKicks(t, "the other direction")
	x.logged(t, "the other direction")
}

// A name that nobody foresaw had no rules: SetGuestIfs empties the learned
// sets. Two clearings before the guests are disconnected are one.
func TestGuestRejoinMerged(t *testing.T) {
	x := newRejoinTest(t, "g Guests phy0-ap0")
	x.sync()
	x.wait(time.Minute)
	x.ap.calls = nil
	x.clearing()
	x.ap.wantKicks(t, "names that are old", "phy0-ap0 Guests")
	x.ap.wifi = []string{"g Guests guest0"}
	x.nextLook = time.Time{}
	x.wait(3 * time.Second)
	x.clearing()
	x.ap.want(t, "a new name", "load phy0-ap0", "forget, names guest0 phy0-ap0", "load guest0 phy0-ap0", "load guest0 phy0-ap0", "load guest0 phy0-ap0")
	x.wait(5 * time.Minute)
	x.ap.wantKicks(t, "a name that nobody foresaw", "guest0 Guests")
}

// netifd never gets to what UCI says: The guests are disconnected at the end
// of the wait.
func TestGuestRejoinNeverSettled(t *testing.T) {
	x := newRejoinTest(t, "g Guests phy0-ap0", "b Home -")
	x.clearing()
	x.wait(guestSettle - 2*time.Second)
	x.ap.wantKicks(t, "before the bound")
	x.wait(4 * time.Second)
	x.ap.wantKicks(t, "at the bound", "phy0-ap0 Guests")
	x.wait(5 * time.Minute)
	x.ap.wantKicks(t, "later")
}

// netifd goes back and forth: The time without a change starts over.
func TestGuestRejoinInterrupted(t *testing.T) {
	x := newRejoinTest(t, "g Guests phy0-ap0")
	x.clearing()
	x.at = x.at.Add(3 * time.Second)
	x.ap.wifi = []string{"g Guests -"}
	x.track()
	x.at = x.at.Add(time.Second)
	x.ap.wifi = []string{"g Guests phy0-ap0"}
	x.track()
	x.at = x.at.Add(guestCalm - time.Second)
	x.track()
	x.ap.wantKicks(t, "4 s without a change")
	x.at = x.at.Add(time.Second)
	x.track()
	x.ap.wantKicks(t, "5 s without a change", "phy0-ap0 Guests")
}

// netifd reports another name, or a WLAN that starts, long after all was
// settled and without an apply. The wait begins then.
func TestGuestRejoinLater(t *testing.T) {
	x := newRejoinTest(t, "g Guests phy0-ap0")
	x.sync()
	x.wait(time.Minute)
	x.ap.wifi = []string{"b Home phy0-ap0", "g Guests phy0-ap1"}
	x.clearing()
	x.at = x.at.Add(guestCalm - time.Second)
	x.track()
	x.ap.wantKicks(t, "4 s after another name")
	if !slices.Contains(x.guests, "phy0-ap0") {
		t.Errorf("the old name is gone: %v", x.guests)
	}
	x.wait(3 * time.Second)
	x.ap.wantKicks(t, "5 s after another name", "phy0-ap1 Guests")
	x.wait(time.Minute)
	x.ap.wifi = append(x.ap.wifi, "c Office -")
	x.clearing()
	x.wait(guestSettle - 2*time.Second)
	x.ap.wantKicks(t, "a WLAN starts")
	x.wait(4 * time.Second)
	x.ap.wantKicks(t, "it never comes up", "phy0-ap1 Guests")
}

// The bound counts from the reload, whatever netifd reports after it.
func TestGuestSettleBound(t *testing.T) {
	x := newRejoinTest(t, "b Home phy0-ap0", "g Guests phy0-ap1")
	x.sync()
	x.reloading()
	by := x.settleBy
	x.ap.wifi = []string{"b Home -", "g Guests phy0-ap0"}
	x.follow(20 * time.Second)
	if !x.settleBy.Equal(by) {
		t.Errorf("moved by %v", x.settleBy.Sub(by))
	}
}

// What bounds the memory, and what a clearing keeps of an earlier one.
func TestGuestOwed(t *testing.T) {
	x := newRejoinTest(t, "g Guests phy0-ap0", "b Home -")
	x.clearing()
	v := translate.VAP{SSID: "Guests", Device: "radio0"}
	until := x.rejoin[v].until
	x.at = x.at.Add(time.Second)
	x.applied()
	if !x.rejoin[v].until.Equal(until) {
		t.Error("a sync without an apply gives more time")
	}
	x.onAir, x.starting = map[string]translate.VAP{}, nil
	x.owe()
	if o, ok := x.rejoin[v]; !ok || !o.until.After(until) {
		t.Errorf("a guest WLAN that is gone for a moment is forgotten: %v", x.rejoin)
	}
	// Without the gateway there is nothing to hurry for
	x.ap.setErr = openwrt.ErrGuestGateway
	x.ap.wifi = []string{"g Guests phy0-ap0"}
	x.sync()
	x.wait(time.Minute)
	if d := x.every(); d != guestEvery || len(x.rejoin) == 0 {
		t.Errorf("without the gateway a look every %v, owed %v", d, x.rejoin)
	}
}

// The apply fails and is rolled back. The guests are disconnected once, on the
// name that they have in the end.
func TestGuestRejoinRolledBack(t *testing.T) {
	old := []string{"b Office phy0-ap0", "g Guests phy0-ap1"}
	x := newRejoinTest(t, old...)
	x.sync()
	x.wait(time.Minute)
	names := x.guests
	x.ap.clears = true
	x.before(plan1(setOp("b.disabled", "1")))
	x.ap.clears = false
	names = union(names, x.guests)
	x.ap.wifi = []string{"b Office off", "g Guests phy0-ap0"}
	x.follow(50 * time.Second)
	x.restore(names)
	x.ap.wifi = old
	x.reloading()
	x.follow(3 * time.Second)
	x.applied()
	x.sync()
	x.ap.wantKicks(t, "the names are not settled")
	x.wait(5 * time.Minute)
	x.ap.wantKicks(t, "rolled back", "phy0-ap1 Guests")
	if !slices.Equal(x.guests, []string{"phy0-ap1"}) {
		t.Errorf("rules on %v", x.guests)
	}
}

// A radar check takes longer than guestRejoin. That counts from the end of the
// apply.
func TestGuestRejoinAfterRadarCheck(t *testing.T) {
	x := newRejoinTest(t, "b Office phy0-ap0", "g Guests phy0-ap1")
	x.sync()
	x.wait(time.Minute)
	x.ap.clears = true
	x.before(plan1(setOp("b.disabled", "1")))
	x.ap.clears = false
	x.ap.wifi = []string{"b Office off", "g Guests phy0-ap0"}
	x.ap.kicked, x.ap.kickErr = 0, openwrt.ErrGuestNotServed
	x.follow(guestRejoin + 30*time.Second)
	x.ap.wantKicks(t, "during the apply")
	x.applied()
	x.sync()
	x.wait(guestRejoin - 10*time.Second)
	x.ap.kicks = nil
	x.logged(t, "hostapd is not ready")
	x.ap.kicked, x.ap.kickErr = 1, nil
	x.wait(3 * time.Second)
	x.ap.wantKicks(t, "hostapd is ready", "phy0-ap0 Guests")
	x.logged(t, "hostapd is ready", oneGone)
}

// hostapd registers later than netifd reports the name, or still has the
// ordinary WLAN there. That is no answer until guestRejoin, then one line.
func TestGuestRejoinHostapdLate(t *testing.T) {
	for _, why := range []error{openwrt.ErrGuestNotServed, openwrt.ErrGuestOtherSSID} {
		x := newRejoinTest(t, "g Guests phy0-ap0")
		x.ap.kicked, x.ap.kickErr = 0, why
		x.clearing()
		x.wait(20 * time.Second)
		if len(x.ap.kicks) < 5 {
			t.Errorf("%v: tried %d times", why, len(x.ap.kicks))
		}
		x.ap.kicks, x.ap.kicked, x.ap.kickErr = nil, 1, nil
		x.wait(time.Minute)
		x.ap.wantKicks(t, "ready", "phy0-ap0 Guests")
		x.logged(t, "ready", oneGone)

		x.ap.kicked, x.ap.kickErr = 0, why
		x.clearing()
		x.wait(guestRejoin + 10*time.Second)
		x.logged(t, "never ready", "nobody was disconnected (phy0-ap0: "+why.Error()+")")
		x.ap.kicks = nil
		x.wait(time.Minute)
		x.ap.wantKicks(t, "given up")
	}
}

// When nobody was disconnected the log says why.
func TestGuestRejoinNobody(t *testing.T) {
	x := newRejoinTest(t, "g Guests phy0-ap0")
	x.ap.kicked, x.ap.kickErr = 0, openwrt.ErrGuestNone
	x.clearing()
	x.wait(time.Minute)
	x.ap.wantKicks(t, "no stations", "phy0-ap0 Guests")
	x.logged(t, "no stations", "nobody was disconnected (phy0-ap0: no stations)")
}

// Without the gateway guests get no lease, so they are disconnected when it is
// there. When the rules did not load it is the next load that does.
func TestGuestRejoinWaits(t *testing.T) {
	for _, fail := range []error{openwrt.ErrGuestGateway, errors.New("nft: busy"), openwrt.ErrGuestOpen} {
		x := newRejoinTest(t, "g Guests phy0-ap0")
		x.clearing()
		x.ap.setErr = fail
		x.sync()
		x.wait(guestRejoin + time.Minute)
		x.ap.wantKicks(t, fail.Error())
		x.logged(t, fail.Error())
		x.ap.setErr = nil
		x.sync()
		x.wait(time.Minute)
		x.ap.wantKicks(t, "loaded after: "+fail.Error(), "phy0-ap0 Guests")
	}
}

// A guest WLAN that has no interface name when the bindings are cleared has its
// guests disconnected when it gets one, once and not much later.
func TestGuestRejoinStarting(t *testing.T) {
	const named = "g Guests phy0-ap0"
	for _, tc := range []struct {
		name string
		wait time.Duration
		wifi string // after that
		kick bool
		log  string
	}{
		{"named soon", 10 * time.Second, named, true, oneGone},
		{"named just in time", guestRejoin - 10*time.Second, named, true, oneGone},
		{"named too late", guestRejoin + 4*time.Second, named, false, `nobody was disconnected ("Guests": no interface name in time)`},
		{"switched off meanwhile", time.Second, "g Guests off", false, `nobody was disconnected ("Guests": off or gone)`},
		{"gone meanwhile", time.Second, "g Home -", false, `nobody was disconnected ("Guests": off or gone)`},
		{"an ordinary WLAN gets the name", time.Second, "g Home phy0-ap0", false, `nobody was disconnected ("Guests": off or gone)`},
	} {
		x := newRejoinTest(t, "g Guests -")
		x.clearing()
		x.wait(tc.wait)
		x.ap.wantKicks(t, tc.name+": no name yet")
		x.ap.wifi = []string{tc.wifi}
		x.wait(time.Minute)
		var want []string
		if tc.kick {
			want = []string{"phy0-ap0 Guests"}
		}
		x.ap.wantKicks(t, tc.name, want...)
		x.logged(t, tc.name, tc.log)
	}
}

// Of two guest WLANs one has no name yet. Each is disconnected once.
func TestGuestRejoinEach(t *testing.T) {
	x := newRejoinTest(t, "g Guests phy0-ap0", "h Visitors -")
	x.known = []translate.VAP{{SSID: "Visitors", Device: "radio0", Guest: true}}
	x.clearing()
	x.wait(guestSettle + 5*time.Second)
	x.ap.wantKicks(t, "the one with a name", "phy0-ap0 Guests")
	x.ap.wifi = []string{"g Guests phy0-ap0", "h Visitors phy0-ap1"}
	x.wait(time.Minute)
	x.ap.wantKicks(t, "the other one", "phy0-ap1 Visitors")
}

// Two interfaces of one WLAN, and hostapd has one of them late. The first is
// not disconnected again.
func TestGuestRejoinTwoInterfaces(t *testing.T) {
	x := newRejoinTest(t, "g Guests phy0-ap0", "h Guests phy0-ap1")
	x.clearing()
	for v, o := range x.rejoin {
		o.done = []string{"phy0-ap0"}
		x.rejoin[v] = o
	}
	x.wait(time.Minute)
	x.ap.wantKicks(t, "the late one", "phy0-ap1 Guests")
}

// Without guest WLANs nothing of an earlier reading is left.
func TestGuestRejoinNone(t *testing.T) {
	r, _ := guestTest(t)
	r.onAir = map[string]translate.VAP{"phy0-ap0": {SSID: "Guests", Device: "radio0"}}
	r.starting = []translate.VAP{{SSID: "Guests", Device: "radio0"}}
	if _, _, err := r.names(nil); err != nil || r.onAir != nil || r.starting != nil {
		t.Error(r.onAir, r.starting, err)
	}
}

// Every way out of syncAP ends the apply, also the first ones.
func TestGuestAppliedAlways(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	_, body, _ := strings.Cut(string(b), "\nfunc syncAP(")
	head, _, ok := strings.Cut(body, "return")
	if !ok || !strings.Contains(head, "\tdefer guests.applied()\n") {
		t.Error("syncAP can return without applied")
	}
	r, _ := guestTest(t, "g Guests phy0-ap0")
	r.before(plan1())
	if !r.applying {
		t.Fatal("before does not begin an apply")
	}
	syncAP(openwrt.NewFuncClient(func(string, []byte) ([]byte, error) { return nil, errors.New("no AP") }), r, filepath.Join(t.TempDir(), "none"), false, nil, unifiapi.Health{}, "", nil)
	if r.applying {
		t.Error("syncAP failed and the apply goes on")
	}
}
