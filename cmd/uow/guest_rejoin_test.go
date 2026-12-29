// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
	"github.com/antoniocosta/unifi-openwrt/internal/translate"
)

func (a *fakeGuestAP) wantKicks(t *testing.T, what string, want ...string) {
	t.Helper()
	if !slices.Equal(a.kicks, want) {
		t.Errorf("%s: disconnected %q, want %q", what, a.kicks, want)
	}
	a.kicks = nil
}

// Guests are disconnected when their bindings were cleared, and only then.
func TestGuestRejoin(t *testing.T) {
	r, ap := guestTest(t, "a Home phy0-ap0", "g Guests phy0-ap1")
	ap.clears = true
	r.sync()
	ap.wantKicks(t, "the first rules", "load phy0-ap1: map[phy0-ap1:Guests]")
	ap.clears = false
	r.sync()
	r.nextLook = time.Time{}
	r.tick()
	ap.wantKicks(t, "an identical sync")
	ap.clears = true
	ap.kickErr = errors.New("no ubus")
	r.sync()
	ap.wantKicks(t, "a failure is not tried again", "load phy0-ap1: map[phy0-ap1:Guests]")
	ap.clears = false
	r.sync()
	ap.wantKicks(t, "after the failure")
}

// The rules before an apply also name an interface that an ordinary WLAN
// still has. Its stations stay.
func TestGuestRejoinUncovered(t *testing.T) {
	r, ap := guestTest(t, "a Home phy0-ap0", "g Guests phy0-ap1")
	r.sync()
	r.onAir = nil // before reads for itself
	ap.calls, ap.clears = nil, true
	r.before(plan1(setOp("a.disabled", "1")))
	ap.wantKicks(t, "before", "load phy0-ap0 phy0-ap1: map[phy0-ap1:Guests]")
	ap.clears = false
	ap.wifi = []string{"a Home off", "g Guests phy0-ap0"}
	r.follow(3 * time.Second)
	r.sync()
	ap.wantKicks(t, "renamed as foreseen")
	// A name without rules: SetGuestIfs empties the learned sets
	ap.wifi = []string{"a Home off", "g Guests guest0"}
	r.follow(3 * time.Second)
	r.sync()
	ap.wantKicks(t, "a name that nobody foresaw", "load guest0 phy0-ap0: map[guest0:Guests]")
}

// Without the gateway guests get no lease, so they are disconnected when it is
// there. When the rules did not load it is the next load that does.
func TestGuestRejoinWaits(t *testing.T) {
	for _, fail := range []error{openwrt.ErrGuestGateway, errors.New("nft: busy")} {
		r, ap := guestTest(t, "g Guests phy0-ap0")
		ap.clears, ap.setErr = true, fail
		r.sync()
		ap.wantKicks(t, fail.Error())
		ap.clears, ap.setErr = false, nil
		r.sync()
		r.sync()
		ap.wantKicks(t, "loaded after: "+fail.Error(), "load phy0-ap0: map[phy0-ap0:Guests]")
	}
}

// A failure is one line in the log.
func TestGuestRejoinLog(t *testing.T) {
	r, ap := guestTest(t, "g Guests phy0-ap0")
	logged := captureLog(t)
	ap.clears, ap.kickErr = true, errors.New("phy0-ap0: Not found")
	r.sync()
	if n := strings.Count(logged.String(), "phy0-ap0: Not found\n"); n != 1 {
		t.Errorf("%d lines:\n%s", n, logged)
	}
}

// clock replaces the time and returns a function that moves it on.
func clock(t *testing.T) func(time.Duration) {
	at := time.Now()
	now = func() time.Time { return at }
	t.Cleanup(func() { now = time.Now })
	return func(d time.Duration) { at = at.Add(d) }
}

// A guest WLAN that has no interface name when the bindings are cleared has its
// guests disconnected when it gets one, once and not much later.
func TestGuestRejoinStarting(t *testing.T) {
	const named = "g Guests phy0-ap0"
	for _, tc := range []struct {
		name string
		wait time.Duration
		wifi []string // after the clearing, one reading each
		want []string // by the next readings
	}{
		{"named soon", 10 * time.Second, []string{"g Guests -", named, named}, []string{"load phy0-ap0: map[phy0-ap0:Guests]"}},
		{"named just in time", guestRejoin - time.Second, []string{named, named}, []string{"load phy0-ap0: map[phy0-ap0:Guests]"}},
		{"named too late", guestRejoin, []string{named, named}, nil},
		{"switched off meanwhile", time.Second, []string{"g Guests off", named}, nil},
		{"gone meanwhile", time.Second, []string{"g Home -", named}, nil},
		{"an ordinary WLAN gets the name", time.Second, []string{"g Home phy0-ap0"}, nil},
	} {
		r, ap := guestTest(t, "g Guests -")
		advance := clock(t)
		ap.clears = true
		r.sync()
		ap.clears = false
		ap.wantKicks(t, tc.name+": no name yet")
		advance(tc.wait)
		for _, w := range tc.wifi {
			ap.wifi = []string{w}
			r.track()
		}
		ap.wantKicks(t, tc.name, tc.want...)
	}
}

// Of two guest WLANs one has no name yet. Each is disconnected once.
func TestGuestRejoinEach(t *testing.T) {
	r, ap := guestTest(t, "g Guests phy0-ap0", "h Visitors -")
	r.known = []translate.VAP{{SSID: "Visitors", Device: "radio0", Guest: true}}
	ap.clears = true
	r.sync()
	ap.clears = false
	ap.wantKicks(t, "the one with a name", "load phy0-ap0 phy0-ap1: map[phy0-ap0:Guests]")
	ap.wifi = []string{"g Guests phy0-ap0", "h Visitors phy0-ap1"}
	r.sync()
	r.sync()
	r.track()
	ap.wantKicks(t, "the other one", "load phy0-ap0 phy0-ap1: map[phy0-ap1:Visitors]")
}

// After a failed load the wait starts over with the load that works.
func TestGuestRejoinClosed(t *testing.T) {
	r, ap := guestTest(t, "g Guests -")
	ap.clears = true
	r.sync()
	ap.clears, ap.setErr = false, errors.New("nft: busy")
	ap.wifi = []string{"g Guests phy0-ap0"}
	r.sync()
	ap.wantKicks(t, "guests are cut off")
}

// The gateway is lost before a guest WLAN gets its name. Its guests are
// disconnected once, when the gateway is back.
func TestGuestRejoinGatewayLost(t *testing.T) {
	r, ap := guestTest(t, "g Guests -")
	ap.clears = true
	r.sync()
	ap.setErr = openwrt.ErrGuestGateway
	ap.wifi = []string{"g Guests phy0-ap0"}
	r.sync()
	r.track()
	ap.wantKicks(t, "no gateway")
	ap.setErr = nil
	r.sync()
	ap.clears = false
	r.sync()
	ap.wantKicks(t, "the gateway is back", "load phy0-ap0: map[phy0-ap0:Guests]")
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
