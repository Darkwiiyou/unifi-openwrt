// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/antoniocosta/unifi-openwrt/internal/device"
	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const guestMAC = "02:00:00:00:00:03"

var guestStation = openwrt.GuestStation{Iface: "phy0-ap0", Boot: "boot1", Since: "12.456s", IP: netip.MustParseAddr("192.0.2.3")}

func (a *fakeGuestAP) GuestGateway([]string) error {
	a.looks++
	a.steps = append(a.steps, "look")
	return a.guestErr
}
func (a *fakeGuestAP) GuestStations() (map[string]openwrt.GuestStation, []string, error) {
	up := a.up
	if up == nil {
		up = []string{"phy0-ap0", "phy1-ap0"}
	}
	return a.stations, up, a.readErr
}
func (a *fakeGuestAP) SetGuestGrants(grants map[string]openwrt.GuestGrant) error {
	if len(grants) > 0 {
		a.grants++
	} else {
		a.cleared++
	}
	a.steps = append(a.steps, "grant")
	a.installed = grants
	return a.grantErr
}

func TestGuestBinding(t *testing.T) {
	for _, change := range []string{"disconnect", "boot", "iface", "since", "ip", "legacy", "controller revoke"} {
		t.Run(change, func(t *testing.T) {
			r, ap := newGuestRuntime(t, true)
			guestReply(t, r, device.Reply{Type: "setparam", SystemCfg: guestConfig})
			path := filepath.Join(r.session.StateDir, "state.json")
			req := portalRequest{ctx: context.Background(), guest: device.PortalGuest{MAC: guestMAC, Expire: time.Now().Unix() + 600}, peer: guestStation.IP, result: make(chan bool, 1)}
			r.authorize(req, path)
			if !<-req.result || len(ap.installed) != 1 {
				t.Fatal("missing login")
			}
			r.session.S.GuestBindings = nil
			st, found, err := device.Load(path)
			if err != nil || !found || st.GuestBindings[guestMAC] != guestStation.ID() {
				t.Fatal("binding not saved", err)
			}
			r.session.S = st
			r.sync()
			if len(ap.installed) != 1 {
				t.Fatal("unchanged association lost")
			}
			copy := guestStation
			switch change {
			case "boot":
				copy.Boot = "boot2"
			case "iface":
				copy.Iface = "phy1-ap0"
				r.ifaces = append(r.ifaces, copy.Iface)
			case "since":
				copy.Since = "13.001s"
			case "ip":
				copy.IP = copy.IP.Next()
			case "legacy":
				r.session.S.GuestBindings = nil
			case "controller revoke":
				delete(r.session.S.Guests, guestMAC)
				delete(r.session.S.GuestBindings, guestMAC)
			}
			ap.stations[guestMAC] = copy
			if change == "disconnect" {
				delete(ap.stations, guestMAC)
			}
			r.refreshGrants(true)
			if len(ap.installed) != 0 || len(r.session.S.Guests) != 0 || len(r.session.S.GuestBindings) != 0 {
				t.Fatal("stale guest retained")
			}
		})
	}
}

func TestGuestBindingPeer(t *testing.T) {
	r, ap := newGuestRuntime(t, true)
	guestReply(t, r, device.Reply{Type: "setparam", SystemCfg: guestConfig})
	req := portalRequest{ctx: context.Background(), guest: device.PortalGuest{MAC: guestMAC, Expire: time.Now().Unix() + 600}, peer: guestStation.IP.Next(), result: make(chan bool, 1)}
	r.authorize(req, filepath.Join(r.session.StateDir, "state.json"))
	if <-req.result || ap.grants != 0 {
		t.Fatal("accepted wrong peer")
	}
	r.session.S.Guests = map[string]int64{guestMAC: req.guest.Expire}
	runAction(nil, "guest-auth:"+guestMAC, r)
	if len(ap.installed) != 1 {
		t.Fatal("missing controller grant")
	}
	delete(r.session.S.Guests, guestMAC)
	delete(r.session.S.GuestBindings, guestMAC)
	runAction(nil, "guest-unauth:"+guestMAC, r)
	if len(ap.installed) != 0 {
		t.Fatal("stale controller grant")
	}
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	old := log.Writer()
	log.SetOutput(&b)
	t.Cleanup(func() { log.SetOutput(old) })
	return &b
}

// A failed read or nft run costs nobody the login.
func TestGuestRefreshFailure(t *testing.T) {
	r, ap := newGuestRuntime(t, true)
	guestReply(t, r, device.Reply{Type: "setparam", SystemCfg: guestConfig})
	logged := captureLog(t)
	end := time.Now().Unix() + 600
	r.session.S.Guests = map[string]int64{guestMAC: end}
	r.session.S.GuestBindings = map[string]string{guestMAC: guestStation.ID()}
	r.saveBindings()
	stored := func() bool {
		st, found, err := device.Load(filepath.Join(r.session.StateDir, "state.json"))
		return err == nil && found && r.session.S.Guests[guestMAC] == end && r.session.S.GuestBindings[guestMAC] == guestStation.ID() &&
			st.Guests[guestMAC] == end && st.GuestBindings[guestMAC] == guestStation.ID()
	}
	for _, fail := range []struct{ read, grant error }{{read: errors.New("ubus: not found")}, {grant: errors.New("nft: busy")}} {
		ap.installed, ap.readErr, ap.grantErr, ap.cleared = nil, fail.read, fail.grant, 0
		logged.Reset()
		for range 3 {
			r.tick()
		}
		if !stored() {
			t.Fatalf("%+v dropped the guest", fail)
		}
		if n := strings.Count(logged.String(), "refreshing guest grants"); n != 1 {
			t.Fatalf("logged %d times:\n%s", n, logged)
		}
		// The grants on the AP lapse by themselves
		if ap.cleared != 0 {
			t.Fatalf("%+v took the grants away", fail)
		}
		// The browser comes again: No grant is live, so no "connected"
		req := portalRequest{ctx: context.Background(), guest: device.PortalGuest{MAC: guestMAC, Expire: end}, peer: guestStation.IP, result: make(chan bool, 1)}
		r.authorize(req, filepath.Join(r.session.StateDir, "state.json"))
		if <-req.result {
			t.Fatalf("%+v: a lapsed login was called connected", fail)
		}
		// The controller authorizes a guest that is logged in already
		runAction(nil, "guest-auth:"+guestMAC, r)
		if !stored() {
			t.Fatalf("%+v: a repeated authorization dropped the guest", fail)
		}
		ap.readErr, ap.grantErr = nil, nil
		r.tick()
		if len(ap.installed) != 1 || !stored() {
			t.Fatalf("%+v: access not restored", fail)
		}
	}
	// A removed guest loses access at once, also when the read fails
	ap.readErr = errors.New("ubus: not found")
	delete(r.session.S.Guests, guestMAC)
	delete(r.session.S.GuestBindings, guestMAC)
	runAction(nil, "guest-unauth:"+guestMAC, r)
	if len(ap.installed) != 0 {
		t.Fatal("removed guest kept its grant")
	}
}

// A new login that is about to expire is refused, not reported as granted.
func TestGuestBindShort(t *testing.T) {
	r, ap := newGuestRuntime(t, true)
	guestReply(t, r, device.Reply{Type: "setparam", SystemCfg: guestConfig})
	if err := r.bind(guestMAC, time.Now().Unix(), netip.Addr{}); err == nil || ap.grants != 0 {
		t.Fatal("expired grant accepted")
	}
}

// A guest whose interface is down keeps the login, the others keep access.
func TestGuestInterfaceDown(t *testing.T) {
	r, ap := newGuestRuntime(t, true)
	guestReply(t, r, device.Reply{Type: "setparam", SystemCfg: guestConfig})
	r.ifaces = []string{"phy0-ap0", "phy1-ap0"}
	const other = "02:00:00:00:00:04"
	st := openwrt.GuestStation{Iface: "phy1-ap0", Boot: "boot1", Since: "20.001s", IP: guestStation.IP.Next()}
	end := time.Now().Unix() + 600
	r.session.S.Guests = map[string]int64{guestMAC: end, other: end}
	r.session.S.GuestBindings = map[string]string{guestMAC: guestStation.ID(), other: st.ID()}
	ap.stations, ap.up = map[string]openwrt.GuestStation{other: st}, []string{"phy1-ap0"}
	r.tick()
	if len(ap.installed) != 1 || ap.installed[other].End.IsZero() || len(r.session.S.Guests) != 2 || len(r.session.S.GuestBindings) != 2 {
		t.Fatal("one interface down", ap.installed, r.session.S.Guests)
	}
	runAction(nil, "guest-auth:"+guestMAC, r)
	if len(r.session.S.Guests) != 2 {
		t.Fatal("authorization while the interface is down ended the login")
	}
	// Back with the same association, then back without it
	ap.stations[guestMAC], ap.up = guestStation, nil
	r.tick()
	if len(ap.installed) != 2 {
		t.Fatal("access not restored")
	}
	delete(ap.stations, guestMAC)
	r.tick()
	if len(ap.installed) != 1 || len(r.session.S.Guests) != 1 {
		t.Fatal("guest without an association kept")
	}
	// Moved to the other interface while the first is down
	r.session.S.Guests[guestMAC], r.session.S.GuestBindings[guestMAC] = end, guestStation.ID()
	moved := guestStation
	moved.Iface = "phy1-ap0"
	ap.stations[guestMAC], ap.up = moved, []string{"phy1-ap0"}
	r.tick()
	if len(ap.installed) != 1 || len(r.session.S.Guests) != 1 {
		t.Fatal("guest with another association kept")
	}
}

// What a failed authorization by the controller leaves behind.
func TestGuestAuthFailure(t *testing.T) {
	for _, tc := range []struct {
		name          string
		bound, gone   bool
		kept, cleared bool
	}{
		{"unbound, read failed", false, false, false, false},
		{"bound, association gone", true, true, false, true},
		{"unbound, association gone", false, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, ap := newGuestRuntime(t, true)
			guestReply(t, r, device.Reply{Type: "setparam", SystemCfg: guestConfig})
			r.session.S.Guests = map[string]int64{guestMAC: time.Now().Unix() + 600}
			if tc.bound {
				r.session.S.GuestBindings = map[string]string{guestMAC: guestStation.ID()}
			}
			if tc.gone {
				// The refresh that follows fails, so it cannot clean up
				ap.stations, ap.grantErr = nil, errors.New("nft: busy")
			} else {
				ap.readErr = errors.New("ubus: not found")
			}
			ap.cleared = 0
			runAction(nil, "guest-auth:"+guestMAC, r)
			if len(r.session.S.Guests) != 0 || len(r.session.S.GuestBindings) != 0 {
				t.Error("guest kept")
			}
			// The old grant goes at once, also when nobody else is logged in
			if (ap.cleared > 0) != tc.cleared {
				t.Errorf("grants replaced %d times", ap.cleared)
			}
		})
	}
}

// The main loop runs tick, which looks for the gateway as well.
func TestGuestTickInMainLoop(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`case <-guestTick\.C:\s+guests\.tick\(\)\n`).Match(b) {
		t.Fatal("the guest ticker does not run tick")
	}
}

// Without the gateway the guests stay cut off. The log says so once per
// configuration and the daemon looks again, less and less often, without
// touching the rules or the portal of guests on other bridges.
func TestGuestGatewayRetry(t *testing.T) {
	r, ap := newGuestRuntime(t, true)
	logged := captureLog(t)
	ap.guestErr = openwrt.ErrGuestGateway
	guestReply(t, r, device.Reply{Type: "setparam", SystemCfg: guestConfig})
	if ap.rules != 1 || r.gatewayRetry.IsZero() || len(r.ifaces) != 1 {
		t.Fatal("no retry scheduled")
	}
	r.tick()
	if ap.looks != 0 {
		t.Fatal("retried at once")
	}
	due := func() {
		r.gatewayRetry = time.Now().Add(-time.Second)
		r.tick()
	}
	for _, want := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 10 * time.Minute, 10 * time.Minute} {
		due()
		if d := time.Until(r.gatewayRetry); d > want || d < want-5*time.Second {
			t.Fatalf("next look in %v, want %v", d, want)
		}
	}
	if ap.looks != 6 || ap.rules != 1 {
		t.Fatalf("%d looks, rules loaded %d times", ap.looks, ap.rules)
	}
	if s := logged.String(); strings.Count(s, "cut off") != 1 || strings.Contains(s, "restrictions on") {
		t.Fatalf("want one line about the missing gateway:\n%s", s)
	}
	// The controller sends a configuration: Say it again, look sooner
	r.sync()
	if strings.Count(logged.String(), "cut off") != 2 || time.Until(r.gatewayRetry) > guestGatewayRetry {
		t.Fatal("a new sync is not reported")
	}
	// The gateway is there but the AP cannot be read: The portal goes on
	ap.guestErr, ap.collectErr = nil, errors.New("ubus: not found")
	srv := &http.Server{}
	r.portal.server = srv
	due()
	due()
	if len(r.ifaces) != 1 || r.portal.server != srv || r.gatewayRetry.IsZero() || ap.rules != 2 {
		t.Fatal("a failed retry stopped the portal or the retries")
	}
	if n := strings.Count(logged.String(), "guest: ubus: not found"); n != 1 {
		t.Fatalf("logged %d times", n)
	}
	ap.collectErr = nil
	due()
	if ap.rules != 3 || !r.gatewayRetry.IsZero() || !strings.Contains(logged.String(), "restrictions on") {
		t.Fatalf("gateway not picked up:\n%s", logged)
	}
	looks := ap.looks
	r.tick()
	if ap.looks != looks {
		t.Fatal("still retrying")
	}
	// Removal ends the retries
	ap.guestErr = openwrt.ErrGuestGateway
	r.sync()
	guestReply(t, r, device.Reply{Type: "setdefault"})
	if !r.gatewayRetry.IsZero() {
		t.Fatal("retries go on after removal")
	}
}

// The same failure is logged again for a new configuration.
func TestGuestFailureLoggedPerSync(t *testing.T) {
	r, ap := newGuestRuntime(t, true)
	logged := captureLog(t)
	ap.guestErr = errors.New("nft: busy")
	guestReply(t, r, device.Reply{Type: "setparam", SystemCfg: guestConfig})
	r.sync()
	if n := strings.Count(logged.String(), "GUEST FAILED: nft: busy"); n != 2 {
		t.Fatalf("logged %d times:\n%s", n, logged)
	}
}

// The look for the gateway can take half the life of a grant.
func TestGuestGrantsAroundLook(t *testing.T) {
	r, ap := newGuestRuntime(t, true)
	ap.guestErr = openwrt.ErrGuestGateway
	guestReply(t, r, device.Reply{Type: "setparam", SystemCfg: guestConfig})
	r.session.S.Guests = map[string]int64{guestMAC: time.Now().Unix() + 600}
	r.session.S.GuestBindings = map[string]string{guestMAC: guestStation.ID()}
	ap.steps, r.gatewayRetry = nil, time.Now().Add(-time.Second)
	r.tick()
	if got := strings.Join(ap.steps, " "); got != "grant look grant" {
		t.Fatal(got)
	}
}

// A stored guest whose time is over loses the grant although the association
// is still there. The others keep theirs.
func TestGuestExpiredStored(t *testing.T) {
	r, ap := newGuestRuntime(t, true)
	guestReply(t, r, device.Reply{Type: "setparam", SystemCfg: guestConfig})
	const other = "02:00:00:00:00:04"
	st := guestStation
	st.IP = st.IP.Next()
	ap.stations[other] = st
	now := time.Now().Unix()
	r.session.S.Guests = map[string]int64{guestMAC: now - 1, other: now + 600}
	r.session.S.GuestBindings = map[string]string{guestMAC: guestStation.ID(), other: st.ID()}
	r.tick()
	if len(ap.installed) != 1 || ap.installed[other].End.IsZero() || len(r.session.S.Guests) != 1 || len(r.session.S.GuestBindings) != 1 {
		t.Fatal(ap.installed, r.session.S.Guests)
	}
}

// Guests of an interface that is down still count towards the limit.
func TestGuestLimitWithInterfaceDown(t *testing.T) {
	r, ap := newGuestRuntime(t, true)
	guestReply(t, r, device.Reply{Type: "setparam", SystemCfg: guestConfig})
	r.ifaces, ap.up = []string{"phy0-ap0", "phy1-ap0"}, []string{"phy0-ap0"}
	end := time.Now().Unix() + 600
	r.session.S.Guests, r.session.S.GuestBindings = map[string]int64{}, map[string]string{}
	for i := range portalGuests {
		m := fmt.Sprintf("02:00:00:01:%02x:%02x", i/256, i%256)
		r.session.S.Guests[m], r.session.S.GuestBindings[m] = end, "phy1-ap0/boot1/1.001s/198.51.100.9"
	}
	if err := r.bind(guestMAC, end, netip.Addr{}); err == nil || len(r.session.S.Guests) != portalGuests {
		t.Fatal("grant beyond the limit")
	}
}

// Only a retry leaves the portal open when the AP cannot be read. An
// ordinary sync closes it, the new policy may be another one.
func TestGuestSyncReadFailure(t *testing.T) {
	r, ap := newGuestRuntime(t, true)
	guestReply(t, r, device.Reply{Type: "setparam", SystemCfg: guestConfig})
	r.portal.stop()
	r.portal.server = &http.Server{}
	ap.collectErr = errors.New("ubus: not found")
	r.sync()
	if r.portal.server != nil || len(r.ifaces) != 0 {
		t.Fatal("the portal stayed open")
	}
}

// The portal on a guest VLAN is reported once per configuration and stops
// neither the portal on br-lan nor the look for the gateway.
func TestGuestPortalVLANLogged(t *testing.T) {
	const line = "GUEST: Guest WLANs on a VLAN are cut off: The guest portal is not supported on a guest VLAN yet\n"
	r, ap := newGuestRuntime(t, true)
	logged := captureLog(t)
	ap.setErr = openwrt.ErrGuestPortalVLAN
	guestReply(t, r, device.Reply{Type: "setparam", SystemCfg: guestConfig})
	if s := logged.String(); strings.Count(s, line) != 1 || strings.Contains(s, "FAILED") || !strings.Contains(s, "restrictions on") {
		t.Fatalf("log:\n%s", s)
	}
	if len(r.ifaces) != 1 || !r.gatewayRetry.IsZero() {
		t.Fatal("the portal on br-lan stopped")
	}
	ap.setErr = errors.Join(openwrt.ErrGuestGateway, openwrt.ErrGuestPortalVLAN)
	logged.Reset()
	r.sync()
	if s := logged.String(); strings.Count(s, line) != 1 || strings.Count(s, "GUEST: Guests on the shared LAN are cut off: The gateway") != 1 || strings.Count(s, "not supported") != 1 || r.gatewayRetry.IsZero() {
		t.Fatalf("log:\n%s", s)
	}
	// The gateway appears: Not said again
	ap.setErr = openwrt.ErrGuestPortalVLAN
	logged.Reset()
	r.gatewayRetry = time.Now().Add(-time.Second)
	r.tick()
	if strings.Contains(logged.String(), line) || !r.gatewayRetry.IsZero() {
		t.Fatalf("log:\n%s", logged)
	}
}
