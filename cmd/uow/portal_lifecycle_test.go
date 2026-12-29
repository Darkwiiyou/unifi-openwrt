// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/device"
	"github.com/antoniocosta/unifi-openwrt/internal/inform"
	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
	"github.com/antoniocosta/unifi-openwrt/internal/translate"
)

const guestConfig = `wireless.1.ssid=Guests
wireless.1.parent=wifi0
wireless.1.devname=ath0
aaa.1.devname=ath0
aaa.1.is_guest=true
redirector.status=enabled
redirector.url=http://192.0.2.1/guest/
`

type fakeGuestAP struct {
	rules, grants int
	grantErr      error
	readErr       error
	guestErr      error
	setErr        error // of SetGuest alone
	collectErr    error
	looks         int      // for the gateway
	steps         []string // looks and grants in order
	cleared       int      // grants replaced by none
	up            []string // interfaces of hostapd, nil = all
	stations      map[string]openwrt.GuestStation
	installed     map[string]openwrt.GuestGrant
	wifi          []string // "<section> <ssid> <interface>", nil = the one guest WLAN
	wifiErr       error
	noBridge      bool     // no kmod-nft-bridge
	noDevice      bool     // the radio's wifi-device is not known
	calls         []string // changes of the rules, see guest_test.go
	reads         int      // of the names
	clears        bool     // SetGuest clears the bindings
	kicks         []string // the last change of the rules and the interfaces, by KickGuests
	kickErr       error
}

func (a *fakeGuestAP) Collect() (*openwrt.Snapshot, error) {
	section := "radio0"
	if a.noDevice {
		section = ""
	}
	return &openwrt.Snapshot{Radios: []openwrt.Radio{{Section: section, Phy: "phy0", VAPs: []openwrt.Radio{{SSID: "Guests", Iface: "phy0-ap0"}}}}}, a.collectErr
}
func (a *fakeGuestAP) SetGuest(ifs []string, _ translate.Guest) (bool, error) {
	a.rules++
	a.calls = append(a.calls, "load "+strings.Join(ifs, " "))
	return a.clears, cmp.Or(a.setErr, a.guestErr)
}
func (a *fakeGuestAP) KickGuests(bss map[string]string) (int, error) {
	a.kicks = append(a.kicks, fmt.Sprint(a.calls[len(a.calls)-1], ": ", bss))
	return len(bss), a.kickErr
}
func (a *fakeGuestAP) AuthorizeGuest(string, time.Duration) error { a.grants++; return a.grantErr }

func newGuestRuntime(t *testing.T, apply bool) (*guestRuntime, *fakeGuestAP) {
	t.Helper()
	ap := &fakeGuestAP{stations: map[string]openwrt.GuestStation{guestMAC: guestStation}}
	x := &device.Session{S: device.NewState("http://192.0.2.1/inform"), Boot: time.Now(), StateDir: t.TempDir(),
		Dev: inform.Device{MAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, IP: "192.0.2.2", Netmask: "255.255.255.0", Gateway: "192.0.2.1", Hostname: "test"}}
	x.ApplyAdopt(device.AdoptRequest{Key: testDeviceKey})
	x.S.GuestToken = testDeviceKey
	p := &portalService{addr: "127.0.0.1:0", token: x.S.GuestToken, mac: x.Dev.MAC.String()}
	t.Cleanup(p.stop)
	return &guestRuntime{ap: ap, session: x, apply: apply, portal: p}, ap
}

// Follow the inform loop's version check, with no live controller.
func guestReply(t *testing.T, g *guestRuntime, r device.Reply) device.Outcome {
	t.Helper()
	x := g.session
	before := x.S.CfgVersion
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(x.StateDir, "state.json")
	o, err := x.Handle(data, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if o.Changed {
		if err := x.S.Save(path); err != nil {
			t.Fatal(err)
		}
	}
	if o.Reset || before == x.S.CfgVersion {
		g.afterReply(o)
	}
	if before != x.S.CfgVersion {
		g.sync()
	}
	return o
}

func TestGuestReadoption(t *testing.T) {
	g, ap := newGuestRuntime(t, true)
	config := device.Reply{Type: "setparam", SystemCfg: guestConfig, CfgVersion: "one"}
	guestReply(t, g, config)
	if g.portal.server == nil || ap.rules != 1 {
		t.Fatal("initial portal missing")
	}
	oldQueue := g.portal.queue
	oldToken := g.portal.token
	g.session.S.Guests = map[string]int64{"02:00:00:00:00:03": time.Now().Unix() + 600}
	guestReply(t, g, device.Reply{Type: "setdefault"})
	if g.portal.server != nil {
		t.Fatal("portal remained open after reset")
	}
	// The packaged service restarts on removal. Reload the on-disk state.
	st, found, err := device.Load(filepath.Join(g.session.StateDir, "state.json"))
	if err != nil || !found || len(st.Guests) != 0 || st.GuestToken == oldToken || st.GuestToken == "" {
		t.Fatal("reset did not retire previous grants and token", err)
	}
	g.session = &device.Session{S: st, Dev: g.session.Dev, StateDir: g.session.StateDir}
	checkGuestToken(t, g.session, false)
	g.session.ApplyAdopt(device.AdoptRequest{Key: testDeviceKey})
	checkGuestToken(t, g.session, true)
	guestReply(t, g, device.Reply{Type: "setparam", MgmtCfg: "cfgversion=one"})
	if g.portal.server != nil {
		t.Fatal("management-only reply enabled cached policy")
	}
	before := ap.rules
	if !guestReply(t, g, config).GuestConfigConfirmed {
		t.Fatal("full policy was not confirmed")
	}
	if g.portal.server == nil || g.portal.queue == oldQueue || g.portal.token != st.GuestToken || ap.rules != before+1 || ap.grants != 0 {
		t.Fatal("unchanged policy did not restore portal after adoption")
	}
	guestReply(t, g, config)
	if ap.rules != before+1 {
		t.Fatal("repeated policy rebuilt the firewall")
	}
}

func TestGuestRebootLogOnly(t *testing.T) {
	g, ap := newGuestRuntime(t, false)
	guestReply(t, g, device.Reply{Type: "setparam", SystemCfg: guestConfig})
	g.session.S.Guests = map[string]int64{"02:00:00:00:00:03": time.Now().Unix() + 600}
	g.afterReboot()
	if ap.rules != 0 || ap.grants != 0 || g.portal.server != nil {
		t.Fatalf("log-only recovery set rules %d times, granted %d guests, listener=%t", ap.rules, ap.grants, g.portal.server != nil)
	}
}

func checkGuestToken(t *testing.T, x *device.Session, adopted bool) {
	t.Helper()
	b, err := x.Payload(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(b, &fields); err != nil {
		t.Fatal(err)
	}
	token, hasToken := fields["guest_token"]
	_, hasKicks := fields["guest_kicks"]
	if hasToken != adopted || hasKicks != adopted || (adopted && token != x.S.GuestToken) {
		t.Fatal("guest fields do not match adoption state")
	}
}

func TestGuestPolicyTransitions(t *testing.T) {
	g, ap := newGuestRuntime(t, true)
	cfg := device.Reply{Type: "setparam", SystemCfg: guestConfig, CfgVersion: "one"}
	guestReply(t, g, cfg)
	g.session.S.GuestBindings = map[string]string{guestMAC: guestStation.ID()}
	g.session.S.Guests = map[string]int64{"02:00:00:00:00:03": time.Now().Unix() + 600}
	g.portal.stop()
	g.afterReboot()
	if g.portal.server == nil || ap.rules != 2 || ap.grants != 1 {
		t.Fatal("active grant not restored after reboot")
	}
	guestReply(t, g, device.Reply{Type: "setparam", CfgVersion: "two", SystemCfg: strings.Replace(guestConfig, "status=enabled", "status=disabled", 1)})
	if g.portal.server != nil || ap.grants != 1 {
		t.Fatal("disabled portal accepted guests")
	}
	guestReply(t, g, cfg)
	if g.portal.server == nil {
		t.Fatal("portal did not resume")
	}
	before := ap.rules
	g.apply = false
	g.sync()
	if g.portal.server != nil || ap.rules != before {
		t.Fatal("log-only mode retained portal or changed rules")
	}
}

func TestGuestBindRetry(t *testing.T) {
	g, ap := newGuestRuntime(t, true)
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g.portal.addr = held.Addr().String()
	guestReply(t, g, device.Reply{Type: "setparam", SystemCfg: guestConfig})
	held.Close()
	if g.portal.server != nil || g.portal.retryAt.IsZero() {
		t.Fatal("missing bind retry")
	}
	g.afterReply(device.Outcome{})
	if g.portal.server != nil {
		t.Fatal("immediate retry")
	}
	g.portal.retryAt = time.Now().Add(-time.Second)
	g.afterReply(device.Outcome{})
	if g.portal.server == nil || !g.portal.retryAt.IsZero() || ap.rules != 1 {
		t.Fatal("listener did not recover independently")
	}
}

func TestPortalGrantBoundary(t *testing.T) {
	g, ap := newGuestRuntime(t, true)
	x := g.session
	path := filepath.Join(x.StateDir, "state.json")
	x.S.Guests = map[string]int64{}
	end := time.Now().Unix() + 600
	for i := range portalGuests {
		x.S.Guests[fmt.Sprintf("02:00:00:00:%02x:%02x", i/256, i%256)] = end
	}
	guest := device.PortalGuest{MAC: "02:00:00:01:00:01", Expire: end}
	req := portalRequest{ctx: context.Background(), guest: guest, result: make(chan bool, 1)}
	g.portal.authorize(req, x, path, ap.AuthorizeGuest)
	if <-req.result || ap.grants != 0 {
		t.Fatal("grant beyond capacity")
	}
	x.S.Guests["02:00:00:00:00:01"] = end - 1200
	g.portal.nextWrite = time.Time{}
	g.portal.authorize(req, x, path, ap.AuthorizeGuest)
	if !<-req.result || ap.grants != 1 || len(x.S.Guests) != portalGuests {
		t.Fatal("expired slot not reclaimed")
	}
}

func TestPortalGrantFailures(t *testing.T) {
	g, ap := newGuestRuntime(t, true)
	path := filepath.Join(g.session.StateDir, "missing", "state.json")
	guest := device.PortalGuest{MAC: "02:00:00:00:00:03", Expire: time.Now().Unix() + 600}
	req := portalRequest{ctx: context.Background(), guest: guest, result: make(chan bool, 1)}
	g.portal.authorize(req, g.session, path, func(string, time.Duration) error { return errors.New("firewall unavailable") })
	if <-req.result || len(g.session.S.Guests) != 0 {
		t.Fatal("cached failed grant")
	}
	g.portal.nextWrite = time.Time{}
	for range 2 {
		g.portal.authorize(req, g.session, path, ap.AuthorizeGuest)
		if !<-req.result {
			t.Fatal("failed to acknowledge active grant")
		}
	}
	if ap.grants != 1 || g.session.S.Guests[guest.MAC] != guest.Expire {
		t.Fatal("failure to persist duplicated or lost grant")
	}
}

func TestPortalBusyDuringApply(t *testing.T) {
	g, ap := newGuestRuntime(t, true)
	guestReply(t, g, device.Reply{Type: "setparam", SystemCfg: guestConfig})
	if g.portal.server == nil {
		t.Fatal("the portal listener did not start")
	}
	ec, err := device.EncryptEC(g.portal.token, map[string]any{"mac": "02:00:00:00:00:03", "ap": g.portal.mac, "expire": time.Now().Unix() + 600})
	if err != nil {
		t.Fatal(err)
	}
	// Hold the inform loop busy past the request deadline, then drain
	// the queue just as it would after a long Wi-Fi health check.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(ctx, "GET", "/redirect?ec="+ec, nil)
	g.portal.server.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Fatal("missing busy response")
	}
	select {
	case queued := <-g.portal.requests():
		g.portal.authorize(queued, g.session, filepath.Join(g.session.StateDir, "state.json"), ap.AuthorizeGuest)
		if <-queued.result || ap.grants != 0 {
			t.Fatal("expired request applied later")
		}
	default:
		t.Fatal("no queued request")
	}
}

func TestGuestRestoreFailure(t *testing.T) {
	g, ap := newGuestRuntime(t, true)
	guestReply(t, g, device.Reply{Type: "setparam", SystemCfg: guestConfig})
	g.session.S.GuestBindings = map[string]string{guestMAC: guestStation.ID()}
	g.session.S.Guests = map[string]int64{"02:00:00:00:00:03": time.Now().Unix() + 600}
	ap.grantErr = errors.New("grant unavailable")
	g.afterReboot()
	if ap.grants != 1 || len(g.session.S.Guests) != 1 {
		t.Fatal("failed restore dropped the login")
	}
	ap.grantErr = nil
	g.tick()
	if ap.grants != 2 || len(ap.installed) != 1 {
		t.Fatal("grant not restored by the next refresh")
	}
}

func TestGuestLegacyPendingState(t *testing.T) {
	g, _ := newGuestRuntime(t, true)
	x := g.session
	x.S.SystemCfgN = len(guestConfig)
	x.S.Adopted = false
	x.S.Key = inform.DefaultKeyHex
	x.S.Guests = map[string]int64{"02:00:00:00:00:03": time.Now().Unix() + 600}
	path := filepath.Join(x.StateDir, "state.json")
	if err := x.S.Save(path); err != nil {
		t.Fatal(err)
	}
	st, found, err := device.Load(path)
	if err != nil || !found || st.SystemCfgN != 0 || st.GuestToken != "" || len(st.Guests) != 0 {
		t.Fatal("legacy portal state survived removal", err)
	}
}

func TestPortalRevocation(t *testing.T) {
	g, ap := newGuestRuntime(t, true)
	guestReply(t, g, device.Reply{Type: "setparam", SystemCfg: guestConfig, CfgVersion: "one"})
	p, x := g.portal, g.session
	if p.server == nil {
		t.Fatal("the portal listener did not start")
	}
	const client, other = "02:00:00:00:00:04", "02:00:00:00:00:05"
	path := filepath.Join(x.StateDir, "state.json")
	end := time.Now().Unix() + 600
	cookie := func() string {
		t.Helper()
		ec, err := device.EncryptEC(p.token, map[string]any{"mac": client, "ap": p.mac, "expire": end})
		if err != nil {
			t.Fatal(err)
		}
		return ec
	}
	login := func(ec string) int {
		t.Helper()
		w := httptest.NewRecorder()
		done := make(chan int, 1)
		go func() {
			p.server.Handler.ServeHTTP(w, httptest.NewRequest("GET", "/redirect?ec="+ec, nil))
			done <- w.Code
		}()
		select {
		case status := <-done:
			return status
		case req := <-p.requests():
			p.authorize(req, x, path, ap.AuthorizeGuest)
			return <-done
		case <-time.After(2 * time.Second):
			t.Fatal("login timed out")
		}
		return 0
	}
	old, q := cookie(), p.queue
	if login(old) != 200 {
		t.Fatal("initial grant failed")
	}
	x.S.Guests[other] = end
	p.nextWrite = time.Time{}
	q <- portalRequest{ctx: context.Background(), guest: device.PortalGuest{MAC: client, Expire: end}, result: make(chan bool, 1)}
	o := guestReply(t, g, device.Reply{Type: "cmd", Cmd: "unauthorize-guest", MAC: client})
	if len(o.Actions) != 1 || o.Actions[0] != "guest-unauth:"+client {
		t.Fatal("missing firewall removal")
	}
	s, found, err := device.Load(path)
	if err != nil || !found || s.GuestToken != p.token || s.GuestToken == "" || s.Guests[client] != 0 || s.Guests[other] != end {
		t.Fatal("failed to persist revocation", err)
	}
	if p.server == nil || p.queue == q || p.token != s.GuestToken || login(old) != 403 || ap.grants != 1 {
		t.Fatal("previous redirect survived revocation")
	}
	x.S = s
	p.stop()
	p.configure(true)
	if login(old) != 403 || login(cookie()) != 200 || ap.grants != 2 {
		t.Fatal("restart must accept only fresh logins")
	}
}
