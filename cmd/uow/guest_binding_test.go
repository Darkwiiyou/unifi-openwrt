// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"context"
	"github.com/antoniocosta/unifi-openwrt/internal/device"
	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

const guestMAC = "02:00:00:00:00:03"

var guestStation = openwrt.GuestStation{Iface: "phy0-ap0", Boot: "boot1", Since: "12.456s", IP: netip.MustParseAddr("192.0.2.3")}

func (a *fakeGuestAP) GuestStations() (map[string]openwrt.GuestStation, error) {
	return a.stations, nil
}
func (a *fakeGuestAP) SetGuestGrants(grants map[string]openwrt.GuestGrant) error {
	if len(grants) > 0 {
		a.grants++
	}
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
