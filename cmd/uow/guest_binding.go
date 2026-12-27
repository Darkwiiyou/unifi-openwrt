// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"errors"
	"log"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
)

// Only the inform loop touches the session or replaces the firewall set.
// Duplicate callbacks never extend a lease or rebind a previous login.
func (r *guestRuntime) authorize(req portalRequest, path string) {
	s := &r.session.S
	mac := req.guest.MAC
	if !r.apply || !req.peer.Is4() || len(r.ifaces) == 0 ||
		(s.Guests[mac] >= req.guest.Expire && !strings.HasSuffix(s.GuestBindings[mac], "/"+req.peer.String())) {
		req.result <- false
		return
	}
	r.portal.authorize(req, r.session, path, func(mac string, _ time.Duration) error {
		return r.bind(mac, req.guest.Expire, req.peer)
	})
}

func (r *guestRuntime) saveBindings() {
	if err := r.session.S.Save(filepath.Join(r.session.StateDir, "state.json")); err != nil {
		log.Printf("saving guest bindings: %v", err)
	}
}

func (r *guestRuntime) clearGrants() {
	if err := r.ap.SetGuestGrants(nil); err != nil {
		log.Printf("clearing guest grants: %v", err)
	}
}

func (r *guestRuntime) refreshGrants(force bool) {
	if !r.apply || len(r.ifaces) == 0 || (!force && len(r.session.S.Guests) == 0) {
		return
	}
	if err := r.bind("", 0, netip.Addr{}); err != nil {
		log.Printf("refreshing guest grants: %v", err)
		r.clearGrants()
		if len(r.session.S.Guests) > 0 {
			r.session.S.Guests = nil
			r.session.S.GuestBindings = nil
			r.saveBindings()
		}
	}
}

// Only an explicit controller authorization or a verified browser callback
// can introduce a new binding. A refresh only retains exact matches.
func (r *guestRuntime) bind(mac string, end int64, peer netip.Addr) error {
	s := &r.session.S
	if !r.apply || !s.Adopted || len(r.ifaces) == 0 {
		return errors.New("guest policy inactive")
	}
	live, err := r.ap.GuestStations()
	if err != nil {
		return err
	}
	now := time.Now()
	grants := make(map[string]openwrt.GuestGrant)
	for m, expiry := range s.Guests {
		st, ok := live[m]
		until := time.Unix(expiry, 0)
		if ok && slices.Contains(r.ifaces, st.Iface) && st.ID() == s.GuestBindings[m] && until.Sub(now) >= time.Second {
			grants[m] = openwrt.GuestGrant{Station: st, End: until}
		}
	}
	if mac != "" {
		st, ok := live[mac]
		if !ok || !slices.Contains(r.ifaces, st.Iface) || (peer.IsValid() && st.IP != peer) {
			return errors.New("no matching guest association")
		}
		if len(grants) >= portalGuests && grants[mac].End.IsZero() {
			return errors.New("guest limit reached")
		}
		grants[mac] = openwrt.GuestGrant{Station: st, End: time.Unix(end, 0)}
	}
	if err := r.ap.SetGuestGrants(grants); err != nil {
		return err
	}
	changed := false
	for m := range s.Guests {
		if _, ok := grants[m]; !ok {
			delete(s.Guests, m)
			delete(s.GuestBindings, m)
			changed = true
		}
	}
	if mac != "" {
		if s.GuestBindings == nil {
			s.GuestBindings = make(map[string]string)
		}
		s.GuestBindings[mac] = live[mac].ID()
	} else if changed {
		r.saveBindings()
	}
	return nil
}
