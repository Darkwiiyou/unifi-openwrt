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
// Duplicate callbacks never extend a lease or rebind a previous login. One
// for a login whose grant could not be renewed has to come again.
func (r *guestRuntime) authorize(req portalRequest, path string) {
	s := &r.session.S
	mac := req.guest.MAC
	if !r.apply || !req.peer.Is4() || len(r.ifaces) == 0 ||
		(s.Guests[mac] >= req.guest.Expire && (!r.granted[mac] || !strings.HasSuffix(s.GuestBindings[mac], "/"+req.peer.String()))) {
		req.result <- false
		return
	}
	r.portal.authorize(req, r.session, path, func(mac string, _ time.Duration) error {
		return r.bind(mac, req.guest.Expire, req.peer)
	})
}

// The guest has no usable association now. Other errors of bind say nothing
// about the guest.
var errNoGuest = errors.New("No matching guest association")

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

// A failed refresh keeps the stored guests: Their firewall grants lapse
// within seconds and the next refresh that works restores them. With force
// (a guest was removed) a failure closes all grants at once.
func (r *guestRuntime) refreshGrants(force bool) {
	if !r.apply || len(r.ifaces) == 0 || (!force && len(r.session.S.Guests) == 0) {
		return
	}
	err := r.bind("", 0, netip.Addr{})
	if err != nil && !r.refreshFailed {
		log.Printf("refreshing guest grants: %v (trying again every 2 s)", err)
	}
	r.refreshFailed = err != nil
	if err != nil {
		r.granted = nil
		if force {
			r.clearGrants()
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
	live, up, err := r.ap.GuestStations()
	if err != nil {
		return err
	}
	now := time.Now()
	grants := make(map[string]openwrt.GuestGrant)
	// Guests of an interface that is down for now, for example while its
	// radio restarts. They get no grant and keep their login.
	down := make(map[string]bool)
	for m, expiry := range s.Guests {
		st, ok := live[m]
		until := time.Unix(expiry, 0)
		if until.Sub(now) < time.Second {
			continue
		}
		iface, _, _ := strings.Cut(s.GuestBindings[m], "/")
		if ok && slices.Contains(r.ifaces, st.Iface) && st.ID() == s.GuestBindings[m] {
			grants[m] = openwrt.GuestGrant{Station: st, End: until}
		} else if !ok && slices.Contains(r.ifaces, iface) && !slices.Contains(up, iface) {
			down[m] = true
		}
	}
	if mac != "" {
		st, ok := live[mac]
		if down[mac] {
			return errors.New("The guest's interface is down")
		}
		if !ok || !slices.Contains(r.ifaces, st.Iface) || (peer.IsValid() && st.IP != peer) {
			return errNoGuest
		}
		if time.Unix(end, 0).Sub(now) < time.Second {
			return errors.New("Guest grant expired or too short")
		}
		if len(grants)+len(down) >= portalGuests && grants[mac].End.IsZero() {
			return errors.New("guest limit reached")
		}
		grants[mac] = openwrt.GuestGrant{Station: st, End: time.Unix(end, 0)}
	}
	if err := r.ap.SetGuestGrants(grants); err != nil {
		return err
	}
	r.granted = make(map[string]bool)
	for m := range grants {
		r.granted[m] = true
	}
	changed := false
	for m := range s.Guests {
		if _, ok := grants[m]; !ok && !down[m] {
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
