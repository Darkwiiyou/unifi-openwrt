// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/ftrelay"
	"github.com/antoniocosta/unifi-openwrt/internal/netcheck"
	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
)

// clientWatch follows the clients between two readings of the AP, for their
// Wi-Fi experience: Joins and leaves from hostapd's events, and with
// -experience-checks whether their requests are answered. A nil clientWatch
// does nothing.
type clientWatch struct {
	bssEvents
	taps *netcheck.Taps // nil = off
}

func newClientWatch(dir string, to openwrt.StationSink) *clientWatch {
	w := &clientWatch{}
	w.bssEvents = newBSSEvents(dir, "EXPERIENCE: Disconnects come from the station lists, no events", func(iface, msg string) {
		client, joined, ok := ftrelay.StationEvent(msg)
		switch {
		case !ok:
		case joined:
			to.StationJoined(iface, client.String(), time.Now())
		default:
			to.StationLeft(iface, client.String(), time.Now())
		}
	})
	w.live = func(iface string, attached bool) { to.StationEvents(iface, attached, time.Now()) }
	return w
}

// follow listens on the AP interfaces of this reading.
func (w *clientWatch) follow(s *openwrt.Snapshot) {
	if w == nil {
		return
	}
	want := map[string]bool{}
	var ifaces []string
	for _, r := range s.Radios {
		for _, v := range r.VAPs {
			if v.Mode != "Client" {
				want[v.Iface] = true
				ifaces = append(ifaces, v.Iface)
			}
		}
	}
	w.mu.Lock()
	w.subscribe(want)
	w.mu.Unlock()
	w.taps.Follow(ifaces)
}

func (w *clientWatch) close() {
	if w != nil {
		w.follow(&openwrt.Snapshot{})
		w.taps.Close()
	}
}
