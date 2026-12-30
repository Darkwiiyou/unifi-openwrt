// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
)

// radarRepeat: the same radar, reported again (by another BSS of the radio
// or by the driver). A channel with radar stays blocked for 30 minutes, so a
// second detection on it within a minute is not a new one.
const radarRepeat = time.Minute

// radarFound is one radar detection.
type radarFound struct {
	vap  string // name in vap_table
	freq int    // MHz, of the primary channel (on a 160 MHz channel it can be 36 to 48)
}

func (r radarFound) channel() int { return (r.freq - 5000) / 5 }

// payload is the event as a UniFi AP sends it (docs/internals.md, "Events").
func (r radarFound) payload() map[string]string {
	return map[string]string{
		"event_string": "EVT_AP_RadarDetected",
		"vap":          r.vap,
		"channel":      strconv.Itoa(r.channel()),
		"freq":         strconv.Itoa(r.freq),
	}
}

type radarVAP struct{ radio, name string }

// radarWatch listens to hostapd's control sockets on radios that use a
// channel with radar detection. A nil radarWatch does nothing.
type radarWatch struct {
	bssEvents
	now    func() time.Time
	events chan radarFound

	vaps map[string]radarVAP  // by interface
	last map[string]time.Time // by radio and frequency
}

func newRadarWatch(dir string) *radarWatch {
	w := &radarWatch{now: time.Now, events: make(chan radarFound, 16), vaps: map[string]radarVAP{}, last: map[string]time.Time{}}
	w.bssEvents = newBSSEvents(dir, "DFS: no radar events", func(iface, msg string) {
		if freq, ok := parseRadar(msg); ok {
			w.detected(iface, freq)
		}
	})
	return w
}

func (w *radarWatch) found() <-chan radarFound {
	if w == nil {
		return nil
	}
	return w.events
}

// radarChannel: the radio needs radar detection on its channel (52 to 144),
// or on part of it (a 160 MHz channel from 36 up), or its channel is not
// known yet (automatic, still in the check before the first beacon).
func radarChannel(r openwrt.Radio) bool {
	if r.Band != "na" {
		return false
	}
	return r.Channel == 0 || r.Channel >= 52 && r.Channel <= 144 || r.Width == 160 && r.Channel < 52
}

// follow subscribes to the AP interfaces of the radios that need it, and
// ends the subscriptions of the others. It does not wait for hostapd.
func (w *radarWatch) follow(s *openwrt.Snapshot) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.vaps = map[string]radarVAP{}
	for _, r := range s.Radios {
		if !radarChannel(r) {
			continue
		}
		radio := r.Section
		if radio == "" {
			radio = r.Phy
		}
		for _, v := range r.VAPs {
			if name := s.VAPNames[v.Iface]; name != "" {
				w.vaps[v.Iface] = radarVAP{radio, name}
			}
		}
	}
	want := map[string]bool{}
	for iface := range w.vaps {
		want[iface] = true
	}
	w.subscribe(want)
}

func (w *radarWatch) detected(iface string, freq int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	v, ok := w.vaps[iface]
	if !ok {
		return
	}
	now := w.now()
	for k, at := range w.last {
		if now.Sub(at) >= radarRepeat {
			delete(w.last, k)
		}
	}
	key := v.radio + " " + strconv.Itoa(freq)
	if _, repeat := w.last[key]; repeat {
		return
	}
	w.last[key] = now
	r := radarFound{vap: v.name, freq: freq}
	log.Printf("DFS: radar on channel %d (%d MHz), seen by %s", r.channel(), freq, iface)
	select {
	case w.events <- r:
	default: // the main loop has not looked for long: keep the older ones
	}
}

// close ends all subscriptions.
func (w *radarWatch) close() { w.follow(&openwrt.Snapshot{}) }

// parseRadar reads one hostapd control message, for example
// "<3>DFS-RADAR-DETECTED freq=5260 ht_enabled=1 chan_offset=1 chan_width=3 cf1=5290 cf2=0".
func parseRadar(msg string) (freq int, ok bool) {
	msg = strings.TrimSuffix(msg, "\n")
	if len(msg) < 4 || msg[0] != '<' || msg[1] < '0' || msg[1] > '9' || msg[2] != '>' || strings.ContainsAny(msg, "\r\n\x00") {
		return 0, false
	}
	name, rest, _ := strings.Cut(msg[3:], " ")
	if name != "DFS-RADAR-DETECTED" {
		return 0, false
	}
	for _, f := range strings.Fields(rest) {
		if v, found := strings.CutPrefix(f, "freq="); found {
			n, err := strconv.Atoi(v)
			return n, err == nil && n >= 5180 && n <= 5885 && n%5 == 0
		}
	}
	return 0, false
}
