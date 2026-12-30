// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/ftrelay"
	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
)

// radarRepeat: the same radar, reported again (by another BSS of the radio
// or by the driver). A channel with radar stays blocked for 30 minutes, so a
// second detection on it within a minute is not a new one.
const radarRepeat = time.Minute

// radarAttempts: the attempts at a subscription (one per inform) before the
// failure is logged. The socket is gone for a moment at every Wi-Fi reload.
const radarAttempts = 10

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

type radarSub struct {
	bssid  ftrelay.MAC
	conn   *net.UnixConn // nil while attaching
	socket os.FileInfo
}

// radarWatch listens to hostapd's control sockets on radios that use a
// channel with radar detection. A nil radarWatch does nothing.
type radarWatch struct {
	dir    string
	now    func() time.Time
	addr   func(iface string) ftrelay.MAC // zero if unknown
	events chan radarFound

	mu     sync.Mutex
	vaps   map[string]radarVAP // by interface
	subs   map[string]*radarSub
	last   map[string]time.Time // by radio and frequency
	failed map[string]int       // attempts in a row without a subscription
}

func newRadarWatch(dir string) *radarWatch {
	return &radarWatch{dir: dir, now: time.Now, addr: ifaceAddr, events: make(chan radarFound, 16),
		vaps: map[string]radarVAP{}, subs: map[string]*radarSub{}, last: map[string]time.Time{}, failed: map[string]int{}}
}

// ifaceAddr is the address on the air. OpenWrt can rename an interface and
// leave hostapd's socket with the old name, so the socket is found by it.
func ifaceAddr(iface string) (mac ftrelay.MAC) {
	if i, err := net.InterfaceByName(iface); err == nil && len(i.HardwareAddr) == len(mac) {
		copy(mac[:], i.HardwareAddr)
	}
	return mac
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
	for iface, sub := range w.subs {
		if sub.conn == nil {
			continue
		}
		if _, ok := w.vaps[iface]; !ok || sub.bssid != w.addr(iface) || !ftrelay.Subscribed(w.dir, sub.socket) {
			ftrelay.Unsubscribe(sub.conn)
			delete(w.subs, iface)
		}
	}
	for iface := range w.vaps {
		if w.subs[iface] == nil {
			sub := &radarSub{bssid: w.addr(iface)}
			w.subs[iface] = sub
			go w.listen(iface, sub)
		}
	}
}

func (w *radarWatch) listen(iface string, sub *radarSub) {
	conn, socket, err := ftrelay.Subscribe(w.dir, iface, sub.bssid)
	w.mu.Lock()
	if err != nil {
		if w.failed[iface]++; w.failed[iface] == radarAttempts {
			log.Printf("DFS: no radar events from %s: %v", iface, err)
		}
		delete(w.subs, iface) // the next follow tries again
		w.mu.Unlock()
		return
	}
	delete(w.failed, iface)
	sub.conn, sub.socket = conn, socket
	w.mu.Unlock()
	var buf [2049]byte
	for {
		n, err := conn.Read(buf[:])
		if err != nil {
			break
		}
		if n == len(buf) {
			continue // cut off
		}
		if freq, ok := parseRadar(string(buf[:n])); ok {
			w.detected(iface, freq)
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.subs[iface] == sub { // ended by hostapd, not by follow
		ftrelay.Unsubscribe(conn)
		delete(w.subs, iface)
	}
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
