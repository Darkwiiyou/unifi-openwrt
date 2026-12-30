// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"log"
	"net"
	"os"
	"sync"

	"github.com/antoniocosta/unifi-openwrt/internal/ftrelay"
)

// eventAttempts: The attempts at a subscription (one per inform) before the
// failure is logged. The socket is gone for a moment at every Wi-Fi reload.
const eventAttempts = 10

type bssSub struct {
	bssid  ftrelay.MAC
	conn   *net.UnixConn // nil while attaching
	socket os.FileInfo
}

// bssEvents keeps subscriptions to the events of hostapd's BSSes, over their
// control sockets.
type bssEvents struct {
	dir     string
	problem string                            // for the log
	addr    func(iface string) ftrelay.MAC    // zero if unknown
	got     func(iface, msg string)           // called without mu
	live    func(iface string, attached bool) // called with mu held, nil = not wanted

	mu     sync.Mutex
	subs   map[string]*bssSub // by interface
	failed map[string]int     // attempts in a row without a subscription
}

func newBSSEvents(dir, problem string, got func(iface, msg string)) bssEvents {
	return bssEvents{dir: dir, problem: problem, addr: ifaceAddr, got: got, subs: map[string]*bssSub{}, failed: map[string]int{}}
}

// ifaceAddr is the address on the air. OpenWrt can rename an interface and
// leave hostapd's socket with the old name, so the socket is found by it.
func ifaceAddr(iface string) (mac ftrelay.MAC) {
	if i, err := net.InterfaceByName(iface); err == nil && len(i.HardwareAddr) == len(mac) {
		copy(mac[:], i.HardwareAddr)
	}
	return mac
}

// subscribe subscribes to these interfaces, and ends the subscriptions of the
// others. It does not wait for hostapd. Caller holds e.mu.
func (e *bssEvents) subscribe(want map[string]bool) {
	for iface, sub := range e.subs {
		if sub.conn == nil {
			continue
		}
		if !want[iface] || sub.bssid != e.addr(iface) || !ftrelay.Subscribed(e.dir, sub.socket) {
			e.end(iface, sub)
		}
	}
	for iface := range want {
		if e.subs[iface] == nil {
			sub := &bssSub{bssid: e.addr(iface)}
			e.subs[iface] = sub
			go e.listen(iface, sub)
		}
	}
}

// Caller holds e.mu.
func (e *bssEvents) end(iface string, sub *bssSub) {
	ftrelay.Unsubscribe(sub.conn)
	delete(e.subs, iface)
	if e.live != nil {
		e.live(iface, false)
	}
}

func (e *bssEvents) listen(iface string, sub *bssSub) {
	conn, socket, err := ftrelay.Subscribe(e.dir, iface, sub.bssid)
	e.mu.Lock()
	if err != nil {
		if e.failed[iface]++; e.failed[iface] == eventAttempts {
			log.Printf("%s from %s: %v", e.problem, iface, err)
		}
		delete(e.subs, iface) // the next subscribe tries again
		e.mu.Unlock()
		return
	}
	delete(e.failed, iface)
	sub.conn, sub.socket = conn, socket
	if e.live != nil {
		e.live(iface, true)
	}
	e.mu.Unlock()
	var buf [2049]byte
	for {
		n, err := conn.Read(buf[:])
		if err != nil {
			break
		}
		if n < len(buf) { // else cut off
			e.got(iface, string(buf[:n]))
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.subs[iface] == sub { // ended by hostapd, not by subscribe
		e.end(iface, sub)
	}
}
