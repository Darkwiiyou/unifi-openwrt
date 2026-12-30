// SPDX-License-Identifier: GPL-2.0-or-later

// Package netcheck watches the DHCP, ARP, DNS and ping frames of the AP's
// Wi-Fi clients and says whether their requests are answered, and how fast.
// It only listens, and keeps times and outcomes, never what a frame says.
//
// Timing as in UAP firmware 6.8.2, read in its ubnt_common module
// (docs/internals.md).
package netcheck

import (
	"encoding/binary"
	"net"
	"sync"
	"time"
)

const (
	dhcpAfter   = 10 * time.Second // without an address this long after the last request
	dhcpUntil   = 120 * time.Second
	arpAfter    = 2 * time.Second
	arpUntil    = 60 * time.Second
	dnsAfter    = 10 * time.Second
	dnsCounted  = 30 * time.Second // a timeout counts for this long
	dnsTimeouts = 4                // and at most this many do
	dnsQueries  = 32               // open queries kept per client
	echoUntil   = 2 * time.Second
	// The join time comes from whole seconds, or is the first reading that
	// lists the client. An answer from this long before it still counts, a request does not.
	joinMargin   = 15 * time.Second
	windowEvery  = 15 * time.Second
	windowSlots  = 4
	maxClients   = 512
	forgetClient = 10 * time.Minute
)

// Checks is what the frames of one client say. A client that asked for
// nothing has the zero value but for the times, which are -1.
type Checks struct {
	NoIP        bool // DHCP was asked and gave no address
	NoDHCP      bool // and no server answered at all
	NoARP       bool // the gateway does not answer ARP
	DNSTimeouts int  // DNS queries without an answer
	DNSLatency  int  // ms, mean of the last full 15 s with answers, -1 without
	PingRTT     int  // ms, mean of the last four 15 s with pings, -1 without
}

type mac [6]byte

type query struct {
	id, port uint16
	at       time.Time
}

type echo struct {
	id, seq  uint16
	src, dst uint32
	at       time.Time // zero: None
}

type mean struct {
	sum time.Duration
	n   int
}

// windows adds up times in slots of 15 s.
type windows struct {
	start time.Time // of cur, zero: Idle
	cur   mean
	done  [windowSlots]mean // newest first
}

func (w *windows) roll(now time.Time) {
	for i := 0; !w.start.IsZero() && now.Sub(w.start) >= windowEvery; i++ {
		if i > windowSlots {
			*w = windows{}
			return
		}
		copy(w.done[1:], w.done[:])
		w.done[0], w.cur = w.cur, mean{}
		w.start = w.start.Add(windowEvery)
	}
}

func (w *windows) add(d time.Duration, now time.Time) {
	w.roll(now)
	if w.start.IsZero() {
		w.start = now
	}
	w.cur.sum, w.cur.n = w.cur.sum+d, w.cur.n+1
}

// mean is the mean (ms) of the means of the newest slots, of those that
// began after since. -1 without any.
func (w *windows) mean(slots int, since time.Time) int {
	sum, n := 0, 0
	for i, m := range w.done[:slots] {
		if m.n > 0 && !w.start.Add(-time.Duration(i+1)*windowEvery).Before(since) {
			sum, n = sum+int((m.sum/time.Duration(m.n)).Milliseconds()), n+1
		}
	}
	if n == 0 {
		return -1
	}
	return sum / n
}

type client struct {
	iface string    // where it last sent a frame
	seen  time.Time // the last frame or look

	dhcpAsked, dhcpAnswered, dhcpAcked time.Time
	dhcpOpen, dhcpDiscover             bool // the last request has no answer yet, and is a DISCOVER
	router                             uint32

	arpAsked, arpAnswered time.Time

	queries  []query
	timeouts []time.Time // when the unanswered queries were sent, newest last
	dns      windows

	echo echo
	ping windows
}

// Watch holds the state of all clients.
type Watch struct {
	mu      sync.Mutex
	clients map[mac]*client
}

// client finds the state of a client, or makes one if there is room.
func (w *Watch) client(m mac, create bool, now time.Time) *client {
	c := w.clients[m]
	if c == nil {
		if !create || m[0]&1 != 0 || m == (mac{}) {
			return nil
		}
		if len(w.clients) >= maxClients {
			w.forget(now)
			if len(w.clients) >= maxClients {
				return nil
			}
		}
		if w.clients == nil {
			w.clients = map[mac]*client{}
		}
		c = &client{}
		w.clients[m] = c
	}
	c.seen = now
	return c
}

func (w *Watch) forget(now time.Time) {
	for m, c := range w.clients {
		if now.Sub(c.seen) > forgetClient {
			delete(w.clients, m)
		}
	}
}

// Frame takes one Ethernet frame seen on an AP interface. out: Sent to the
// clients, not received from one.
func (w *Watch) Frame(iface string, f []byte, out bool, now time.Time) {
	if len(f) < 34 {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	var m mac
	if out {
		copy(m[:], f)
	} else {
		copy(m[:], f[6:])
	}
	if !out {
		defer func() { // the frame may have made the client
			if c := w.clients[m]; c != nil {
				c.iface = iface
			}
		}()
	}
	switch binary.BigEndian.Uint16(f[12:]) {
	case 0x0806:
		w.arp(m, f[14:], out, now)
	case 0x0800:
		ip := f[14:]
		hl := int(ip[0]&15) * 4
		if ip[0]>>4 != 4 || hl < 20 || len(ip) < hl+8 || binary.BigEndian.Uint16(ip[6:])&0x1fff != 0 {
			return
		}
		src, dst, p := binary.BigEndian.Uint32(ip[12:]), binary.BigEndian.Uint32(ip[16:]), ip[hl:]
		switch ip[9] {
		case 1:
			w.icmp(m, src, dst, p, out, now)
		case 17:
			sport, dport := binary.BigEndian.Uint16(p), binary.BigEndian.Uint16(p[2:])
			switch {
			case !out && dport == 67 || out && sport == 67 && dport == 68:
				w.dhcp(m, p[8:], out, now)
			case !out && dport == 53:
				w.dns(m, sport, p[8:], out, now)
			case out && sport == 53:
				w.dns(m, dport, p[8:], out, now)
			}
		}
	}
}

func (w *Watch) dhcp(m mac, p []byte, out bool, now time.Time) {
	if len(p) < 240 || binary.BigEndian.Uint32(p[236:]) != 0x63825363 {
		return
	}
	// An answer may be a broadcast. A request must be the sender's own.
	hw := mac(p[28:34])
	if !out && hw != m || out != (p[0] == 2) {
		return
	}
	var kind byte
	var router uint32
	for o := p[240:]; len(o) >= 2 && o[0] != 255; {
		if o[0] == 0 {
			o = o[1:]
			continue
		}
		n := int(o[1])
		if len(o) < 2+n {
			break
		}
		switch v := o[2 : 2+n]; {
		case o[0] == 53 && n == 1:
			kind = v[0]
		case o[0] == 3 && n >= 4:
			router = binary.BigEndian.Uint32(v)
		}
		o = o[2+n:]
	}
	c := w.client(hw, !out, now)
	if c == nil {
		return
	}
	if !out {
		switch kind {
		case 1, 3: // DISCOVER, REQUEST
			c.dhcpAsked, c.dhcpOpen, c.dhcpDiscover = now, true, kind == 1
		case 7: // RELEASE
			c.dhcpAsked, c.dhcpAnswered, c.dhcpAcked, c.dhcpOpen = time.Time{}, time.Time{}, time.Time{}, false
		}
		return
	}
	switch kind {
	case 2: // OFFER
		c.dhcpAnswered = now
		c.dhcpOpen = c.dhcpOpen && !c.dhcpDiscover
	case 5: // ACK
		c.dhcpAnswered, c.dhcpAcked, c.dhcpOpen = now, now, false
	case 6: // NAK
		c.dhcpAnswered, c.dhcpOpen = now, false
		return
	default:
		return
	}
	if router != 0 {
		c.router = router
	}
}

func (w *Watch) arp(m mac, p []byte, out bool, now time.Time) {
	if len(p) < 28 || binary.BigEndian.Uint16(p[2:]) != 0x0800 {
		return
	}
	c := w.client(m, !out, now)
	if c == nil || c.router == 0 {
		return
	}
	switch op := binary.BigEndian.Uint16(p[6:]); {
	case !out && op == 1 && binary.BigEndian.Uint32(p[24:]) == c.router:
		c.arpAsked = now
	case out && op == 2 && binary.BigEndian.Uint32(p[14:]) == c.router:
		c.arpAnswered = now
	}
}

func (w *Watch) dns(m mac, port uint16, p []byte, out bool, now time.Time) {
	if len(p) < 12 {
		return
	}
	id, flags := binary.BigEndian.Uint16(p), binary.BigEndian.Uint16(p[2:])
	if flags&0x7800 != 0 || out != (flags&0x8000 != 0) {
		return
	}
	c := w.client(m, !out, now)
	if c == nil {
		return
	}
	c.expire(now)
	if !out {
		if len(c.queries) < dnsQueries {
			c.queries = append(c.queries, query{id, port, now})
		}
		return
	}
	kept := c.queries[:0]
	for _, q := range c.queries {
		if q.id != id || q.port != port {
			kept = append(kept, q)
		} else if flags&15 == 0 { // an error says nothing about the time
			c.dns.add(now.Sub(q.at), now)
		}
	}
	c.queries = kept
}

// expire turns queries that are open for too long into timeouts.
func (c *client) expire(now time.Time) {
	kept := c.queries[:0]
	for _, q := range c.queries {
		if now.Sub(q.at) < dnsAfter {
			kept = append(kept, q)
			continue
		}
		if c.timeouts = append(c.timeouts, q.at); len(c.timeouts) > dnsTimeouts {
			c.timeouts = c.timeouts[1:]
		}
	}
	c.queries = kept
}

func (w *Watch) icmp(m mac, src, dst uint32, p []byte, out bool, now time.Time) {
	// Only the client's own pings: A sleeping phone answers those of others
	// late.
	if p[1] != 0 || out && p[0] != 0 || !out && p[0] != 8 {
		return
	}
	c := w.client(m, false, now) // pings alone make no client
	if c == nil {
		return
	}
	id, seq := binary.BigEndian.Uint16(p[4:]), binary.BigEndian.Uint16(p[6:])
	e := &c.echo
	if p[0] == 0 {
		if !e.at.IsZero() && e.id == id && e.seq == seq && e.src == dst && e.dst == src {
			if d := now.Sub(e.at); d <= echoUntil {
				c.ping.add(d, now)
			}
			*e = echo{}
		}
		return
	}
	if e.at.IsZero() || now.Sub(e.at) > echoUntil {
		*e = echo{id, seq, src, dst, now}
	}
}

// Lost forgets the open requests of an interface: Frames were missed there, so
// their answers may have been among them.
func (w *Watch) Lost(iface string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, c := range w.clients {
		if c.iface != iface {
			continue
		}
		c.dhcpOpen, c.arpAsked, c.queries, c.echo = false, time.Time{}, nil, echo{}
	}
}

// Check says what the frames of a client show now. since: When it joined.
// What was asked before does not count.
func (w *Watch) Check(addr string, since, now time.Time) Checks {
	res := Checks{DNSLatency: -1, PingRTT: -1}
	hw, err := net.ParseMAC(addr)
	if err != nil || len(hw) != 6 {
		return res
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	c := w.client(mac(hw), false, now)
	if c == nil {
		return res
	}
	within := func(at time.Time, after, until time.Duration) bool {
		d := now.Sub(at)
		return !at.Before(since) && d >= after && d <= until
	}
	res.NoIP = c.dhcpOpen && !answered(c.dhcpAcked, since) && within(c.dhcpAsked, dhcpAfter, dhcpUntil)
	res.NoDHCP = res.NoIP && !answered(c.dhcpAnswered, since)
	res.NoARP = !answered(c.arpAnswered, since) && !c.arpAsked.IsZero() && within(c.arpAsked, arpAfter+time.Millisecond, arpUntil)
	c.expire(now)
	for _, at := range c.timeouts {
		if within(at, dnsAfter, dnsAfter+dnsCounted) {
			res.DNSTimeouts++
		}
	}
	c.dns.roll(now)
	c.ping.roll(now)
	res.DNSLatency = c.dns.mean(1, since)
	res.PingRTT = c.ping.mean(windowSlots, since)
	return res
}

func answered(at, since time.Time) bool { return !at.IsZero() && !at.Before(since.Add(-joinMargin)) }

// Clean forgets the clients that have been quiet, and not asked for, for long.
func (w *Watch) Clean(now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.forget(now)
}
