// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"strings"
	"time"
)

// Leaves come from hostapd's events, one by one, on the interfaces whose
// control socket the daemon listens to. On the others they come from the
// station lists of two readings in a row. Either way a client that moved to
// another AP or interface, or that the daemon sent away, did not drop.

const (
	satMoveSpan  = 10 * time.Second // between the join here and the leave there of one move
	satKickSpan  = 10 * time.Second // the daemon's own disconnect explains a leave for this long
	satRoamSpan  = 30 * time.Second // and its roaming request for this long
	satMaxStates = 1024
)

type satJoin struct {
	iface string
	at    time.Time
}

type satMove struct{ at, until time.Time }

// leave counts a leave that happened between from and to, unless the daemon
// sent the client away. Caller holds t.mu.
func (t *satTracker) leave(c *satState, mac string, from, to time.Time) {
	c.leaves++
	c.charged = true
	if m, ok := t.moved[mac]; ok && !m.at.After(to) && !m.until.Before(from) {
		delete(t.moved, mac)
		c.excuse()
	}
}

// excuse takes the last leave back.
func (c *satState) excuse() {
	if c.charged {
		c.charged = false
		c.leaves--
		c.counted = min(c.counted, c.leaves)
	}
}

// told reports whether hostapd has sent this interface's events since then.
func (t *satTracker) told(iface string, since time.Time) bool {
	at, ok := t.events[iface]
	return ok && !at.After(since)
}

// noteLeaves looks for the scored clients that are no longer on their
// interface, and for those that turn out to have moved. An interface missing
// from the reading says nothing about its clients: Their connected time tells
// once it is back. Call it before the clients of a reading are scored.
func (t *satTracker) noteLeaves(s *Snapshot) {
	on := map[string]map[string]int64{} // connected time by interface and MAC
	for _, r := range s.Radios {
		for _, v := range r.VAPs {
			macs := make(map[string]int64, len(v.Stations))
			for _, st := range v.Stations {
				macs[st.MAC] = st.Connected
			}
			on[v.Iface] = macs
		}
	}
	ports := make(map[string]int, len(s.FDB))
	for _, e := range s.FDB {
		if !e.Local {
			ports[strings.ToLower(e.MAC)] = e.Port
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ports = ports
	for k, c := range t.states {
		macs, read := on[k.iface]
		if _, here := macs[k.mac]; here {
			if p := ports[k.mac]; p != 0 && !c.gone {
				c.port = p
			}
			continue
		}
		if read && !c.gone {
			c.gone, c.byEvent, c.goneAt = true, false, s.Time
			if !t.told(k.iface, c.last) {
				t.leave(c, k.mac, c.last, s.Time)
			}
		}
		if !c.gone || !c.charged {
			continue
		}
		// The bridge has learned the client behind another port: It is on
		// another AP.
		if p := ports[k.mac]; p != 0 && c.port != 0 && p != c.port {
			c.excuse()
			continue
		}
		for iface, macs := range on {
			if up, ok := macs[k.mac]; ok && iface != k.iface && !stayed(up, s.Time.Sub(c.last)) {
				c.excuse()
				break
			}
		}
	}
}

// StationEvents says that hostapd sends the joins and leaves of an interface
// from now on, or no longer does.
func (t *satTracker) StationEvents(iface string, on bool, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !on {
		delete(t.events, iface)
		return
	}
	if t.events == nil {
		t.events = map[string]time.Time{}
	}
	t.events[iface] = at
}

// StationJoined takes a join from hostapd's events.
func (t *satTracker) StationJoined(iface, mac string, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.joined == nil {
		t.joined = map[string]satJoin{}
	}
	if _, known := t.joined[mac]; known || len(t.joined) < satMaxStates {
		t.joined[mac] = satJoin{iface, at}
	}
	for k, c := range t.states {
		if k.mac == mac && k.iface != iface && c.gone && at.Sub(c.goneAt) <= satMoveSpan {
			c.excuse()
		}
	}
}

// StationLeft takes a leave from hostapd's events.
func (t *satTracker) StationLeft(iface, mac string, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := satKey{iface, mac}
	c := t.states[k]
	if c == nil { // joined and left between two readings
		if len(t.states) >= satMaxStates {
			return
		}
		if t.states == nil {
			t.states = map[satKey]*satState{}
		}
		// A reading from just before the leave can still list the client. It
		// has no score yet, so it gets a full one.
		c = &satState{last: at, windowAt: at, histNext: at, res: SatResult{Reported: 100, Real: 100, Now: 100}}
		t.states[k] = c
	}
	t.leave(c, mac, at, at)
	c.gone, c.byEvent, c.goneAt = true, true, at
	if j, ok := t.joined[mac]; ok && j.iface != iface && at.Sub(j.at) <= satMoveSpan {
		c.excuse()
	}
}

// sentAway notes that the daemon makes a client leave: Its next leave within
// span is no drop.
func (t *satTracker) sentAway(mac string, now time.Time, span time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.moved == nil {
		t.moved = map[string]satMove{}
	}
	mac = strings.ToLower(mac)
	if _, known := t.moved[mac]; known || len(t.moved) < satMaxStates {
		t.moved[mac] = satMove{now, now.Add(span)}
	}
}

// StationSink takes hostapd's station events.
type StationSink interface {
	StationEvents(iface string, on bool, at time.Time)
	StationJoined(iface, mac string, at time.Time)
	StationLeft(iface, mac string, at time.Time)
}

// Stations is where the station events of this AP go.
func Stations() StationSink { return &satClients }

// SentAway says that the daemon is about to disconnect a client.
func SentAway(mac string) { satClients.sentAway(mac, time.Now(), satKickSpan) }
