// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/netcheck"
)

// evAP is satAP with a bridge table and hostapd's events.
type evAP struct{ *satAP }

func newEvAP(ifaces ...string) evAP {
	a := evAP{newSatAP()}
	for _, i := range ifaces {
		a.t.StationEvents(i, true, a.t0)
	}
	return a
}

func (a evAP) at(sec int) time.Time       { return a.t0.Add(time.Duration(sec) * time.Second) }
func (a evAP) left(sec int, iface string) { a.t.StationLeft(iface, satMAC, a.at(sec)) }
func (a evAP) join(sec int, iface string) { a.t.StationJoined(iface, satMAC, a.at(sec)) }
func (a evAP) leaves(iface string) int    { return a.t.states[satKey{iface, satMAC}].leaves }

// readPort is a reading in which the bridge has the client behind this port.
func (a evAP) readPort(sec, port int, on map[string][]Station) {
	s := &Snapshot{Time: a.at(sec), FDB: []FDBEntry{{MAC: strings.ToUpper(satMAC), Port: port}, {MAC: satMAC, Port: 9, Local: true}}}
	for iface, stas := range on {
		s.Radios = append(s.Radios, Radio{VAPs: []Radio{{Iface: iface, Mode: "Master", Stations: stas}}})
	}
	a.t.noteLeaves(s)
	for iface, stas := range on {
		for _, st := range stas {
			a.res[iface] = a.t.score(iface, st, 5180, 100, s.Time)
		}
	}
}

func TestEventLeaves(t *testing.T) {
	for _, c := range []struct {
		name string
		run  func(a evAP)
		want int
	}{
		{"seen by the event and by the list", func(a evAP) {
			a.left(5, "ap0")
			a.read(10, one())
			a.join(12, "ap0")
			a.read(20, one(satSta(8)))
		}, 1},
		{"back before the next reading", func(a evAP) {
			a.left(5, "ap0")
			a.join(7, "ap0")
			a.read(10, one(satSta(3)))
		}, 1},
		{"three between two readings", func(a evAP) {
			for sec := 1; sec < 7; sec += 2 {
				a.left(sec, "ap0")
				a.join(sec+1, "ap0")
			}
			a.read(10, one(satSta(4)))
		}, 3},
		{"the list is older than the leave", func(a evAP) {
			a.left(9, "ap0")
			a.read(10, one(satSta(509)))
			a.read(20, one())
			a.join(22, "ap0")
			a.read(30, one(satSta(8)))
		}, 1},
		{"a list without the client says nothing", func(a evAP) {
			a.read(10, one())
			a.read(20, one(satSta(520)))
		}, 0},
		{"only the events count", func(a evAP) {
			a.read(10, one())
			a.read(20, one(satSta(2)))
		}, 0},
		{"a slow reading after a fresh join says nothing", func(a evAP) {
			a.left(1, "ap0")
			a.join(2, "ap0")
			a.read(4, one(satSta(2)))
			a.read(20, one(satSta(8))) // 18 s without the slow reading
		}, 1},
	} {
		a := newEvAP("ap0")
		a.read(0, one(satSta(500)))
		c.run(a)
		if got := a.leaves("ap0"); got != c.want {
			t.Errorf("%s: %d leaves, want %d", c.name, got, c.want)
		}
	}
}

// A client that joins and leaves between two readings counts too.
func TestEventLeaveUnseen(t *testing.T) {
	a := newEvAP("ap0")
	a.read(0, one())
	for _, sec := range []int{2, 5} {
		a.join(sec, "ap0")
		a.left(sec+1, "ap0")
	}
	a.join(8, "ap0")
	a.read(10, one(satSta(2)))
	if got := a.res["ap0"].Now; got != 90 {
		t.Errorf("score %d, want 90", got)
	}
}

func TestMovesAreNoDrops(t *testing.T) {
	both := func(iface string, up int) map[string][]Station {
		m := map[string][]Station{"ap0": nil, "ap1": nil}
		if iface != "" {
			m[iface] = []Station{satSta(up)}
		}
		return m
	}
	for _, events := range []bool{true, false} {
		left := func(a evAP, sec int) {
			if events {
				a.left(sec, "ap0")
			}
		}
		for _, c := range []struct {
			name string
			run  func(a evAP)
			want int
		}{
			{"dropped", func(a evAP) {
				left(a, 5)
				a.readPort(10, 1, both("", 0))
				a.readPort(20, 1, both("ap0", 3))
			}, 1},
			{"on another AP", func(a evAP) {
				left(a, 5)
				a.readPort(10, 2, both("", 0))
				a.readPort(20, 1, both("ap0", 3))
			}, 0},
			{"on another AP, learned a reading later", func(a evAP) {
				left(a, 5)
				a.readPort(10, 1, both("", 0))
				a.readPort(20, 2, both("", 0))
				a.readPort(30, 1, both("ap0", 3))
			}, 0},
			{"on the other band", func(a evAP) {
				left(a, 5)
				if events {
					a.join(5, "ap1")
				}
				a.read(10, both("ap1", 4))
				a.read(20, both("ap0", 3))
			}, 0},
			{"sent away", func(a evAP) {
				a.t.sentAway(strings.ToUpper(satMAC), a.at(4), satKickSpan)
				left(a, 5)
				a.read(10, both("", 0))
				a.read(20, both("ap0", 3))
			}, 0},
			{"asked to roam", func(a evAP) {
				a.t.sentAway(satMAC, a.at(1), satRoamSpan)
				a.read(10, both("ap0", 510))
				a.read(20, both("ap0", 520))
				left(a, 25)
				a.read(30, both("", 0))
			}, 0},
			{"sent away once, dropped later", func(a evAP) {
				a.t.sentAway(satMAC, a.at(1), satKickSpan)
				left(a, 2)
				a.read(10, both("ap0", 6))
				a.read(40, both("ap0", 36))
				left(a, 45)
				a.read(50, both("", 0))
			}, 1},
			{"sent away long ago", func(a evAP) {
				a.t.sentAway(satMAC, a.at(1), satKickSpan)
				a.read(10, both("ap0", 510))
				a.read(20, both("ap0", 520))
				left(a, 25)
				a.read(30, both("", 0))
			}, 1},
		} {
			a := newEvAP()
			if events {
				a = newEvAP("ap0", "ap1")
			}
			a.res = map[string]SatResult{}
			a.readPort(0, 1, both("ap0", 500))
			c.run(a)
			if got := a.leaves("ap0"); got != c.want {
				t.Errorf("%s, events %v: %d leaves, want %d", c.name, events, got, c.want)
			}
		}
	}
	// a list from before the leave does not hide the move
	a := newEvAP("ap0")
	a.res = map[string]SatResult{}
	a.readPort(0, 1, both("ap0", 500))
	a.left(9, "ap0")
	a.readPort(10, 1, both("ap0", 509))
	a.readPort(20, 2, both("", 0))
	if got := a.leaves("ap0"); got != 0 {
		t.Errorf("old list, then on another AP: %d leaves, want 0", got)
	}
	// hostapd may drop the old association only after the new one is there
	a = newEvAP("ap0", "ap1")
	a.read(0, both("ap0", 500))
	a.join(5, "ap1")
	a.left(5, "ap0")
	if got := a.leaves("ap0"); got != 0 {
		t.Errorf("joined there first: %d leaves, want 0", got)
	}
	a.left(7, "ap1") // and then it is gone from there
	if got := a.leaves("ap1"); got != 1 {
		t.Errorf("dropped after the move: %d leaves, want 1", got)
	}
}

// Without a socket the station lists count, and while a subscription comes and
// goes no leave counts twice.
func TestEventsComeAndGo(t *testing.T) {
	a := newEvAP()
	a.read(0, one(satSta(500)))
	a.read(10, one(satSta(3)))
	if got := a.leaves("ap0"); got != 1 {
		t.Errorf("no socket: %d leaves, want 1", got)
	}
	a.t.StationEvents("ap0", true, a.at(15))
	a.read(20, one(satSta(1))) // left before or after the subscription: The list decides
	if got := a.leaves("ap0"); got != 2 {
		t.Errorf("new socket: %d leaves, want 2", got)
	}
	a.left(25, "ap0")
	a.t.StationEvents("ap0", false, a.at(26)) // the Wi-Fi is reloaded
	a.read(30, one())
	a.read(40, one(satSta(3)))
	if got := a.leaves("ap0"); got != 3 {
		t.Errorf("reload: %d leaves, want 3", got)
	}
}

func TestEventStateBounded(t *testing.T) {
	a := newEvAP("ap0")
	for i := range 3 * satMaxStates {
		mac := fmt.Sprintf("02:00:00:02:%02x:%02x", i>>8, i&255)
		a.t.StationJoined("ap0", mac, a.at(0))
		a.t.StationLeft("ap0", mac, a.at(0))
		a.t.sentAway(mac, a.at(0), satKickSpan)
	}
	if len(a.t.states) > satMaxStates || len(a.t.joined) > satMaxStates || len(a.t.moved) > satMaxStates {
		t.Errorf("%d states, %d joins, %d moves", len(a.t.states), len(a.t.joined), len(a.t.moved))
	}
	a.t.clean(a.at(0))
	a.t.clean(a.at(121))
	if n := len(a.t.states) + len(a.t.joined) + len(a.t.moved); n != 0 {
		t.Errorf("%d entries left", n)
	}
}

func TestCheckScores(t *testing.T) {
	ok := netcheck.Checks{DNSLatency: -1, PingRTT: -1}
	for _, c := range []struct {
		name   string
		set    func(*netcheck.Checks)
		now    int
		reason int
	}{
		{"nothing asked", func(*netcheck.Checks) {}, 100, 0},
		{"no address", func(c *netcheck.Checks) { c.NoIP = true }, 0, 256},
		{"no DHCP server", func(c *netcheck.Checks) { c.NoIP, c.NoDHCP = true, true }, 0, 256},
		{"no gateway", func(c *netcheck.Checks) { c.NoARP = true }, 0, 512},
		{"one DNS timeout", func(c *netcheck.Checks) { c.DNSTimeouts = 1 }, 90, 1024},
		{"four DNS timeouts", func(c *netcheck.Checks) { c.DNSTimeouts = 4 }, 60, 1024},
		{"DNS in 0 ms", func(c *netcheck.Checks) { c.DNSLatency = 0 }, 100, 0},
		{"DNS in 30 ms", func(c *netcheck.Checks) { c.DNSLatency = 30 }, 99, 2048},
		{"DNS in 750 ms", func(c *netcheck.Checks) { c.DNSLatency = 750 }, 80, 2048},
		{"DNS in 9 s", func(c *netcheck.Checks) { c.DNSLatency = 9000 }, 60, 2048},
		{"ping 99 ms", func(c *netcheck.Checks) { c.PingRTT = 99 }, 100, 0},
		{"ping 400 ms", func(c *netcheck.Checks) { c.PingRTT = 400 }, 80, 4096},
		{"ping 2000 ms", func(c *netcheck.Checks) { c.PingRTT = 2000 }, 0, 4096},
	} {
		a := newSatAP()
		a.t.checks = func(string, time.Time, time.Time) netcheck.Checks { r := ok; c.set(&r); return r }
		a.read(0, one(satSta(500)))
		if r := a.res["ap0"]; r.Now != c.now || r.Real != c.now || r.Reason != c.reason || (r.Anomalies&c.reason != 0) != (c.now <= 79) {
			t.Errorf("%s: %+v, want %d for %d", c.name, r, c.now, c.reason)
		}
	}
}

// A timeout shows at once and is gone at once. Other scores are smoothed.
func TestCheckSmoothing(t *testing.T) {
	a := newSatAP()
	checks := netcheck.Checks{DNSLatency: -1, PingRTT: -1}
	var asked time.Time
	var log []string
	a.t.checks = func(_ string, since, _ time.Time) netcheck.Checks { asked = since; return checks }
	a.t.logf = func(f string, args ...any) { log = append(log, fmt.Sprintf(f, args...)) }
	a.read(0, one(satSta(500)))
	if want := a.t0.Add(-500 * time.Second); !asked.Equal(want) {
		t.Errorf("asked since %v, want %v", asked, want)
	}
	checks.NoIP, checks.NoDHCP = true, true
	a.read(15, one(satSta(515)))
	if r := a.res["ap0"]; r.Real != 0 || r.Reason != anomalyIP || r.Anomalies != anomalyIP|anomalyDHCP {
		t.Errorf("no address: %+v", r)
	}
	a.read(30, one(satSta(530)))
	checks.NoIP, checks.NoDHCP = false, false
	a.read(45, one(satSta(545)))
	// bit 256 forgets its zeros, bit 16384 averages them: (100+100+0+0)/4
	if r := a.res["ap0"]; r.Now != 100 || r.Real != 50 || r.Reason != anomalyDHCP || r.Anomalies != anomalyDHCP {
		t.Errorf("address again: %+v", r)
	}
	if len(log) != 1 || log[0] != "EXPERIENCE: "+satMAC+" on ap0: sta_ip_timeout, no_dhcp_response" {
		t.Errorf("log %q", log)
	}
}

// hostapd's leave arrives between a reading and its scoring, for a client that
// was never scored: Its score is full, not empty.
func TestLeaveBeforeFirstScore(t *testing.T) {
	a := newEvAP("ap0")
	a.read(0, one())
	a.left(11, "ap0")
	a.read(10, one(satSta(4)))
	if r := a.res["ap0"]; r != (SatResult{Reported: 100, Real: 100, Now: 100}) {
		t.Errorf("%+v", r)
	}
	a.join(15, "ap0")
	a.read(20, one(satSta(5)))
	if r := a.res["ap0"]; r.Now != 100 || a.leaves("ap0") != 1 {
		t.Errorf("back: %+v, %d leaves", r, a.leaves("ap0"))
	}
}

// Without a connected time the checks count from the first reading of the
// association, not from ever.
func TestCheckSince(t *testing.T) {
	a := newSatAP()
	var since time.Time
	a.t.checks = func(_ string, s, _ time.Time) netcheck.Checks {
		since = s
		return netcheck.Checks{DNSLatency: -1, PingRTT: -1}
	}
	for _, c := range []struct {
		sec, up int
		gone    bool
		want    int // s
	}{{0, 0, false, 0}, {10, 0, false, 0}, {20, 0, true, 0}, {30, 0, false, 30}, {40, 0, false, 30}, {50, 15, false, 35}} {
		if c.gone {
			a.read(c.sec, one())
			continue
		}
		a.read(c.sec, one(satSta(c.up)))
		if want := a.t0.Add(time.Duration(c.want) * time.Second); !since.Equal(want) {
			t.Errorf("at %d s: since %v, want %d s", c.sec, since.Sub(a.t0), c.want)
		}
	}
}

// The same with real frames: Queries from before an absence stay there.
func TestCheckOldQueries(t *testing.T) {
	a := newSatAP()
	w := &netcheck.Watch{}
	a.t.checks = w.Check
	query := func(sec int, id byte) {
		f := make([]byte, 54)
		copy(f, []byte{2, 0, 0, 0, 0, 0xfe, 2, 0, 0, 0, 0x40, 1, 8, 0, 0x45})
		f[23], f[35], f[37], f[43] = 17, id, 53, id // UDP from port id to 53, query id
		w.Frame("ap0", f, false, a.t0.Add(time.Duration(sec)*time.Second))
	}
	a.read(0, one(satSta(0)))
	for id := range byte(4) {
		query(8, id+1)
	}
	a.read(10, one())
	a.read(20, one(satSta(0)))
	if r := a.res["ap0"]; r.Now != 100 {
		t.Errorf("back with old queries: %+v", r)
	}
	query(21, 9)
	a.read(32, one(satSta(0)))
	if r := a.res["ap0"]; r.Now != 90 || r.ReasonNow != anomalyDNSTimeout {
		t.Errorf("a query of its own: %+v", r)
	}
}
