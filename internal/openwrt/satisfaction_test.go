// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	satMAC   = "02:00:00:00:40:01"
	satFast  = 866700 // kbit/s
	satEvery = 10     // s, the default time between two readings
)

// satAP is an AP with two interfaces, read at times of the test's choice.
type satAP struct {
	t   *satTracker
	t0  time.Time
	res map[string]SatResult // by interface, of the last reading
}

func newSatAP() *satAP { return &satAP{t: &satTracker{}, t0: time.Unix(1000, 0)} }

// read scores one reading, sec seconds after the start, in the order Fields
// does. on lists the clients per interface, an interface not in it is missing
// from the reading.
func (a *satAP) read(sec int, on map[string][]Station) {
	s := &Snapshot{Time: a.t0.Add(time.Duration(sec) * time.Second)}
	for iface, stas := range on {
		s.Radios = append(s.Radios, Radio{VAPs: []Radio{{Iface: iface, Mode: "Master", Stations: stas}}})
	}
	a.t.noteLeaves(s)
	a.res = map[string]SatResult{}
	for iface, stas := range on {
		for _, st := range stas {
			a.res[iface] = a.t.score(iface, st, 5180, 100, s.Time)
		}
	}
	a.t.clean(s.Time)
}

// satSta is a client that has been connected for up seconds.
func satSta(up int) Station { return Station{MAC: satMAC, TxRate: satFast, Connected: int64(up)} }

func one(st ...Station) map[string][]Station { return map[string][]Station{"ap0": st} }

func TestDisconnectScore(t *testing.T) {
	for leaves, want := range []int{100, 100, 90, 80, 70, 60} {
		if got := disconnectScore(leaves); got != want {
			t.Errorf("%d leaves: %d, want %d", leaves, got, want)
		}
	}
	if got := disconnectScore(30); got != 0 {
		t.Errorf("30 leaves: %d, want 0", got)
	}
}

// Leaves seen as an absence and leaves seen by the connected time alone count
// the same, one each.
func TestLeaveCount(t *testing.T) {
	for n, want := range []int{100, 100, 90, 80, 70, 60} {
		t.Run(fmt.Sprintf("absent %d times", n), func(t *testing.T) {
			a := newSatAP()
			a.read(0, one(satSta(500)))
			for i := range n {
				a.read(10*i+5, one())
				a.read(10*i+10, one(satSta(2)))
			}
			a.read(55, one(satSta(1000)))
			if got := a.res["ap0"].Now; got != want {
				t.Errorf("score %d, want %d", got, want)
			}
		})
		t.Run(fmt.Sprintf("back between readings %d times", n), func(t *testing.T) {
			a := newSatAP()
			a.read(0, one(satSta(500)))
			for i := range n {
				a.read(10*i+10, one(satSta(1)))
			}
			a.read(55, one(satSta(1000)))
			if got := a.res["ap0"].Now; got != want {
				t.Errorf("score %d, want %d", got, want)
			}
		})
	}
}

func TestLeaveWindow(t *testing.T) {
	a := newSatAP()
	a.read(0, one(satSta(500)))
	for _, sec := range []int{10, 20, 30} {
		a.read(sec, one(satSta(1)))
	}
	for _, c := range []struct{ sec, want int }{{40, 80}, {59, 80}, {60, 80}, {61, 100}, {70, 100}} {
		a.read(c.sec, one(satSta(c.sec-29)))
		if got := a.res["ap0"].Now; got != c.want {
			t.Errorf("at %d s: %d, want %d", c.sec, got, c.want)
		}
	}
	// a new window starts from nothing: One leave is free again
	a.read(80, one(satSta(1)))
	if got := a.res["ap0"].Now; got != 100 {
		t.Errorf("first leave of the next window: %d, want 100", got)
	}
}

func TestLeaveMemory(t *testing.T) {
	a := newSatAP()
	a.read(0, one(satSta(500)))
	a.read(10, one(satSta(1)))
	a.read(20, one())
	a.read(50, one(satSta(1))) // back within 60 s: The count is kept
	if got := a.res["ap0"].Now; got != 90 {
		t.Errorf("back after 30 s: %d, want 90", got)
	}
	a.read(100, one())
	a.read(120, one()) // cleanup, gone for 20 s only
	if len(a.t.states) != 1 {
		t.Fatalf("forgotten after 20 s")
	}
	a.read(230, one())
	if len(a.t.states) != 1 {
		t.Fatalf("cleanup ran after 110 s")
	}
	a.read(240, one())
	if len(a.t.states) != 0 {
		t.Fatalf("kept after 140 s: %d", len(a.t.states))
	}
	a.read(250, one(satSta(1)))
	if got := a.res["ap0"]; got.Now != 100 || got.Real != 100 {
		t.Errorf("back after it was forgotten: %+v", got)
	}
}

func TestLeavePerInterface(t *testing.T) {
	a := newSatAP()
	at := func(iface string, up int) map[string][]Station {
		m := map[string][]Station{"ap0": nil, "ap1": nil}
		m[iface] = []Station{satSta(up)}
		return m
	}
	leaves := func(iface string, want int) {
		t.Helper()
		if got := a.t.states[satKey{iface, satMAC}].leaves; got != want {
			t.Errorf("%s: %d leaves, want %d", iface, got, want)
		}
	}
	a.read(0, at("ap0", 500))
	for sec := 10; sec <= 40; sec += 20 { // to the other band and back is no drop
		a.read(sec, at("ap1", 3))
		a.read(sec+10, at("ap0", 3))
	}
	leaves("ap0", 0)
	leaves("ap1", 0)
	a.read(50, at("ap0", 3)) // a drop on one interface is none on the other
	a.read(55, at("ap0", 2))
	leaves("ap0", 2)
	leaves("ap1", 0)
	if got := a.res["ap0"].Now; got != 90 {
		t.Errorf("two leaves on ap0: %d, want 90", got)
	}
}

func TestNoFalseLeave(t *testing.T) {
	leaves := func(a *satAP) int { return a.t.states[satKey{"ap0", satMAC}].leaves }
	a := newSatAP()
	a.read(0, one(satSta(500)))
	a.read(10, map[string][]Station{}) // the interface is missing from a reading
	a.read(20, one(satSta(520)))
	a.read(30, one(satSta(526))) // the reading took longer
	if got := leaves(a); got != 0 {
		t.Errorf("steady client: %d leaves, want 0", got)
	}
	a.read(40, map[string][]Station{})
	a.read(50, one(satSta(5))) // the Wi-Fi was reloaded
	if got := leaves(a); got != 1 {
		t.Errorf("reload: %d leaves, want 1", got)
	}

	a = newSatAP() // a driver without a connected time
	for i := range 5 {
		a.read(i*satEvery, one(satSta(0)))
	}
	if got := leaves(a); got != 0 {
		t.Errorf("no connected time: %d leaves, want 0", got)
	}
}

func TestDisconnectAnomaly(t *testing.T) {
	a := newSatAP()
	a.read(0, one(satSta(500)))
	for sec := 1; sec <= 8; sec++ {
		a.read(sec, one(satSta(0)))
	}
	// connected 0 s after 0 s is not told apart from a driver without the
	// field, so only the first of these counts
	if got := a.t.states[satKey{"ap0", satMAC}].leaves; got != 1 {
		t.Errorf("leaves = %d, want 1", got)
	}

	a = newSatAP()
	a.read(0, one(satSta(500)))
	for sec := 1; sec <= 10; sec++ {
		if sec%2 == 1 {
			a.read(sec, one())
		} else {
			a.read(sec, one(satSta(1)))
		}
	}
	// 5 leaves: 60 now, the mean with the first sample (100) is 80
	if r := a.res["ap0"]; r.Now != 60 || r.Real != 80 || r.Anomalies != 0 {
		t.Errorf("5 leaves: %+v", r)
	}
	a.read(15, one(satSta(6)))
	a.read(30, one(satSta(21))) // (60 + 100 + 60) / 3
	if r := a.res["ap0"]; r.Real != 73 || r.Reported != 73 || r.Anomalies != anomalyDisconnect {
		t.Errorf("5 leaves, two samples: %+v", r)
	}
}

func TestSteadyClient(t *testing.T) {
	for _, step := range []int{1, 2, 7, 10, 13, 90} {
		a := newSatAP()
		for sec := 0; sec <= 600; sec += step {
			st := satSta(100 + sec)
			st.TxPackets, st.TxRetries = int64(50*sec), int64(5*sec)
			a.read(sec, one(st))
			if r := a.res["ap0"]; r != (SatResult{Reported: 100, Real: 100, Now: 100}) {
				t.Fatalf("reading every %d s, at %d s: %+v", step, sec, r)
			}
		}
		c := a.t.states[satKey{"ap0", satMAC}]
		if len(c.hist) != satHistSlots || len(c.rates) != satRateSlots || len(c.txs) > 7 {
			t.Errorf("reading every %d s: %d history, %d rate, %d counter samples", step, len(c.hist), len(c.rates), len(c.txs))
		}
	}
}

// The smoothed value is the mean of the current one and 4 samples 15 s apart.
func TestSatHistory(t *testing.T) {
	for _, c := range []struct {
		step int
		want []int // seconds at which a sample is stored
	}{
		{1, []int{0, 15, 30, 45, 60, 75}},
		{10, []int{0, 20, 30, 50, 60, 80}},
		{12, []int{0, 24, 36, 48, 60, 84}},
		{20, []int{0, 20, 40, 60, 80}},
	} {
		a := newSatAP()
		var got []int
		var before time.Time
		for sec := 0; sec <= 84; sec += c.step {
			a.read(sec, one(satSta(100+sec)))
			if next := a.t.states[satKey{"ap0", satMAC}].histNext; next != before {
				got, before = append(got, sec), next
			}
		}
		if fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("reading every %d s: samples at %v, want %v", c.step, got, c.want)
		}
	}

	// 500 kbit/s from the start (score 0), then fast: Each reading averages
	// the current value with the samples stored before it
	a := newSatAP()
	slow := satSta(100)
	slow.TxRate = 500
	a.read(0, one(slow))
	if r := a.res["ap0"]; r != (SatResult{Reported: 60, Anomalies: anomalyPHYRate, Reason: anomalyPHYRate, AnomaliesNow: anomalyPHYRate, ReasonNow: anomalyPHYRate}) {
		t.Errorf("slow client: %+v", r)
	}
	a.t.states[satKey{"ap0", satMAC}].rates = nil // the rate mean has its own test
	for _, c := range []struct{ sec, real int }{{1, 50}, {14, 50}, {15, 50}, {16, 66}, {31, 66}, {46, 75}, {60, 80}, {61, 100}} {
		a.read(c.sec, one(satSta(100+c.sec)))
		if r := a.res["ap0"]; r.Now != 100 || r.Real != c.real {
			t.Errorf("at %d s: %+v, want real %d", c.sec, r, c.real)
		}
	}
}

func TestRateMean(t *testing.T) {
	for _, c := range []struct {
		rates []int
		want  int
	}{{nil, 0}, {[]int{0, 0}, 0}, {[]int{6000}, 6000}, {[]int{6000, 0, 12000}, 9000}} {
		if got := rateMean(c.rates); got != c.want {
			t.Errorf("%v: %d, want %d", c.rates, got, c.want)
		}
	}
	for _, c := range []struct {
		name  string
		step  int
		rates []int // one per reading
		want  []int // the samples kept
	}{
		{"each reading at 10 s", 10, []int{1, 2, 3, 4, 5, 6, 7, 8}, []int{3, 4, 5, 6, 7, 8}},
		{"every second one at 5 s", 5, []int{1, 2, 3, 4, 5}, []int{1, 3, 5}},
		{"each reading at 25 s", 25, []int{1, 2, 0, 4}, []int{1, 2, 0, 4}},
	} {
		a := newSatAP()
		for i, r := range c.rates {
			st := satSta(100 + i*c.step)
			st.TxRate = r
			a.read(i*c.step, one(st))
		}
		if got := a.t.states[satKey{"ap0", satMAC}].rates; fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// Retries and attempts are counted over 61 s, and the 180 attempts too.
func TestRetryWindow(t *testing.T) {
	a := newSatAP()
	read := func(sec int, packets, retries int64) int {
		st := satSta(1000 + sec)
		st.TxPackets, st.TxRetries = packets, retries
		a.read(sec, one(st))
		return a.res["ap0"].Now
	}
	for _, c := range []struct {
		sec              int
		packets, retries int64
		want             int
	}{
		{0, 1000, 900, 100}, // counters from before are not counted
		{10, 1080, 980, 100},
		{20, 1100, 1000, 88}, // 100 retries of 200 attempts over 20 s
		{30, 1100, 1000, 88},
		{60, 1100, 1000, 88},
		{70, 1100, 1000, 100}, // 40 attempts are left in the window
		{90, 1100, 1000, 100},
		{100, 5, 50, 100}, // counters restarted
		{110, 105, 150, 88},
	} {
		if got := read(c.sec, c.packets, c.retries); got != c.want {
			t.Errorf("at %d s: %d, want %d", c.sec, got, c.want)
		}
	}
	// readings more than 61 s apart: The movement since the last one
	if got := read(200, 205, 250); got != 88 {
		t.Errorf("after 90 s: %d, want 88", got)
	}
}

// Readings without a client's interface do not keep its state for ever.
func TestSatBounded(t *testing.T) {
	a := newSatAP()
	for i := range 1000 {
		st := satSta(1)
		st.MAC = fmt.Sprintf("02:00:00:01:%02x:%02x", i>>8, i&255)
		a.read(i*satEvery, one(st))
		if n := len(a.t.states); n > 20 {
			t.Fatalf("%d clients kept", n)
		}
	}
	a.read(20000, map[string][]Station{})
	if n := len(a.t.states); n != 0 {
		t.Errorf("%d clients kept without their interface", n)
	}
}

// A mesh uplink has no score field and stays out of every mean.
func TestSatMeshUplink(t *testing.T) {
	parent := Station{MAC: "02:00:00:00:41:01", TxRate: 500, Authorized: true}
	s := &Snapshot{Time: time.Unix(1000, 0), Radios: []Radio{{Band: "na", VAPs: []Radio{
		{Iface: "sat-ap0", Mode: "Master", SSID: "a", Stations: []Station{satSta(100)}},
		{Iface: "sat-sta0", Mode: "Client", SSID: "b", Stations: []Station{parent}},
	}}}}
	f := s.Fields(nil, CfgInfo{}, nil)
	vaps := f["vap_table"].([]map[string]any)
	if len(vaps) != 2 {
		t.Fatalf("vap_table: %v", vaps)
	}
	up := vaps[1]["sta_table"].([]map[string]any)[0]
	if _, scored := up["satisfaction"]; vaps[1]["usage"] != "uplink" || scored {
		t.Errorf("uplink row: %v", up)
	}
	if vaps[0]["satisfaction"] != 100 || f["satisfaction"] != 100 {
		t.Errorf("VAP %v, AP %v, want 100", vaps[0]["satisfaction"], f["satisfaction"])
	}
}

// Fields counts a leave from the readings alone.
func TestSatFieldsLeaves(t *testing.T) {
	st := satSta(500)
	st.MAC = "02:00:00:00:42:01"
	t0 := time.Unix(5000, 0)
	read := func(sec, up int) map[string]any {
		st.Connected = int64(up)
		s := &Snapshot{Time: t0.Add(time.Duration(sec) * time.Second), Radios: []Radio{{Band: "na", VAPs: []Radio{
			{Iface: "sat-ap1", Mode: "Master", SSID: "a", Stations: []Station{st}},
		}}}}
		return s.Fields(nil, CfgInfo{}, nil)["vap_table"].([]map[string]any)[0]["sta_table"].([]map[string]any)[0]
	}
	read(0, 500)
	read(10, 2)
	row := read(20, 2)
	if row["satisfaction_now"] != 90 || row["satisfaction_real"] != 95 || row["satisfaction"] != 95 || row["anomalies"] != 0 {
		t.Errorf("two leaves: now %v real %v reported %v anomalies %v", row["satisfaction_now"], row["satisfaction_real"], row["satisfaction"], row["anomalies"])
	}
}

// An idle client whose few frames are retried, and one small burst of retries,
// cost nothing. A busy client with the same share is scored.
func TestRetryIdle(t *testing.T) {
	for _, c := range []struct {
		name             string
		packets, retries func(sec int) int
		want             int
	}{
		{"10 packets and 30 retries a minute", func(s int) int { return s / 6 }, func(s int) int { return s / 2 }, 100},
		{"one burst", func(s int) int { return min(5, s/20) }, func(s int) int { return 35 * min(1, s/100) }, 100},
		{"1 packet and 3 retries a second", func(s int) int { return s }, func(s int) int { return 3 * s }, 75},
	} {
		for _, step := range []int{1, 10} {
			a := newSatAP()
			low := 100
			for sec := 0; sec <= 300; sec += step {
				st := satSta(1000 + sec)
				st.TxPackets, st.TxRetries = int64(c.packets(sec)), int64(c.retries(sec))
				a.read(sec, one(st))
				low = min(low, a.res["ap0"].Now)
			}
			if low != c.want {
				t.Errorf("%s, reading every %d s: lowest %d, want %d", c.name, step, low, c.want)
			}
			if bad := a.res["ap0"].Anomalies == anomalyRetries; bad != (c.want < 80) {
				t.Errorf("%s, reading every %d s: %+v", c.name, step, a.res["ap0"])
			}
		}
	}
}

// How far back the retries are counted, as docs/internals.md gives it.
func TestRetrySpan(t *testing.T) {
	for step := 1; step <= 61; step++ {
		a := newSatAP()
		lo, hi := 1000, 0
		for sec := 0; sec <= 1200; sec += step {
			var base time.Time
			if c := a.t.states[satKey{"ap0", satMAC}]; c != nil {
				for _, x := range c.txs { // the oldest one in the window
					if base = x.at; a.t0.Add(time.Duration(sec)*time.Second).Sub(base) <= satRetryWindow {
						break
					}
				}
			}
			a.read(sec, one(satSta(100+sec)))
			if sec > 200 {
				span := sec - int(base.Sub(a.t0)/time.Second)
				lo, hi = min(lo, span), max(hi, span)
			}
		}
		want := 40
		if step > 20 {
			want = 31
		}
		if lo < want || hi > 61 {
			t.Errorf("reading every %d s: %d to %d s, want %d to 61", step, lo, hi, want)
		}
	}
}

// Readings that say nothing about a leave: The client stays at 100 and no
// leave is left in its count.
func TestSteadyClientOddReadings(t *testing.T) {
	const day = 86400
	for _, c := range []struct {
		name string
		up   func(i, sec int) int // connected time, -1 = not in the list
	}{
		{"every second reading 7 s slow", func(i, sec int) int { return day + sec - 7*(i%2) }},
		{"every second reading 30 s slow", func(i, sec int) int { return day + sec - 30*(i%2) }},
		{"constant connected time", func(int, int) int { return 300 }},
		{"missing from three lists", func(i, sec int) int {
			if i == 2 || i == 4 || i == 6 {
				return -1
			}
			return day + sec
		}},
		{"missing from two lists in a row", func(i, sec int) int {
			if i == 2 || i == 3 {
				return -1
			}
			return day + sec
		}},
	} {
		a := newSatAP()
		for i := range 20 {
			up := c.up(i, i*satEvery)
			if up < 0 {
				a.read(i*satEvery, one())
				continue
			}
			a.read(i*satEvery, one(satSta(up)))
			if r := a.res["ap0"]; r != (SatResult{Reported: 100, Real: 100, Now: 100}) {
				t.Errorf("%s, at %d s: %+v", c.name, i*satEvery, r)
			}
		}
		if n := a.t.states[satKey{"ap0", satMAC}].leaves; n != 0 {
			t.Errorf("%s: %d leaves, want 0", c.name, n)
		}
	}
}

// Wi-Fi reloads cost every client a leave each, the first one is free.
func TestLeaveReloads(t *testing.T) {
	for n, want := range []int{100, 100, 90, 80} {
		a := newSatAP()
		a.read(0, one(satSta(500)))
		for i := range n {
			a.read(20*i+10, one())
			a.read(20*i+20, one(satSta(5)))
		}
		if got := a.res["ap0"].Now; n > 0 && got != want {
			t.Errorf("%d reloads: %d, want %d", n, got, want)
		}
	}
}

// steadyFields is the inform of the 12th reading of an AP with one steady
// client per band and a mesh uplink.
func steadyFields(t *testing.T) string {
	t.Helper()
	var prev *Snapshot
	var f map[string]any
	for i := range 12 {
		st := Station{MAC: "02:00:00:00:43:01", TxRate: 60000, RxRate: 1000, Signal: -60, Noise: -95, MHz: 80, NSS: 2,
			Connected: int64(100 + i*10), TxPackets: int64(i * 200), TxRetries: int64(i * 10)}
		ng, up := st, st
		ng.MAC, up.MAC = "02:00:00:00:43:02", "02:00:00:00:43:03"
		s := &Snapshot{Time: time.Unix(int64(50000+i*10), 0), Radios: []Radio{
			{Band: "ng", VAPs: []Radio{{Iface: "steady0", Mode: "Master", SSID: "b", Stations: []Station{ng}}}},
			{Band: "na", VAPs: []Radio{
				{Iface: "steady1", Mode: "Master", SSID: "b", Stations: []Station{st}},
				{Iface: "steady2", Mode: "Client", SSID: "m", Stations: []Station{up}},
			}},
		}}
		f, prev = s.Fields(prev, CfgInfo{}, nil), s
	}
	b, err := json.MarshalIndent(f, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

// The inform of steady clients is what version 0.6.0 sent, plus the fields
// satisfaction_reason, satisfaction_reason_now and anomalies_now per client and
// anomalies_bar_chart per VAP. After an intended change, UPDATE_STEADY=1 writes
// the file again.
func TestSteadyFields(t *testing.T) {
	if os.Getenv("UPDATE_STEADY") != "" {
		if err := os.WriteFile("testdata/fields-steady.json", []byte(steadyFields(t)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile("testdata/fields-steady.json")
	if err != nil {
		t.Fatal(err)
	}
	got, wanted := strings.Split(steadyFields(t), "\n"), strings.Split(string(want), "\n")
	for i := range min(len(got), len(wanted)) {
		if got[i] != wanted[i] {
			t.Fatalf("line %d: %s, want %s", i+1, got[i], wanted[i])
		}
	}
	if len(got) != len(wanted) {
		t.Errorf("%d lines, want %d", len(got), len(wanted))
	}
}

func TestPhyScoreFrequency(t *testing.T) {
	for _, c := range []struct{ kbps, mhz, want int }{
		{6000, 2437, 100}, {6000, 4799, 100}, // below 4800 MHz the rate does not count
		{6000, 4800, 71}, {6000, 5180, 71}, {6000, 5955, 71}, {500, 6415, 0},
		{27500, 4920, 97}, {27500, 5000, 97}, {30000, 5000, 100}, {60000, 4920, 100},
		{27500, 5180, 95}, {60000, 5180, 96}, {60000, 5955, 96}, {150000, 5955, 100},
	} {
		if got := phyScore(c.kbps, 100, c.mhz); got != c.want {
			t.Errorf("%d kbit/s at %d MHz: %d, want %d", c.kbps, c.mhz, got, c.want)
		}
	}
	for _, c := range []struct {
		mhz  int
		band string
		want int
	}{{5955, "6e", 5955}, {4920, "na", 4920}, {0, "ng", 0}, {0, "", 0}, {0, "na", 5180}, {0, "6e", 5955}} {
		if got := satFreq(c.mhz, c.band); got != c.want {
			t.Errorf("%d MHz, band %q: %d, want %d", c.mhz, c.band, got, c.want)
		}
	}
}

// A slow 6 GHz client is scored, from the frequency iwinfo reports.
func TestSat6GHz(t *testing.T) {
	out := `=== board
{"hostname":"ap","model":"m","release":{"description":"OpenWrt"}}
=== iface sat6 phy0
{"ssid":"x","bssid":"02:00:00:00:00:06","mode":"Master","channel":1,"frequency":5955,"txpower":17}
=== assoc sat6
{"results":[{"mac":"02:00:00:00:44:01","connected_time":60,"rx":{},"tx":{"rate":6000}}]}
`
	s, err := Parse([]byte(out), time.Unix(7000, 0))
	if err != nil {
		t.Fatal(err)
	}
	row := s.Fields(nil, CfgInfo{}, nil)["vap_table"].([]map[string]any)[0]["sta_table"].([]map[string]any)[0]
	if row["satisfaction"] != 71 || row["satisfaction_reason"] != anomalyPHYRate {
		t.Errorf("satisfaction %v, reason %v", row["satisfaction"], row["satisfaction_reason"])
	}
}

// The reason is the bit of the lowest sub-score, the lowest bit of equal ones,
// and 0 at 100. The _now fields follow the current values alone.
func TestSatReason(t *testing.T) {
	a := newSatAP()
	a.read(0, one(satSta(500)))
	a.read(10, one(satSta(1)))
	if r := a.res["ap0"]; r.Reason != 0 || r.ReasonNow != 0 || r.Anomalies != 0 || r.AnomaliesNow != 0 {
		t.Errorf("one leave: %+v", r)
	}
	a.read(20, one(satSta(1)))
	if r := a.res["ap0"]; r.Reason != anomalyDisconnect || r.ReasonNow != anomalyDisconnect || r.Anomalies != 0 || r.AnomaliesNow != 0 {
		t.Errorf("two leaves: %+v", r)
	}
	slow := satSta(1)
	slow.TxRate = 6000 // 71, below the 80 of three leaves
	a.read(30, one(slow))
	if r := a.res["ap0"]; r.ReasonNow != anomalyPHYRate || r.AnomaliesNow != anomalyPHYRate || r.Reason != anomalyPHYRate || r.Anomalies != 0 {
		t.Errorf("slow with three leaves: %+v", r)
	}

	a = newSatAP() // the average keeps the reason when the current value is fine again
	a.read(0, one(slow))
	fine := satSta(11)
	fine.TxRate = 2000000
	a.read(10, one(fine))
	if r := a.res["ap0"]; r.Now != 100 || r.ReasonNow != 0 || r.AnomaliesNow != 0 || r.Real != 85 || r.Reason != anomalyPHYRate {
		t.Errorf("fine again: %+v", r)
	}
}

func TestAnomaliesBarChart(t *testing.T) {
	got := anomaliesBarChart([]int{0, anomalyPHYRate, anomalyPHYRate | anomalyDisconnect, anomalyRetries})
	want := map[string]int{"low_phy_rate": 2, "high_wifi_retries": 1, "high_disconnect_count": 1}
	if len(got) != 16 {
		t.Errorf("%d names, want 16", len(got))
	}
	for name, n := range got {
		if n != want[name] {
			t.Errorf("%s: %d, want %d", name, n, want[name])
		}
	}

	// per VAP, with and without clients
	slow := satSta(100)
	slow.MAC, slow.TxRate = "02:00:00:00:45:01", 6000
	s := &Snapshot{Time: time.Unix(8000, 0), Radios: []Radio{{Band: "na", VAPs: []Radio{
		{Iface: "chart0", Mode: "Master", SSID: "a", Stations: []Station{slow}},
		{Iface: "chart1", Mode: "Master", SSID: "b"},
	}}}}
	for i, v := range s.Fields(nil, CfgInfo{}, nil)["vap_table"].([]map[string]any) {
		chart := v["anomalies_bar_chart"].(map[string]int)
		if len(chart) != 16 || chart["low_phy_rate"] != 1-i {
			t.Errorf("VAP %d: %v", i, chart)
		}
	}
}
