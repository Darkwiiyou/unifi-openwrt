// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"strings"
	"sync"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/netcheck"
)

// Wi-Fi experience ("satisfaction"), after UAP firmware 6.8.2
// (docs/internals.md: read from libubnt's calc_sta_satisfaction and mcad in the
// public firmware). Per client and AP interface, sub-scores 0..100:
//
//	PHY rate (anomaly bit 2, from 4800 MHz up: 2.4 GHz is always 100):
//	  rate = mean of the non-zero values among the last 6 samples, one per 10 s
//	  eff = rate * avail / 100, avail = min(100, 100 + cu_self_rx + cu_self_tx - cu_total)
//	  <1 Mbps 0; 1-10 -> 60-80; 10-15 -> 80-90; 15-25 -> 90-95; 25-150 -> 95-100; above 100
//	  (up to 5000 MHz the last step is 25-30)
//	Wi-Fi retries (bit 16): Over the last 61 s, needs >= 180 tx attempts in them;
//	  pct = 100*retries/attempts; <= 25 -> 100, else 100 - 51*(pct-25)/100
//	Disconnects (bit 8192): 100 - 10*(leaves-1), leaves counted in windows of 60 s
//	  (satisfaction_leaves.go)
//
// And with the connection checks on (-experience-checks, internal/netcheck):
//
//	No address from DHCP (bit 256), no answer to DHCP at all (16384), no answer
//	  to ARP for the gateway (512): 0
//	DNS timeouts (bit 1024): 100 - 10*timeouts in 30 s
//	DNS latency (bit 2048): 100 - 40*min(ms, 1500)/1500
//	Ping (bit 4096): <= 99 ms -> 100, else 100 - (ms-100)/15
//
// The firmware scores retries only on radio chip types 17, 18 and 23. The
// AC Pro and AC HD families have others and always score 100. The daemon scores
// them for every model, and asks for 180 attempts where the firmware asks for
// 30: In 61 s even an idle client makes 30, and a few lost frames would count.
//
// Each sub-score is averaged over the current value and up to 4 samples, one
// per 15 s. satisfaction_real = the lowest average, anomalies = bits of
// averages <= 79, satisfaction_reason = the bit of the lowest average (0 at
// 100), and the reported satisfaction is satisfaction_real limited to 60..100.
// The _now fields say the same of the current values. For bits 256, 512 and
// 1024 a current 0 is the average, and an earlier 0 is left out of it. Signal
// strength is not an input. Not computed here: TCP latency and the drop score of
// chip types 17 and 23.
//
// The clock is that of the AP readings. A sample that falls due between two
// readings is taken at the next one, and never more than one per reading.

const (
	satHistEvery   = 15 * time.Second // one history sample per sub-score
	satHistSlots   = 4
	satInputEvery  = 10 * time.Second // one sample of the rate and the tx counters
	satRateSlots   = 6
	satRetryWindow = 61 * time.Second
	satRetryMin    = 180             // tx attempts in the window (30 per 10 s)
	satLeaveWindow = time.Minute     // the leave count starts again at the first scoring after this
	satForget      = time.Minute     // a client gone for longer is forgotten ...
	satCleanEvery  = 2 * time.Minute // ... by a cleanup that runs this often
	satUptimeSlack = 5               // s between a client's connected time and the clock that mean nothing

	satCheckLog = time.Minute // a client's failed checks are logged at most this often

	anomalyPHYRate     = 2
	anomalyRetries     = 16
	anomalyIP          = 256
	anomalyARP         = 512
	anomalyDNSTimeout  = 1024
	anomalyDNSLatency  = 2048
	anomalyPing        = 4096
	anomalyDisconnect  = 8192
	anomalyDHCP        = 16384
	anomaliesOfTraffic = anomalyIP | anomalyARP | anomalyDNSTimeout | anomalyDNSLatency | anomalyPing | anomalyDHCP
)

// satBits: The anomaly bit of each sub-score, in the order of satScores.
var satBits = satScores{anomalyPHYRate, anomalyRetries, anomalyIP, anomalyARP, anomalyDNSTimeout,
	anomalyDNSLatency, anomalyPing, anomalyDisconnect, anomalyDHCP}

// satScores holds one value per sub-score, -1 = not computed.
type satScores [9]int

// checkScores fills in the sub-scores of the connection checks.
func (s *satScores) checkScores(c netcheck.Checks) {
	failed := func(bad bool) int {
		if bad {
			return 0
		}
		return 100
	}
	s[2], s[3], s[8] = failed(c.NoIP), failed(c.NoARP), failed(c.NoDHCP)
	s[4] = max(0, 100-10*c.DNSTimeouts)
	s[5], s[6] = 100, 100
	if c.DNSLatency >= 0 {
		s[5] = int(100 - 40*(float64(min(c.DNSLatency, 1500))/1500))
	}
	if c.PingRTT > 99 {
		s[6] = max(0, 100-(c.PingRTT-100)/15)
	}
}

// satMean smooths one sub-score. -1 = nothing to go by.
func satMean(bit, now int, hist []satScores, i int) int {
	timeout := bit&(anomalyIP|anomalyARP|anomalyDNSTimeout) != 0
	if timeout && now == 0 {
		return 0
	}
	sum, n := 0, 0
	if now >= 0 {
		sum, n = now, 1
	}
	for _, h := range hist {
		if v := h[i]; v > 0 || v == 0 && !timeout {
			sum, n = sum+v, n+1
		}
	}
	if n == 0 {
		return -1
	}
	return sum / n
}

// SatResult is one client's score.
type SatResult struct {
	Reported  int // satisfaction: Real limited to 60..100
	Real      int // satisfaction_real
	Now       int // satisfaction_now: The current values only
	Anomalies int // bits of sub-scores averaging <= 79
	Reason    int // satisfaction_reason: The bit of the lowest average, 0 at 100

	AnomaliesNow, ReasonNow int // the same of the current values
}

// satBitNames: The name of each anomaly bit, lowest first, as the firmware's
// anomalies_bar_chart_keys has them.
var satBitNames = [16]string{"weak_signal", "low_phy_rate", "high_tcp_packet_loss", "high_tcp_latency",
	"high_wifi_retries", "poor_stream_eff", "sleepy_client", "high_wifi_latency",
	"sta_ip_timeout", "sta_arp_timeout", "sta_dns_timeout", "high_dns_latency",
	"high_icmp_rtt", "high_disconnect_count", "no_dhcp_response", "high_wifi_drops"}

// anomaliesBarChart is a VAP's anomalies_bar_chart: The number of its clients
// per anomaly bit, every name present.
func anomaliesBarChart(clients []int) map[string]int {
	out := make(map[string]int, len(satBitNames))
	for i, name := range satBitNames {
		out[name] = 0
		for _, bits := range clients {
			out[name] += bits >> i & 1
		}
	}
	return out
}

// satFreq is the frequency (MHz) the PHY rate is scored by. An interface that
// reports none is taken for its band.
func satFreq(mhz int, band string) int {
	if mhz > 0 {
		return mhz
	}
	return map[string]int{"na": 5180, "6e": 5955}[band]
}

// satTx is a reading of a client's tx counters.
type satTx struct {
	at               time.Time
	packets, retries int64
}

type satKey struct{ iface, mac string }

type satState struct {
	last      time.Time // the last reading that had the client
	connected int64     // its connected time then
	first     time.Time // the first reading of this association
	tx        satTx     // its counters then
	res       SatResult

	inputNext time.Time
	rates     []int   // kbit/s, newest last, at most satRateSlots
	txs       []satTx // newest last, within satRetryWindow

	histNext time.Time
	hist     []satScores // newest last, at most satHistSlots

	leaves, counted int       // leaves so far, and at the start of the window
	windowAt        time.Time // start of the window
	gone            bool
	goneAt          time.Time // hostapd's event, or the first reading without the client
	byEvent         bool      // gone by hostapd's event
	charged         bool      // the last leave counts and may turn out to be a move
	port            int       // the br-lan port the client is behind here, 0 = unknown

	checkBits   int       // the failed connection checks of the last scoring
	checkLogged time.Time // when they were last logged
}

// satTracker scores the clients of one AP.
type satTracker struct {
	mu      sync.Mutex
	states  map[satKey]*satState
	cleaned time.Time

	// satisfaction_leaves.go
	ports  map[string]int       // by MAC, the br-lan port of the last reading
	events map[string]time.Time // interfaces whose events hostapd sends, since when
	joined map[string]satJoin   // by MAC, the last join
	moved  map[string]satMove   // by MAC, clients the daemon sent away

	// checks says what the connection checks found, nil = off
	checks func(mac string, since, now time.Time) netcheck.Checks
	logf   func(format string, args ...any)
}

var satClients satTracker

func phyScore(txRateKbps, avail, mhz int) int {
	if txRateKbps <= 0 || mhz < 4800 {
		return 100
	}
	m := float64(txRateKbps) * float64(avail) / 100 / 1000 // effective Mbps
	top := 150.0
	if mhz <= 5000 {
		top = 30
	}
	switch {
	case m < 1:
		return 0
	case m < 10:
		return int(60 + (m-1)/9*20)
	case m < 15:
		return int(80 + (m-10)/5*10)
	case m < 25:
		return int(90 + (m-15)/10*5)
	case m < top:
		return int(95 + (m-25)/(top-25)*5)
	}
	return 100
}

func retryScore(retries, attempts int64) int {
	if attempts < satRetryMin {
		return 100
	}
	pct := 100 * retries / attempts
	if pct <= 25 {
		return 100
	}
	return int(100 - 51*(pct-25)/100)
}

// disconnectScore: The first leave of a window is free.
func disconnectScore(leaves int) int {
	return max(0, 100-10*max(0, leaves-1))
}

// rateMean is the mean of the non-zero rate samples, 0 without any.
func rateMean(rates []int) int {
	sum, n := 0, 0
	for _, r := range rates {
		if r > 0 {
			sum, n = sum+r, n+1
		}
	}
	if n == 0 {
		return 0
	}
	return sum / n
}

// satDue reports whether a sample is due and sets the time of the next one.
// It keeps to the grid, so that readings that do not divide the interval
// still give one sample per interval on average.
func satDue(next *time.Time, every time.Duration, now time.Time) bool {
	if now.Before(*next) {
		return false
	}
	if *next = next.Add(every); !next.After(now) {
		*next = now.Add(every)
	}
	return true
}

// rejoined reports whether a client that is in two readings in a row left and
// came back in between: Its connected time (s) went back or grew less than
// the clock did. A slow reading makes it lag too, so a client that stayed
// longer than the time between the readings did not rejoin. A driver that
// reports no connected time gives 0 both times.
func rejoined(before, connected int64, elapsed time.Duration) bool {
	if before == 0 && connected == 0 || stayed(connected, elapsed) {
		return false
	}
	return connected < before || connected+satUptimeSlack < before+int64(elapsed/time.Second)
}

// stayed reports whether a client was connected (s) for all of the time since
// it was last seen.
func stayed(connected int64, since time.Duration) bool {
	return connected > int64(since/time.Second)+satUptimeSlack
}

// score scores one client of an AP interface. avail: Airtime left by others on
// its radio (percent). mhz: Its frequency (satFreq). The same reading scored
// again gives the same result.
func (t *satTracker) score(iface string, st Station, mhz, avail int, now time.Time) SatResult {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := satKey{iface, st.MAC}
	c := t.states[k]
	switch {
	case c == nil:
		c = &satState{first: now, windowAt: now, histNext: now, port: t.ports[st.MAC]}
		if t.states == nil {
			t.states = map[satKey]*satState{}
		}
		t.states[k] = c
	case !now.After(c.last):
		return c.res
	default:
		if c.gone && !c.byEvent && stayed(st.Connected, now.Sub(c.last)) {
			c.gone = false // the list was incomplete: Take the leave back
			c.excuse()
		}
		// A list read before the client left still has it.
		old := c.gone && c.byEvent && stayed(st.Connected, now.Sub(c.goneAt))
		back := c.gone && !old // the leave is counted already
		if !c.gone && rejoined(c.connected, st.Connected, now.Sub(c.last)) {
			if !t.told(iface, c.last) {
				t.leave(c, st.MAC, c.last, now)
			}
			back = true
		}
		if back { // a new association: Its rate and counters start again
			c.gone, c.byEvent, c.charged, c.rates, c.txs = false, false, false, nil, nil
			c.first = now
		} else if st.TxRetries < c.tx.retries || st.TxPackets < c.tx.packets {
			c.txs = nil
		}
	}
	c.last, c.connected = now, st.Connected
	c.tx = satTx{now, st.TxPackets, st.TxRetries}

	// The counters move against the oldest reading in the window. If all are
	// older (readings more than 61 s apart), the last one stands in.
	for len(c.txs) > 1 && now.Sub(c.txs[0].at) > satRetryWindow {
		c.txs = c.txs[1:]
	}
	var dP, dR int64
	if len(c.txs) > 0 {
		dP, dR = st.TxPackets-c.txs[0].packets, st.TxRetries-c.txs[0].retries
	}
	if len(c.txs) == 0 || len(c.rates) == 0 {
		c.inputNext = now
	}
	if satDue(&c.inputNext, satInputEvery, now) {
		c.txs = append(c.txs, c.tx)
		c.rates = append(c.rates, st.TxRate)
		if len(c.rates) > satRateSlots {
			c.rates = c.rates[1:]
		}
	}

	// A leave found in the reading that ends a window still counts in it.
	leaves := c.leaves - c.counted
	if now.Sub(c.windowAt) >= satLeaveWindow {
		c.counted, c.windowAt = c.leaves, now
	}

	cur := satScores{phyScore(rateMean(c.rates), avail, mhz), retryScore(dR, dP+dR), -1, -1, -1, -1, -1, disconnectScore(leaves), -1}
	if t.checks != nil {
		since := c.first // just joined, or the driver reports no connected time
		if st.Connected > 0 {
			since = now.Add(-time.Duration(st.Connected) * time.Second)
		}
		cur.checkScores(t.checks(st.MAC, since, now))
	}
	res := SatResult{Real: 100, Now: 100}
	for i, v := range cur {
		mean := satMean(satBits[i], v, c.hist, i)
		if mean < 0 {
			continue
		}
		if v >= 0 && v < res.Now {
			res.Now, res.ReasonNow = v, satBits[i]
		}
		if mean < res.Real {
			res.Real, res.Reason = mean, satBits[i]
		}
		if v >= 0 && v <= 79 {
			res.AnomaliesNow |= satBits[i]
		}
		if mean <= 79 {
			res.Anomalies |= satBits[i]
		}
	}
	res.Reported = satClamp(res.Real)
	if satDue(&c.histNext, satHistEvery, now) {
		if c.hist = append(c.hist, cur); len(c.hist) > satHistSlots {
			c.hist = c.hist[1:]
		}
	}
	t.logChecks(c, iface, st.MAC, res.AnomaliesNow&anomaliesOfTraffic, now)
	c.res = res
	return res
}

// logChecks names the connection checks that a client has begun to fail.
func (t *satTracker) logChecks(c *satState, iface, mac string, bits int, now time.Time) {
	began := bits &^ c.checkBits
	c.checkBits = bits
	if began == 0 || t.logf == nil || !c.checkLogged.IsZero() && now.Sub(c.checkLogged) < satCheckLog {
		return
	}
	c.checkLogged = now
	var names []string
	for i, name := range satBitNames {
		if bits>>i&1 != 0 {
			names = append(names, name)
		}
	}
	t.logf("EXPERIENCE: %s on %s: %s", mac, iface, strings.Join(names, ", "))
}

// SetChecks has the clients scored by their connection checks too.
func SetChecks(checks func(mac string, since, now time.Time) netcheck.Checks, logf func(format string, args ...any)) {
	satClients.mu.Lock()
	defer satClients.mu.Unlock()
	satClients.checks, satClients.logf = checks, logf
}

// clean forgets the clients that left more than a minute ago, every two
// minutes, and those of an interface that is no longer read.
func (t *satTracker) clean(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cleaned.IsZero() {
		t.cleaned = now
	}
	if now.Sub(t.cleaned) < satCleanEvery {
		return
	}
	t.cleaned = now
	for k, c := range t.states {
		since := c.last
		if c.gone {
			since = c.goneAt
		}
		if now.Sub(since) > satForget {
			delete(t.states, k)
		}
	}
	for mac, j := range t.joined {
		if now.Sub(j.at) > satForget {
			delete(t.joined, mac)
		}
	}
	for mac, m := range t.moved {
		if now.Sub(m.until) > satForget {
			delete(t.moved, mac)
		}
	}
}

func satClamp(v int) int { return max(60, min(100, v)) }
