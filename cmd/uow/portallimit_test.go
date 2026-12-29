// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/device"
)

const portalTestAP, portalTestGuest = "02:00:00:00:00:01", "02:00:00:00:00:a1"

func portalCookie(t *testing.T, token string, change map[string]any) string {
	t.Helper()
	m := map[string]any{"mac": portalTestGuest, "ap": portalTestAP, "url": "http://example.com/", "expire": time.Now().Unix() + 3600}
	for k, v := range change {
		m[k] = v
	}
	ec, err := device.EncryptEC(token, m)
	if err != nil {
		t.Fatal(err)
	}
	return ec
}

// portalAsk returns a function that sends a cookie from an address to the
// handler and returns the whole answer. Every queued request is granted, or
// none when busy is set. The log goes to the buffer.
func portalAsk(t *testing.T, arp map[string][]string, busy bool) (func(from, ec string) (int, string), *bytes.Buffer) {
	t.Helper()
	logged := &bytes.Buffer{}
	log.SetOutput(logged)
	oldNeighbors := neighborMACs
	neighborMACs = func(ip netip.Addr) []string { return arp[ip.String()] }
	t.Cleanup(func() { log.SetOutput(os.Stderr); neighborMACs = oldNeighbors })
	queue := make(chan portalRequest)
	if !busy {
		queue = make(chan portalRequest, 1)
		done := make(chan struct{})
		t.Cleanup(func() { close(done) })
		go func() {
			for {
				select {
				case req := <-queue:
					req.result <- true
				case <-done:
					return
				}
			}
		}()
	}
	h := portalHandler(testDeviceKey, portalTestAP, queue, newPortalLimit())
	return func(from, ec string) (int, string) {
		r := httptest.NewRequest("GET", "/redirect?ec="+ec, nil)
		r.RemoteAddr = from + ":40000"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var b bytes.Buffer
		if err := w.Result().Write(&b); err != nil {
			t.Fatal(err)
		}
		return w.Code, b.String()
	}, logged
}

// Every refusal looks the same from outside. The log has the reason.
func TestPortalSameAnswer(t *testing.T) {
	good := portalCookie(t, testDeviceKey, nil)
	ask, logged := portalAsk(t, map[string][]string{"192.0.2.99": {"02:00:00:00:00:99"}}, false)
	want := ""
	for i, tc := range []struct{ name, from, ec, reason string }{
		{"no cookie", "", "", "length"},
		{"base64", "", "%21%21", "base64"},
		{"length", "", good[:len(good)-4], "whole AES blocks"},
		{"wrong token", "", portalCookie(t, "ff"+testDeviceKey[2:], nil), "ec: "},
		{"wrong client", "192.0.2.99", good, "the client is"},
		{"wrong AP", "", portalCookie(t, testDeviceKey, map[string]any{"ap": "02:00:00:00:00:02"}), ""},
		{"expired", "", portalCookie(t, testDeviceKey, map[string]any{"expire": 1000}), ""},
		{"no MAC", "", portalCookie(t, testDeviceKey, map[string]any{"mac": 5}), ""},
	} {
		if tc.from == "" {
			tc.from = fmt.Sprintf("192.0.2.%d", 10+i)
		}
		code, got := ask(tc.from, tc.ec)
		if want == "" {
			want = got
		}
		if code != http.StatusForbidden || got != want {
			t.Errorf("%s: answer\n%s\nwant\n%s", tc.name, got, want)
		}
		if !strings.Contains(logged.String(), tc.reason) {
			t.Errorf("%s: the log has no %q:\n%s", tc.name, tc.reason, logged)
		}
	}
	for i := range portalTries { // the last one is refused by the lockout
		if _, got := ask("192.0.2.10", fmt.Sprint("wrong", i)); got != want {
			t.Errorf("locked out: answer\n%s\nwant\n%s", got, want)
		}
	}
}

// A cookie of another client is refused. An address without an entry says
// nothing about the client, so bind decides.
func TestPortalClient(t *testing.T) {
	good := portalCookie(t, testDeviceKey, nil)
	for _, tc := range []struct {
		name string
		macs []string
		code int
	}{
		{"same", []string{portalTestGuest}, http.StatusFound},
		{"one of two interfaces", []string{"02:00:00:00:00:99", portalTestGuest}, http.StatusFound},
		{"no entry", nil, http.StatusFound},
		{"other client", []string{"02:00:00:00:00:99"}, http.StatusForbidden},
	} {
		ask, _ := portalAsk(t, map[string][]string{"192.0.2.10": tc.macs}, false)
		if code, _ := ask("192.0.2.10", good); code != tc.code {
			t.Errorf("%s: %d, want %d", tc.name, code, tc.code)
		}
	}
}

func TestPortalLockout(t *testing.T) {
	good := portalCookie(t, testDeviceKey, nil)
	arp := map[string][]string{}
	for i := range 20 { // one guest that takes a new address each time
		arp[fmt.Sprintf("192.0.2.%d", 100+i)] = []string{portalTestGuest}
	}
	ask, _ := portalAsk(t, arp, false)
	for i := range portalTries {
		ask(fmt.Sprintf("192.0.2.%d", 100+i), fmt.Sprint("wrong", i))
	}
	if code, _ := ask("192.0.2.119", good); code != http.StatusForbidden {
		t.Errorf("a locked out guest on a new address got %d", code)
	}
	for i := range portalTries {
		ask("192.0.2.66", fmt.Sprint("wrong", i))
	}
	if code, _ := ask("192.0.2.66", good); code != http.StatusForbidden {
		t.Errorf("a locked out address without a MAC got %d", code)
	}
	stale := portalCookie(t, testDeviceKey, map[string]any{"expire": 1000})
	for range 3 * portalTries { // the same wrong cookie counts once
		if code, _ := ask("192.0.2.67", stale); code != http.StatusForbidden {
			t.Errorf("a stale cookie got %d", code)
		}
	}
	if code, _ := ask("192.0.2.67", good); code != http.StatusFound {
		t.Errorf("a valid cookie after a stale one loaded again got %d", code)
	}
	// Refused at first, valid later: Loading it again buys no tries
	arp["192.0.2.68"] = []string{"02:00:00:00:00:99"}
	ask("192.0.2.68", "wrong")
	ask("192.0.2.68", good)
	arp["192.0.2.68"] = []string{"02:00:00:00:00:99", portalTestGuest}
	for range portalTries {
		if code, _ := ask("192.0.2.68", good); code != http.StatusFound {
			t.Errorf("a cookie that is valid now got %d", code)
		}
	}
	for i := range portalTries - 2 {
		ask("192.0.2.68", fmt.Sprint("wrong", i))
	}
	if code, _ := ask("192.0.2.68", good); code != http.StatusForbidden {
		t.Errorf("a cookie that became valid gave tries back: %d", code)
	}
	for range 3 * portalTries { // a valid cookie never counts
		if code, _ := ask("192.0.2.10", good); code != http.StatusFound {
			t.Fatalf("another guest got %d", code)
		}
	}
	ask, _ = portalAsk(t, nil, true)
	for range 3 * portalTries { // nor does one that has to come again
		if code, _ := ask("192.0.2.10", good); code != http.StatusServiceUnavailable {
			t.Fatalf("a guest of a busy portal got %d", code)
		}
	}
}

// A restart of the listener gives no new tries.
func TestPortalLimitRestart(t *testing.T) {
	portalAsk(t, nil, false) // no neighbours, no log
	p := &portalService{token: testDeviceKey, mac: portalTestAP}
	ask := func(ec string) int {
		w := httptest.NewRecorder()
		p.handler().ServeHTTP(w, httptest.NewRequest("GET", "/redirect?ec="+ec, nil))
		return w.Code
	}
	good := portalCookie(t, testDeviceKey, nil)
	if code := ask(good); code != http.StatusServiceUnavailable { // no queue
		t.Fatalf("a valid cookie got %d", code)
	}
	for i := range portalTries {
		p.server = &http.Server{} // never started
		p.stop()
		ask(fmt.Sprint("wrong", i))
	}
	if code := ask(good); code != http.StatusForbidden {
		t.Errorf("after restarts of the listener a locked out guest got %d", code)
	}
}

func TestPortalLimit(t *testing.T) {
	now := time.Unix(1000000, 0)
	src := func(i int) string { return fmt.Sprint("source ", i) }
	tries := 0
	take := func(l *portalLimit, src string, at time.Time) bool { // with a new cookie
		tries++
		ok, _ := l.take(src, sumCookie(fmt.Sprint(tries)), at)
		return ok
	}

	t.Run("window", func(t *testing.T) {
		l := newPortalLimit()
		for i := range portalTries {
			if !take(l, src(1), now) {
				t.Fatalf("try %d refused", i)
			}
		}
		if take(l, src(1), now.Add(portalWindow-time.Second)) {
			t.Error("not locked out")
		}
		if !take(l, src(1), now.Add(portalWindow)) {
			t.Error("still locked out after the window")
		}
	})

	t.Run("valid cookie buys no tries", func(t *testing.T) {
		l := newPortalLimit()
		n := 0
		for range 50 {
			if take(l, src(1), now) {
				n++
			}
			if take(l, src(1), now) {
				l.giveBack(src(1))
			}
		}
		if n != portalTries {
			t.Errorf("%d tries, want %d", n, portalTries)
		}
	})

	t.Run("same cookie", func(t *testing.T) {
		l, a, b := newPortalLimit(), sumCookie("a"), sumCookie("b")
		check := func(sum cookieSum, ok, counted bool) {
			t.Helper()
			if gotOK, got := l.take(src(1), sum, now); gotOK != ok || got != counted {
				t.Fatalf("%v %v, want %v %v", gotOK, got, ok, counted)
			}
		}
		check(a, true, true)
		l.refused(src(1), a)
		for range 2 * portalAgainBurst {
			check(a, true, false)
		}
		check(b, true, true) // another one counts
		l.refused(src(1), b)
		for l.again.take(now) {
		}
		check(a, false, false) // refused unread, so its repeat is no known cookie
		check(a, false, false)
		check(b, true, false)
		l.sources[src(1)].n = portalTries
		check(b, false, false) // locked out
	})

	// Further tries of all sources share one budget. It leaves the first
	// tries alone, comes back over time and is not used up by valid cookies.
	t.Run("further tries", func(t *testing.T) {
		l := newPortalLimit()
		again := func(from, n int, at time.Time) (ok int) {
			for i := range n {
				if take(l, src(from+i), at) {
					ok++
				}
			}
			return ok
		}
		const n = 2 * portalAgainBurst
		if got := again(0, n, now); got != n {
			t.Fatalf("%d first tries, want %d", got, n)
		}
		for range n {
			if !take(l, src(0), now) {
				t.Fatal("a valid cookie used up the further tries")
			}
			l.giveBack(src(0))
		}
		if got := again(0, n, now); got != portalAgainBurst {
			t.Errorf("%d further tries at once, want %d", got, portalAgainBurst)
		}
		if got := again(n, n, now); got != n {
			t.Errorf("%d first tries after the further ones ran out, want %d", got, n)
		}
		if got := again(n, n, now.Add(3*portalAgainEvery)); got != 3 {
			t.Errorf("%d further tries came back, want 3", got)
		}
	})

	// A whole /24 that never stops does not take a new guest's first try
	t.Run("one subnet cannot lock out others", func(t *testing.T) {
		l := newPortalLimit()
		for s := range 3600 {
			at := now.Add(time.Duration(s) * time.Second)
			for i := range 4 {
				take(l, src((s*4+i)%253), at)
			}
			if s%10 == 0 {
				if !take(l, src(5000), at) {
					t.Fatalf("a guest was refused after %d s", s)
				}
				l.giveBack(src(5000))
			}
		}
	})

	t.Run("bounded", func(t *testing.T) {
		l := newPortalLimit()
		looked, limit := 0, portalFirstBurst+int(portalWindow/portalFirstEvery)+1
		for i := range 200000 { // an hour of new sources
			if take(l, src(i), now.Add(time.Duration(i)*18*time.Millisecond)) {
				looked++
			}
			if len(l.sources) > limit {
				t.Fatalf("%d entries, limit %d", len(l.sources), limit)
			}
		}
		if hour := portalFirstBurst + int(time.Hour/portalFirstEvery) + 1; looked > hour {
			t.Errorf("%d tries in an hour, limit %d", looked, hour)
		}
	})

	t.Run("log", func(t *testing.T) {
		var b bytes.Buffer
		log.SetOutput(&b)
		defer log.SetOutput(os.Stderr)
		l, from, why := newPortalLimit(), netip.MustParseAddr("192.0.2.1"), errors.New("test")
		for range 1000 {
			l.logRefused(from, why, now)
		}
		l.logRefused(from, why, now.Add(portalLogEvery))
		lines := strings.Split(strings.TrimSpace(b.String()), "\n")
		if len(lines) != portalLogBurst+1 || !strings.Contains(lines[len(lines)-1], "(995 more not logged)") {
			t.Errorf("%d lines, last %q", len(lines), lines[len(lines)-1])
		}
	})
}
