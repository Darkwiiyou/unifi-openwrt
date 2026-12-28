// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"crypto/sha256"
	"log"
	"net/netip"
	"sync"
	"time"
)

// The portal cookie has no integrity check (the format is the controller's),
// so the number of wrong cookies the daemon looks at is limited. A guest
// makes one request, with a valid cookie, and its try is given back: Only
// refused ones count. The same wrong cookie again (a page loaded again) is no
// new guess and does not count either.
//
// Every source (the guest's MAC, or its address when the AP has no MAC for
// it) has portalTries refused requests per portalWindow. After that it is
// locked out until the window ends. Over all sources the first try of a
// source and its later tries draw on two separate budgets. Someone with a few
// sources uses up the second one only, and another guest still gets a first
// try. The first budget runs out with more than portalFirstBurst new sources
// at once, and stays out with more than one per portalFirstEvery after that.
const (
	portalTries  = 5
	portalWindow = 15 * time.Minute

	portalFirstBurst = 300
	portalFirstEvery = 3 * time.Second
	portalAgainBurst = 20
	portalAgainEvery = 10 * time.Second

	portalLogBurst = 5
	portalLogEvery = time.Minute
)

// budget is a token bucket: Burst at once, then one per every.
type budget struct {
	burst, left float64
	every       time.Duration
	last        time.Time
}

func newBudget(burst float64, every time.Duration) budget {
	return budget{burst: burst, left: burst, every: every}
}

func (b *budget) take(now time.Time) bool {
	if !b.last.IsZero() {
		b.left = min(b.burst, b.left+max(0, float64(now.Sub(b.last))/float64(b.every)))
	}
	b.last = now
	if b.left < 1 {
		return false
	}
	b.left--
	return true
}

func (b *budget) giveBack() { b.left = min(b.burst, b.left+1) }

type portalRefusals struct {
	n     int
	since time.Time
	last  cookieSum // of the last cookie that was looked at and refused
}

// cookieSum stands for a cookie. The limiter never keeps the cookie itself.
type cookieSum [16]byte

func sumCookie(ec string) cookieSum {
	sum := sha256.Sum256([]byte(ec))
	return cookieSum(sum[:16])
}

// portalLimit limits refused portal callbacks and their log lines. A source
// gets an entry only with a token of the first budget and loses it after
// portalWindow, so there are never more than about 600 entries.
type portalLimit struct {
	mu                 sync.Mutex
	sources            map[string]*portalRefusals
	first, again, logs budget
	unlogged           int
}

func newPortalLimit() *portalLimit {
	return &portalLimit{
		sources: map[string]*portalRefusals{},
		first:   newBudget(portalFirstBurst, portalFirstEvery),
		again:   newBudget(portalAgainBurst, portalAgainEvery),
		logs:    newBudget(portalLogBurst, portalLogEvery),
	}
}

// take asks to look at a cookie. A counted try counts as refused until
// giveBack is called.
func (l *portalLimit) take(src string, sum cookieSum, now time.Time) (ok, counted bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, s := range l.sources {
		if now.Sub(s.since) >= portalWindow {
			delete(l.sources, k)
		}
	}
	s := l.sources[src]
	if s == nil {
		if !l.first.take(now) {
			return false, false
		}
		l.sources[src] = &portalRefusals{n: 1, since: now}
		return true, true
	}
	if s.n >= portalTries {
		return false, false
	}
	if s.last == sum {
		return true, false
	}
	if !l.again.take(now) {
		return false, false
	}
	s.n++
	return true, true
}

// refused notes a cookie that was looked at and refused. One refused unread
// must not get here: Its repeat would be a free guess.
func (l *portalLimit) refused(src string, sum cookieSum) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if s := l.sources[src]; s != nil {
		s.last = sum
	}
}

// giveBack returns the counted try of a valid cookie. Earlier refused ones stay
// counted, so a valid cookie does not buy new tries.
func (l *portalLimit) giveBack(src string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.sources[src]
	if s == nil {
		return
	}
	if s.n--; s.n > 0 {
		l.again.giveBack()
		return
	}
	delete(l.sources, src)
	l.first.giveBack()
}

// logRefused logs a refusal, at most portalLogBurst at once and then one per
// portalLogEvery.
func (l *portalLimit) logRefused(from netip.Addr, why error, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.logs.take(now) {
		l.unlogged++
		return
	}
	log.Printf("PORTAL: redirect from %s refused: %v (%d more not logged)", from, why, l.unlogged)
	l.unlogged = 0
}
