// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/device"
	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
	"github.com/antoniocosta/unifi-openwrt/internal/translate"
	"golang.org/x/sys/unix"
)

const (
	portalConnections    = 16
	portalPerSource      = 2
	portalOpensPerSecond = 8
	portalSourceLimit    = 64
	portalGuests         = 512
)

// Only the inform loop touches session state or runs nft. Each listener
// gets its own queue so a request cannot survive a portal shutdown.
type portalService struct {
	addr, token, mac string
	server           *http.Server
	queue            chan portalRequest
	nextWrite        time.Time
	retryAt          time.Time
}

type portalRequest struct {
	ctx    context.Context
	guest  device.PortalGuest
	peer   netip.Addr
	result chan bool
}

func (p *portalService) requests() <-chan portalRequest {
	if p == nil {
		return nil
	}
	return p.queue
}

func (p *portalService) stop() {
	if p == nil {
		return
	}
	p.retryAt = time.Time{}
	if p.server != nil {
		p.server.Close()
		p.server, p.queue = nil, nil
	}
}

func (p *portalService) configure(enabled bool) {
	if !enabled {
		p.stop()
		return
	}
	if p == nil || p.server != nil {
		return
	}
	p.retryAt = time.Time{}
	// Attach before bind. Losing the nft rules must block callbacks rather
	// than exposing all of the connection slots to the LAN.
	lc := net.ListenConfig{Control: portalFilter}
	ln, err := lc.Listen(context.Background(), "tcp4", p.addr)
	if err != nil {
		log.Printf("PORTAL: %v", err)
		p.retryAt = time.Now().Add(30 * time.Second)
		return
	}
	p.queue = make(chan portalRequest, 4)
	srv := &http.Server{
		Addr:              ln.Addr().String(),
		Handler:           portalHandler(p.token, p.mac, p.queue),
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 8 * time.Second, IdleTimeout: 5 * time.Second,
		MaxHeaderBytes: 8 << 10,
	}
	srv.SetKeepAlivesEnabled(false)
	p.server = srv
	log.Printf("PORTAL: redirect endpoint on %s", srv.Addr)
	go func() {
		if err := srv.Serve(newPortalListener(ln, portalConnections)); !errors.Is(err, http.ErrServerClosed) {
			log.Printf("PORTAL: %v", err)
		}
	}()
}

// Only traffic intercepted by the guest bridge may reach Accept. A
// socket filter follows the listener through rule reloads and does not
// change access to other services on the AP.
func portalFilter(_, _ string, c syscall.RawConn) error {
	// Linux UAPI linux/filter.h: SKF_AD_OFF (-4096) + SKF_AD_MARK (20).
	const skbMark = 1<<32 - 4096 + 20
	filter := [...]unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: skbMark},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: openwrt.PortalMark, Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: ^uint32(0)},
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},
	}
	var err error
	if e := c.Control(func(fd uintptr) {
		err = unix.SetsockoptSockFprog(int(fd), unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]})
	}); e != nil {
		return e
	}
	return err
}

// Drop excess connections before net/http allocates a reader and goroutine.
type portalListener struct {
	net.Listener
	mu            sync.Mutex
	active, limit int
	sources       map[netip.Addr]*portalSource
}

type portalSource struct {
	active, opens int
	window        time.Time
}

func newPortalListener(ln net.Listener, limit int) *portalListener {
	return &portalListener{Listener: ln, limit: limit, sources: make(map[netip.Addr]*portalSource)}
}

type portalConn struct {
	net.Conn
	release func()
}

func (c *portalConn) Close() error {
	defer c.release()
	return c.Conn.Close()
}

func (l *portalListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if conn := l.admit(c); conn != nil {
			return conn, nil
		}
		c.Close()
	}
}

// Charge the TCP peer before reading any headers, regardless of the
// remote port or whether an IPv4 address arrived on a dual-stack socket.
func (l *portalListener) admit(c net.Conn) net.Conn {
	peer, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok || peer == nil {
		return nil
	}
	ip := peer.AddrPort().Addr().Unmap().WithZone("")
	if !ip.IsValid() {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.active >= l.limit {
		return nil
	}
	now := time.Now()
	src := l.sources[ip]
	if src == nil {
		if len(l.sources) >= portalSourceLimit {
			// There are more records than connection slots. Reuse the
			// oldest idle record so churn cannot lock out a new client.
			var oldest netip.Addr
			for addr, s := range l.sources {
				if s.active == 0 && (!oldest.IsValid() || s.window.Before(l.sources[oldest].window)) {
					oldest = addr
				}
			}
			delete(l.sources, oldest)
		}
		src = &portalSource{window: now}
		l.sources[ip] = src
	}
	if now.Sub(src.window) >= time.Second {
		src.window, src.opens = now, 0
	}
	if src.active >= portalPerSource || src.opens >= portalOpensPerSecond {
		return nil
	}
	src.active++
	src.opens++
	l.active++
	return &portalConn{c, sync.OnceFunc(func() {
		l.mu.Lock()
		l.active--
		src.active--
		l.mu.Unlock()
	})}
}

func portalHandler(token, mac string, queue chan<- portalRequest) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/redirect" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			http.Error(w, "expected GET without a body", http.StatusBadRequest)
			return
		}
		if len(r.RequestURI) > 8<<10 {
			http.Error(w, "request too long", http.StatusRequestURITooLong)
			return
		}
		m, err := device.DecryptEC(token, r.URL.Query().Get("ec"))
		var g device.PortalGuest
		if err == nil {
			g, err = device.ParsePortalGuest(m, mac, time.Now().Unix())
		}
		if err != nil {
			http.Error(w, "invalid or expired authorization", http.StatusForbidden)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !peer.Addr().Unmap().Is4() {
			http.Error(w, "invalid guest address", http.StatusForbidden)
			return
		}
		req := portalRequest{ctx: ctx, guest: g, peer: peer.Addr().Unmap(), result: make(chan bool, 1)}
		select {
		case queue <- req:
			select {
			case ok := <-req.result:
				if ok {
					if strings.HasPrefix(g.URL, "http://") || strings.HasPrefix(g.URL, "https://") {
						http.Redirect(w, r, g.URL, http.StatusFound)
						return
					}
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					fmt.Fprint(w, "<!doctype html><title>Connected</title><p>You are connected.</p>")
					return
				}
			case <-ctx.Done():
			}
		default:
		}
		w.Header().Set("Retry-After", "5")
		http.Error(w, "portal busy", http.StatusServiceUnavailable)
	})
}

func (p *portalService) authorize(req portalRequest, x *device.Session, statePath string, allow func(string, time.Duration) error) {
	ok := false
	defer func() { req.result <- ok }()
	now, g := time.Now(), req.guest
	if req.ctx.Err() != nil || !x.S.Adopted || g.Expire <= now.Unix() {
		return
	}
	if x.S.Guests[g.MAC] >= g.Expire {
		ok = true
		return
	}
	if now.Before(p.nextWrite) {
		return
	}
	p.nextWrite = now.Add(200 * time.Millisecond)
	for k, end := range x.S.Guests {
		if end <= now.Unix() {
			delete(x.S.Guests, k)
			delete(x.S.GuestBindings, k)
		}
	}
	if len(x.S.Guests) >= portalGuests && x.S.Guests[g.MAC] == 0 {
		return
	}
	if err := allow(g.MAC, time.Unix(g.Expire, 0).Sub(now)); err != nil {
		log.Printf("PORTAL: authorization failed: %v", err)
		return
	}
	if x.S.Guests == nil {
		x.S.Guests = make(map[string]int64)
	}
	x.S.Guests[g.MAC] = g.Expire
	// The firewall grant is already live. Keep it in memory even when
	// persistence fails so a retry cannot repeat the firewall operation.
	if err := x.S.Save(statePath); err != nil {
		log.Printf("PORTAL: guest grant active but not persisted: %v", err)
	}
	ok = true
}

type guestAP interface {
	Collect() (*openwrt.Snapshot, error)
	SetGuest([]string, translate.Guest) error
	GuestStations() (map[string]openwrt.GuestStation, error)
	SetGuestGrants(map[string]openwrt.GuestGrant) error
}

type guestRuntime struct {
	ap      guestAP
	session *device.Session
	apply   bool
	portal  *portalService
	ifaces  []string
}

// The guest policy sometimes needs restoring without a UCI change.
// A fresh full configuration can confirm the cached bytes after removal.
func (r *guestRuntime) afterReply(o device.Outcome) {
	// A handler captures its token and queue. Retire both before the
	// inform loop can accept a request validated under the old token.
	if p := r.portal; !o.Reset && p != nil && p.token != r.session.S.GuestToken {
		active := p.server != nil
		if active {
			p.stop()
		}
		p.token = r.session.S.GuestToken
		if active && p.token != "" {
			p.configure(true)
		}
	}
	switch {
	case o.Reset:
		if len(r.ifaces) > 0 {
			r.clearGrants()
		}
		r.ifaces = nil
		r.portal.stop()
	case o.GuestConfigConfirmed:
		r.sync()
	case r.portal != nil:
		// Retry the listener alone after a bind failure.
		at := r.portal.retryAt
		if !at.IsZero() && !time.Now().Before(at) {
			r.portal.configure(r.apply && r.session.S.Adopted && r.session.S.SystemCfgN > 0)
		}
	}
}

func (r *guestRuntime) afterReboot() {
	// The remote AP lost its runtime rules. In log-only mode there
	// were no rules from this daemon to restore.
	if r.apply {
		r.sync()
	}
}

// sync installs guest restrictions and replays unexpired grants only in
// apply mode. A failed policy update closes the redirect listener.
func (r *guestRuntime) sync() {
	enabled := false
	r.ifaces = nil
	defer func() { r.portal.configure(enabled) }()
	b, err := os.ReadFile(filepath.Join(r.session.StateDir, "system_cfg.txt"))
	if err != nil {
		return
	}
	g := translate.GuestPolicy(translate.ParseCfg(string(b)))
	snap, err := r.ap.Collect()
	if err != nil {
		log.Printf("guest: %v", err)
		return
	}
	byDev := snap.IfnamesByDevname(openwrt.InfoFromCfg(string(b)))
	var ifs []string
	for _, d := range g.Devnames {
		if i := byDev[d]; i != "" {
			ifs = append(ifs, i)
		}
	}
	if !r.apply {
		log.Printf("GUEST (log-only): guest interfaces %v", ifs)
		return
	}
	if err := r.ap.SetGuest(ifs, g); err != nil {
		log.Printf("GUEST FAILED: %v", err)
		return
	}
	if r.session.S.Adopted && r.session.S.SystemCfgN > 0 && g.Portal && len(ifs) > 0 {
		if r.portal != nil {
			r.portal.token = r.session.S.GuestToken
			enabled = r.portal.token != ""
		}
		r.ifaces = ifs
		r.refreshGrants(false)
	}
	if len(ifs) > 0 {
		log.Printf("GUEST: restrictions on %v (blocked %v; guest DNS -> forwarder on the AP)", ifs, g.Restricted)
	}
}
