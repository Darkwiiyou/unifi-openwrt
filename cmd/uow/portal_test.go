// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"context"
	"github.com/antoniocosta/unifi-openwrt/internal/device"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testDeviceKey = "0123456789abcdef0123456789abcdef"

func TestPortalLimits(t *testing.T) {
	p := &portalService{addr: "127.0.0.1:0", token: testDeviceKey, mac: "02:00:00:00:00:01"}
	p.configure(false)
	if p.server != nil || p.requests() != nil {
		t.Fatal("idle portal active")
	}
	p.configure(true)
	defer p.stop()
	s := p.server
	if s == nil || s.ReadTimeout <= 0 || s.WriteTimeout <= 0 || s.ReadHeaderTimeout <= 0 || s.IdleTimeout <= 0 || s.MaxHeaderBytes > 8192 {
		t.Fatal("unbounded portal")
	}
	check := func(path string, status int) {
		t.Helper()
		w := httptest.NewRecorder()
		s.Handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != status {
			t.Errorf("status %d want %d", w.Code, status)
		}
	}
	check("/redirect?ec="+strings.Repeat("a", 8193), 414)
	check("/redirect?ec="+strings.Repeat("a", 4097), 403)
	check("/redirect?ec=invalid", 403)
	if len(p.queue) > 0 {
		t.Fatal("invalid cookie queued")
	}
	ec, err := device.EncryptEC(p.token, map[string]any{"mac": "02:00:00:00:00:02", "ap": p.mac, "expire": time.Now().Unix() + 600})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "state.json")
	x := &device.Session{S: device.State{Adopted: true}}
	writes := 0
	grant := func(string, time.Duration) error { writes++; return nil }
	for range 2 {
		result := make(chan int, 1)
		go func() {
			w := httptest.NewRecorder()
			s.Handler.ServeHTTP(w, httptest.NewRequest("GET", "/redirect?ec="+ec, nil))
			result <- w.Code
		}()
		select {
		case req := <-p.requests():
			p.authorize(req, x, path, grant)
		case <-time.After(2 * time.Second):
			t.Fatal("authorization not queued")
		}
		if <-result != 200 {
			t.Fatal("valid redirect rejected")
		}
	}
	if writes != 1 {
		t.Fatal("duplicate grant")
	}
	req := portalRequest{ctx: context.Background(), guest: device.PortalGuest{MAC: "02:00:00:00:00:03", Expire: time.Now().Unix() + 600}, result: make(chan bool, 1)}
	p.nextWrite = time.Now().Add(time.Minute)
	p.authorize(req, x, path, grant)
	if <-req.result || writes != 1 {
		t.Fatal("write limit skipped")
	}
	for range cap(p.queue) {
		p.queue <- req
	}
	check("/redirect?ec="+ec, 503)
	p.configure(false)
	if p.server != nil || p.requests() != nil {
		t.Fatal("listener survived shutdown")
	}
}

func TestPortalConnectionCap(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	l := &portalListener{ln, make(chan struct{}, 1)}
	dial := func() net.Conn {
		c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	dial()
	first, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	excess := dial()
	wait := make(chan net.Conn, 1)
	go func() { c, _ := l.Accept(); wait <- c }()
	excess.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := excess.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
		t.Fatal("extra connection not dropped")
	}
	first.Close()
	dial()
	select {
	case c := <-wait:
		if c == nil {
			t.Fatal("slot lost")
		}
		c.Close()
	case <-time.After(time.Second):
		t.Fatal("connection slot not returned")
	}
}
