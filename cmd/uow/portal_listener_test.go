// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/device"
)

type portalTestConn struct {
	net.Conn
	peer net.TCPAddr
}

func (c *portalTestConn) RemoteAddr() net.Addr { return &c.peer }

func (c *portalTestConn) Close() error {
	if c.Conn != nil {
		return c.Conn.Close()
	}
	return nil
}

func TestPortalSourceLimit(t *testing.T) {
	for _, tc := range []struct {
		name        string
		first, same net.TCPAddr
	}{
		{"IPv4", net.TCPAddr{IP: net.ParseIP("192.0.2.1").To4()}, net.TCPAddr{IP: net.ParseIP("::ffff:192.0.2.1")}},
		{"IPv6", net.TCPAddr{IP: net.ParseIP("2001:db8::1")}, net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Zone: "test"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newPortalListener(nil, portalConnections)
			var held []net.Conn
			for i := range portalPerSource {
				peer := tc.first
				peer.Port = 1000 + i
				c := l.admit(&portalTestConn{peer: peer})
				if c == nil {
					t.Fatal("source lost a slot")
				}
				held = append(held, c)
			}
			if l.admit(&portalTestConn{peer: tc.same}) != nil {
				t.Fatal("source limit exceeded")
			}
			held[0].Close()
			next := l.admit(&portalTestConn{peer: tc.same})
			if next == nil {
				t.Fatal("source slot not released")
			}
			held[0].Close()
			if l.admit(&portalTestConn{peer: tc.first}) != nil {
				t.Fatal("double close released another connection's slot")
			}
			next.Close()
			for _, c := range held[1:] {
				c.Close()
			}
			if l.active != 0 || len(l.sources) != 1 {
				t.Fatal("incorrect source accounting")
			}
		})
	}
}

func TestPortalAdmissionRate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newPortalListener(nil, portalConnections)
		open := func(i byte) net.Conn {
			return l.admit(&portalTestConn{peer: net.TCPAddr{IP: net.IPv4(192, 0, 2, i)}})
		}
		for range portalOpensPerSecond {
			c := open(1)
			if c == nil {
				t.Fatal("rate limit too early")
			}
			c.Close()
		}
		if open(1) != nil {
			t.Fatal("rate limit exceeded")
		}
		time.Sleep(time.Second)
		held := open(1)
		if held == nil {
			t.Fatal("expired rate limit still active")
		}
		defer held.Close()
		for i := range 2 * portalSourceLimit {
			c := open(byte(i + 2))
			if c == nil || len(l.sources) > portalSourceLimit {
				t.Fatal("source table overflow or lockout")
			}
			c.Close()
		}
		second := open(1)
		if second == nil || open(1) != nil {
			t.Fatal("active source accounting lost during churn")
		}
		second.Close()
	})
}

// Keep the HTTP server and all its deadlines inside a synthetic clock.
// No TCP connections leave the test process.
type portalTestListener struct {
	net.Listener
	peers chan net.Conn
}

func (l *portalTestListener) Accept() (net.Conn, error) {
	c, ok := <-l.peers
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}
func (l *portalTestListener) Close() error { close(l.peers); return nil }

func TestPortalFairCallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := &portalTestListener{peers: make(chan net.Conn)}
		l := newPortalListener(src, portalConnections)
		const ap = "02:00:00:00:00:01"
		queue := make(chan portalRequest, 1)
		srv := &http.Server{Handler: portalHandler(testDeviceKey, ap, queue, newPortalLimit()), ReadHeaderTimeout: 3 * time.Second}
		srv.SetKeepAlivesEnabled(false)
		done := make(chan error, 1)
		go func() { done <- srv.Serve(l) }()
		defer srv.Close()
		connect := func(host byte) net.Conn {
			local, remote := net.Pipe()
			src.peers <- &portalTestConn{Conn: local, peer: net.TCPAddr{IP: net.IPv4(192, 0, 2, host)}}
			return remote
		}
		for range portalPerSource {
			defer connect(1).Close()
		}
		excess := connect(1)
		defer excess.Close()
		synctest.Wait()
		if _, err := excess.Write([]byte{0}); err == nil {
			t.Fatal("excess connection retained")
		}
		ec, err := device.EncryptEC(testDeviceKey, map[string]any{"ap": ap, "mac": "02:00:00:00:00:02", "expire": time.Now().Unix() + 600})
		if err != nil {
			t.Fatal(err)
		}
		other := connect(2)
		defer other.Close()
		if _, err := fmt.Fprintf(other, "GET /redirect?ec=%s HTTP/1.1\r\nHost: portal.test\r\n\r\n", ec); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		select {
		case req := <-queue:
			req.result <- true
		default:
			t.Fatal("other guest could not reach authorization")
		}
		resp, err := http.ReadResponse(bufio.NewReader(other), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatal(resp.Status)
		}
		time.Sleep(srv.ReadHeaderTimeout)
		synctest.Wait()
		if l.active != 0 {
			t.Fatal("header timeout failed to release slots")
		}
		defer connect(1).Close()
		synctest.Wait()
		if l.active != 1 {
			t.Fatal("new connection refused after timeout")
		}
		srv.Close()
		synctest.Wait()
		if <-done != http.ErrServerClosed || l.active != 0 {
			t.Fatal("server shutdown retained slots")
		}
	})
}
