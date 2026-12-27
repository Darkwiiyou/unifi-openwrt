// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/translate"
)

func TestReachable(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	url := "http://" + l.Addr().String() + "/inform"
	if err := reachable(url); err != nil {
		t.Errorf("listening: %v", err)
	}
	l.Close()
	if reachable(url) == nil {
		t.Error("closed port: reachable")
	}
	if reachable("not a url") == nil {
		t.Error("bad URL: reachable")
	}
}

func TestInformEndpoint(t *testing.T) {
	unexpected := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("reachability check sent an HTTP request")
	})
	server := httptest.NewTLSServer(unexpected)
	defer server.Close()
	plain := httptest.NewServer(unexpected)
	defer plain.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, tc := range []struct{ raw, want string }{
		{"http://controller.test/inform", "controller.test:80"},
		{"http://192.0.2.1:8080/inform", "192.0.2.1:8080"},
		{"https://example.com/inform", "example.com:443"},
		{"https://127.0.0.1:8443/inform", "127.0.0.1:8443"},
		{"https://[::1]/inform", "[::1]:443"},
		{"https://[::1]:9443/inform", "[::1]:9443"},
		{"ftp://example.com:21/inform", ""},
		{"https://:443/inform", ""},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			var called bool
			dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
				called = true
				if network != "tcp" || addr != tc.want {
					t.Fatalf("dial %s %s, wanted tcp %s", network, addr, tc.want)
				}
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			err := checkInformEndpoint(ctx, tc.raw, dial, roots)
			if tc.want == "" {
				if err == nil || called {
					t.Fatal("invalid URL reached dialer or was accepted")
				}
			} else if err != nil || !called {
				t.Fatalf("endpoint not verified: %v", err)
			}
		})
	}
	if err := reachable(server.URL); err == nil {
		t.Fatal("untrusted TLS endpoint accepted")
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	var mismatch x509.HostnameError
	if err := checkInformEndpoint(ctx, "https://wrong.invalid/inform", dial, roots); !errors.As(err, &mismatch) {
		t.Fatalf("want hostname error, got %v", err)
	}
	if err := reachable("https://" + plain.Listener.Addr().String()); err == nil {
		t.Fatal("unrelated plain listener accepted for HTTPS")
	}
}

func TestNetSig(t *testing.T) {
	a := translate.Op{Key: "network.lan.proto", Value: "dhcp", Old: "static"}
	b := translate.Op{Key: "network.lan.ipaddr", Del: true, Old: "192.168.1.2"}
	w := translate.Op{Key: "wireless.radio0.channel", Value: "6", Old: "1"}
	if netSig([]translate.Op{w}) != "" {
		t.Error("no network change: a signature")
	}
	if netSig([]translate.Op{a, w, b}) != netSig([]translate.Op{b, a}) {
		t.Error("the same network changes: different signatures")
	}
	if netSig([]translate.Op{a}) == netSig([]translate.Op{a, b}) {
		t.Error("different network changes: one signature")
	}
}
