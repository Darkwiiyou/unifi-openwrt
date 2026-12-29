// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"syscall"
	"testing"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
	"golang.org/x/sys/unix"
)

// Exercise the real socket filter without requiring a guest WLAN. Only the
// marked cases need permission to mark packets on loopback.
func TestPortalFilter(t *testing.T) {
	p := &portalService{addr: "127.0.0.1:0"}
	p.configure(true)
	defer p.stop()
	if p.server == nil {
		t.Fatal("portal filter did not attach")
	}
	check := func(t *testing.T, mark int, allowed bool) {
		t.Helper()
		d := net.Dialer{Timeout: 300 * time.Millisecond}
		if mark != 0 {
			d.Control = func(_, _ string, c syscall.RawConn) error {
				var err error
				if e := c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark) }); e != nil {
					return e
				}
				return err
			}
		}
		transport := &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: time.Second}
		req, err := http.NewRequestWithContext(context.Background(), "GET", "http://"+p.server.Addr+"/redirect", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if resp != nil {
			resp.Body.Close()
		}
		if mark != 0 && errors.Is(err, syscall.EPERM) {
			t.Skip("setting a test packet mark requires privileges")
		}
		if allowed {
			if err != nil || resp.StatusCode != http.StatusForbidden {
				t.Fatalf("marked request should reach cookie validation: %v %v", resp, err)
			}
		} else if e, ok := err.(net.Error); !ok || !e.Timeout() {
			t.Fatalf("unexpected direct connection: %v %v", resp, err)
		}
	}
	t.Run("direct", func(t *testing.T) { check(t, 0, false) })
	t.Run("web-redirect", func(t *testing.T) { check(t, 0x10000000, false) })
	t.Run("callback", func(t *testing.T) { check(t, openwrt.PortalMark, true) })
}
