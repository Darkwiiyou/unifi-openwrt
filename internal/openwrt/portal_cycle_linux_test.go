// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The redirector must outlive the shell without keeping either of the
// provisioning pipes open. Exercise the same scripts with a foreground
// stand-in on Linux and with OpenWrt's uhttpd when it is on PATH.
func TestPortalCycle(t *testing.T) {
	t.Run("pipes", func(t *testing.T) { portalCycle(t, false) })
	t.Run("uhttpd", func(t *testing.T) {
		if _, err := exec.LookPath("uhttpd"); err != nil {
			t.Skip("no uhttpd on PATH")
		}
		portalCycle(t, true)
	})
}

func portalCycle(t *testing.T, realServer bool) {
	const portal = "http://192.0.2.1/guest/"
	t.Helper()
	dir := t.TempDir()
	addr := "127.0.0.1:0"
	pre := ""
	if realServer {
		pre = "uhttpd() { exec uhttpd -c /dev/null \"$@\"; }\n"
		l, err := net.Listen("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		addr = l.Addr().String()
		l.Close()
	} else {
		// Block opening a FIFO. Keep the server arguments in /proc for
		// the pid check on reapply and stop.
		if err := syscall.Mkfifo(filepath.Join(dir, "hold"), 0600); err != nil {
			t.Fatal(err)
		}
		pre = "uhttpd() { exec sh -c ': <hold' uhttpd \"$@\"; }\n"
	}

	// Keep the pid, document root and CGI inputs private to the test.
	local := strings.NewReplacer(
		"/var/run/", "./",
		"/tmp/unifi-portal", "./legacy",
		"/proc/net/arp", "/dev/null",
		"/sys/class/net/br-lan/address", "/dev/null",
		"ubus list 'hostapd.*'", ":",
		fmt.Sprintf("0.0.0.0:%d", PortalPort), addr,
	)
	start := local.Replace(portalStart(portal))
	if !strings.Contains(start, "-p "+addr+" ") {
		t.Fatal("portal is not bound to the test address")
	}
	run := func(script string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "sh", "-ec", pre+script)
		cmd.Dir = dir
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		// Bound the wait for EOF even if the shell has already exited.
		cmd.WaitDelay = time.Second
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		if cmd.Process != nil {
			// A failed start or duplicate launch must not leave a server.
			t.Cleanup(func() {
				if t.Failed() {
					syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				}
			})
		}
		if err != nil {
			t.Fatalf("portal script: %v: %s", err, &stderr)
		}
	}

	file := filepath.Join(dir, "unifi-portal.pid")
	pid := func() string {
		t.Helper()
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		n, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil || n <= 1 {
			t.Fatalf("bad portal pid %q", b)
		}
		return strconv.Itoa(n)
	}
	// The shell can return before the child has called exec. Conversely,
	// an exited child can still have an empty cmdline until reaped.
	wait := func(proc string, running bool) {
		t.Helper()
		for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			cmdline, err := os.ReadFile(proc + "/cmdline")
			if running && bytes.Contains(cmdline, []byte("unifi-openwrt/portal\x00")) {
				return
			}
			if !running && (os.IsNotExist(err) || err == nil && len(cmdline) == 0) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: expected redirector running=%t, read error: %v", proc, running, err)
			}
		}
	}
	for range 2 {
		run(start)
		first := pid()
		proc := "/proc/" + first
		wait(proc, true)
		for _, fd := range []string{"0", "1", "2"} {
			link, err := os.Readlink(proc + "/fd/" + fd)
			if err != nil || link != "/dev/null" {
				t.Fatalf("redirector fd %s = %q, %v", fd, link, err)
			}
		}
		run(start)
		if again := pid(); again != first {
			t.Fatalf("reapply replaced pid %s with %s", first, again)
		}
		if realServer {
			checkPortalRedirect(t, addr, portal)
		}
		run(local.Replace(portalStop))
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Fatalf("portal pid file after stop: %v", err)
		}
		wait(proc, false)
		if realServer {
			l, err := net.Listen("tcp4", addr)
			if err != nil {
				t.Fatalf("port after stop: %v", err)
			}
			l.Close()
		}
	}
}

func checkPortalRedirect(t *testing.T, addr, portal string) {
	t.Helper()
	client := http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
		Timeout:       2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		resp, err := client.Get("http://" + addr + "/probe")
		if err != nil {
			if time.Now().Before(deadline) {
				continue // the listener may still be starting
			}
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), portal+"?id=") {
			t.Fatalf("portal response %s, Location %q", resp.Status, resp.Header.Get("Location"))
		}
		return
	}
}
