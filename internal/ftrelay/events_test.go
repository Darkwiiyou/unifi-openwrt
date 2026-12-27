// SPDX-License-Identifier: GPL-2.0-or-later

package ftrelay

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestHostapdAttach is an opt-in check on an OpenWrt AP. It subscribes
// and immediately detaches without processing events or sending frames.
func TestHostapdAttach(t *testing.T) {
	iface := os.Getenv("UOW_FT_BSS")
	if iface == "" {
		t.Skip("set UOW_FT_BSS to a running BSS on the AP")
	}
	path, _, err := stationSocket("/var/run/hostapd", iface)
	if err != nil {
		t.Fatal(err)
	}
	c, err := dialStationSocket(path)
	if err != nil {
		t.Fatal(err)
	}
	defer detachStations(c)
	if err := attachStations(c); err != nil {
		t.Fatal(err)
	}
}

func TestStationSocket(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "phy0-ap0")
	s, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Net: "unixgram", Name: path})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := os.Symlink(path, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for _, iface := range []string{"../" + filepath.Base(dir) + "/phy0-ap0", "link", "global", ""} {
		if _, _, err := stationSocket(dir, iface); err == nil {
			t.Errorf("accepted %q", iface)
		}
	}
	if err := os.Chmod(dir, 0770); err != nil {
		t.Fatal(err)
	}
	if _, _, err := stationSocket(dir, "phy0-ap0"); err == nil {
		t.Error("accepted group writable control directory")
	}
}

func TestStationMonitor(t *testing.T) {
	r, _ := testRelay(t)
	r.Logf = nil
	r.bss = r.bss[:1]
	r.HostapdDir = t.TempDir()
	iface := r.bss[0].Iface
	path := filepath.Join(r.HostapdDir, iface)
	defer r.Close()
	sync := func() {
		t.Helper()
		r.mu.Lock()
		defer r.mu.Unlock()
		r.syncMonitors()
	}
	listen := func() *net.UnixConn {
		t.Helper()
		s, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Net: "unixgram", Name: path})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	expect := func(s *net.UnixConn, want string) *net.UnixAddr {
		t.Helper()
		s.SetReadDeadline(time.Now().Add(3 * time.Second))
		var buf [64]byte
		n, addr, err := s.ReadFromUnix(buf[:])
		if err != nil || string(buf[:n]) != want {
			t.Fatalf("want %s: got %q (%v)", want, buf[:n], err)
		}
		return addr
	}
	// GET_CONFIG is synchronous. Reply on the same socket that will
	// accept ATTACH once the BSSID matches.
	identify := func(s *net.UnixConn) {
		t.Helper()
		id := r.bss[0].BSSID.String()
		go func() {
			var buf [64]byte
			s.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, addr, err := s.ReadFromUnix(buf[:])
			if err != nil || string(buf[:n]) != "GET_CONFIG" {
				t.Errorf("missing BSS lookup: %v", err)
				return
			}
			s.WriteToUnix([]byte("bssid="+id+"\n"), addr)
		}()
	}
	s := listen()
	identify(s)
	sync()
	addr := expect(s, "ATTACH")
	send := func(event string) {
		t.Helper()
		if _, err := s.WriteToUnix([]byte(event), addr); err != nil {
			t.Fatal(err)
		}
	}
	client := mac(t, "02:00:00:00:00:01")
	check := func(want bool) {
		t.Helper()
		deadline := time.Now().Add(time.Second)
		for {
			r.mu.Lock()
			a, ok := r.seen[client]
			count := len(r.seen)
			r.mu.Unlock()
			if !want && count == 0 || want && ok && a.iface == iface && count == 1 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("want client present=%t on %s, got %+v, count=%d", want, iface, a, count)
			}
			time.Sleep(time.Millisecond)
		}
	}
	send("OK\n")
	other, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Net: "unixgram", Name: filepath.Join(r.HostapdDir, "other")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Close() })
	if _, err := other.WriteToUnix([]byte("<3>AP-STA-CONNECTED 02:00:00:00:00:02"), addr); err == nil {
		t.Error("unrelated socket could send station events")
	}
	other.Close()
	send("daemon.notice hostapd: phy0-ap0: AP-STA-CONNECTED 02:00:00:00:00:02")
	send("<3>AP-STA-CONNECTED 02:00:00:00:00:02 " + strings.Repeat("x", 3000))
	send("<3>AP-STA-CONNECTED " + client.String())
	check(true)
	send("<3>AP-STA-DISCONNECTED " + client.String())
	check(false)
	send("<3>AP-STA-CONNECTED " + client.String())
	check(true)

	// hostapd can replace its control socket between syncs. We must
	// forget the old association and receive events from the new socket.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	previous := s
	s = listen()
	identify(s)
	sync()
	expect(previous, "DETACH")
	check(false)
	addr = expect(s, "ATTACH")
	send("OK\n")
	send("<3>AP-STA-CONNECTED " + client.String())
	check(true)

	// A key change on the same socket starts a new subscription too.
	r.mu.Lock()
	r.bss[0].Key = make([]byte, 16)
	r.mu.Unlock()
	done := make(chan struct{})
	go func() { sync(); close(done) }()
	expect(s, "DETACH")
	identify(s)
	<-done
	check(false)
	addr = expect(s, "ATTACH")
	send("OK\n")
	send("<3>AP-STA-CONNECTED " + client.String())
	check(true)

	// OpenWrt renames the interface but keeps the old control socket.
	// The new name may already be the socket of a different BSS.
	iface = "phy0-ap2"
	r.mu.Lock()
	r.bss[0].Iface = iface
	r.mu.Unlock()
	path = filepath.Join(r.HostapdDir, iface)
	wrong := listen()
	done = make(chan struct{})
	go func() { sync(); close(done) }()
	expect(s, "DETACH")
	peer := expect(wrong, "GET_CONFIG")
	wrong.WriteToUnix([]byte("bssid=02:00:00:00:00:99\n"), peer)
	identify(s)
	<-done
	check(false)
	addr = expect(s, "ATTACH")
	send("OK\n")
	send("<3>AP-STA-CONNECTED " + client.String())
	check(true)
	sync()
	check(true)
	wrong.Close()
	if err := os.Remove(s.LocalAddr().String()); err != nil {
		t.Fatal(err)
	}
	sync()
	check(false)
	expect(s, "DETACH")
}

func TestBoundedAssociations(t *testing.T) {
	r, _ := testRelay(t)
	now := time.Now()
	for i := 0; i <= maxAssociations; i++ {
		client := MAC{2, 0, 0, 0, byte(i >> 8), byte(i)}
		r.joined("phy0-ap0", client, now.Add(time.Duration(i)))
	}
	if _, ok := r.seen[MAC{2}]; ok || len(r.seen) != maxAssociations {
		t.Errorf("oldest entry retained=%v, count=%d", ok, len(r.seen))
	}
	r.joined("phy1-ap0", MAC{2, 0, 0, 0, 0, 1}, now.Add(time.Hour))
	if len(r.seen) != maxAssociations {
		t.Errorf("refresh evicted an entry")
	}
}
