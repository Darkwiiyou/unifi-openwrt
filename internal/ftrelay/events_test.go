// SPDX-License-Identifier: GPL-2.0-or-later

package ftrelay

import (
	"fmt"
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

// controlDir is a directory that passes the check of stationSocket under
// any umask. t.TempDir is group writable with umask 0002, and its name can
// be too long for a socket address.
func controlDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "uowft")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	return dir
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
	r.HostapdDir = controlDir(t)
	iface := r.bss[0].Iface
	path := filepath.Join(r.HostapdDir, iface)
	defer r.Close()
	sync := func() {
		t.Helper()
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
	// The BSS is empty when the subscription starts.
	accept := func() {
		t.Helper()
		send("OK\n")
		expect(s, "STA-FIRST")
		send("")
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
	accept()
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
	accept()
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
	accept()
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
	accept()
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

// fakeHostapd answers on one control socket as hostapd does. reply gets
// every request after GET_CONFIG and ATTACH.
func fakeHostapd(t *testing.T, dir string, b BSS, reply func(cmd string, send func(string))) {
	t.Helper()
	s, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Net: "unixgram", Name: filepath.Join(dir, b.Iface)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	go func() {
		buf := make([]byte, 256)
		for {
			n, addr, err := s.ReadFromUnix(buf)
			if err != nil {
				return
			}
			send := func(m string) { s.WriteToUnix([]byte(m), addr) }
			switch cmd := string(buf[:n]); cmd {
			case "GET_CONFIG":
				send("bssid=" + b.BSSID.String() + "\n")
			case "ATTACH":
				send("OK\n")
			default:
				reply(cmd, send)
			}
		}
	}()
}

// Clients that joined before the subscription are known afterwards, with
// their own join time. Events that arrive during the walk still count.
func TestStationsBeforeSubscription(t *testing.T) {
	for _, joinDuringWalk := range []bool{false, true} {
		t.Run(fmt.Sprintf("join during walk %t", joinDuringWalk), func(t *testing.T) {
			testStationsBefore(t, joinDuringWalk)
		})
	}
}

func testStationsBefore(t *testing.T, joinDuringWalk bool) {
	r, logs := testRelay(t)
	r.bss = r.bss[:1]
	r.HostapdDir = controlDir(t)
	b := r.bss[0]
	// Without a real socket the first announcement fails with a log line.
	r.links = map[string]*link{b.Bridge: {bridge: "none", tap: -1}}
	defer func() { r.links = nil; r.Close() }()
	early, late, half, left, back := MAC{2, 0, 0, 0, 0, 1}, MAC{2, 0, 0, 0, 0, 2}, MAC{2, 0, 0, 0, 0, 3}, MAC{2, 0, 0, 0, 0, 4}, MAC{2, 0, 0, 0, 0, 5}
	walks := 0
	fakeHostapd(t, r.HostapdDir, b, func(cmd string, send func(string)) {
		switch cmd {
		case "STA-FIRST":
			walks++
			if walks == 1 {
				send(left.String() + "\nflags=[AUTH][ASSOC][AUTHORIZED]\n")
				return
			}
			send(half.String() + "\nflags=[AUTH][ASSOC]\n")
		case "STA-NEXT " + left.String():
			send("<3>AP-STA-DISCONNECTED " + left.String())
			send("FAIL\n")
		case "STA-NEXT " + half.String():
			send(early.String() + "\nflags=[AUTH][ASSOC][AUTHORIZED]\naid=1\nconnected_time=100\n")
		case "STA-NEXT " + early.String():
			send(back.String() + "\nflags=[AUTH][ASSOC][AUTHORIZED]\nconnected_time=30\n")
		case "STA-NEXT " + back.String():
			if joinDuringWalk {
				send("<3>AP-STA-CONNECTED " + late.String())
			}
			send("")
		}
	})
	want := 2
	if joinDuringWalk {
		want = 3
	}
	start := time.Now()
	r.syncMonitors()
	for deadline := start.Add(3 * time.Second); ; time.Sleep(time.Millisecond) {
		r.mu.Lock()
		e, okE := r.seen[early]
		_, okL := r.seen[late]
		n := len(r.seen)
		r.mu.Unlock()
		if okE && okL == joinDuringWalk && n == want {
			if d := start.Sub(e.at); e.iface != b.Iface || d < 95*time.Second || d > 101*time.Second {
				t.Errorf("early client: %s, joined %s ago", e.iface, d)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("early client known: %t, late client known: %t, %d known", okE, okL, n)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// Only the client that joined after the subscription is announced.
	if sent := strings.Contains(strings.Join(*logs, "\n"), "sending the announcement"); sent != joinDuringWalk {
		t.Errorf("announced: %t, want %t", sent, joinDuringWalk)
	}
	// a seeded client that moves away is dropped like any other
	now := time.Now()
	p, err := (Roam{BSSID: MAC{2, 0, 0, 0, 0, 9}, WLAN: b.WLAN, Client: early, Time: now}).Bytes(b.Key)
	if err != nil {
		t.Fatal(err)
	}
	r.roamed(r.local(b.Bridge), p, now)
	if _, ok := r.seen[early]; ok {
		t.Error("the move of a client that joined before the subscription was ignored")
	}
}

func TestSeedStations(t *testing.T) {
	r, _ := testRelay(t)
	now := time.Unix(1800000000, 0)
	b, other := r.bss[0], r.bss[1]
	ago := func(s int) time.Time { return now.Add(-time.Duration(s) * time.Second) }
	first, back, moved := MAC{2, 0, 0, 0, 0, 1}, MAC{2, 0, 0, 0, 0, 2}, MAC{2, 0, 0, 0, 0, 3}
	r.seen[back] = arrival{iface: other.Iface, at: ago(30)}
	r.seen[moved] = arrival{iface: other.Iface, at: ago(5)}
	r.seedStations(b.Iface, map[MAC]time.Time{first: ago(100), back: ago(20), moved: ago(20)})
	for client, want := range map[MAC]arrival{first: {b.Iface, ago(100)}, back: {b.Iface, ago(20)}, moved: {other.Iface, ago(5)}} {
		if r.seen[client] != want {
			t.Errorf("%s: %+v, want %+v", client, r.seen[client], want)
		}
	}
}

func waitSeen(t *testing.T, r *Relay, client MAC, why string) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(time.Millisecond) {
		r.mu.Lock()
		_, ok := r.seen[client]
		r.mu.Unlock()
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(why)
		}
	}
}

// The limit of the walk ends a walk that hangs, and nothing else.
func TestStationWalkLimit(t *testing.T) {
	for _, hang := range []bool{true, false} {
		r, _ := testRelay(t)
		r.bss, r.walkTime = r.bss[:1], 150*time.Millisecond
		r.HostapdDir = controlDir(t)
		during, after := MAC{2, 0, 0, 0, 0, 1}, MAC{2, 0, 0, 0, 0, 2}
		fakeHostapd(t, r.HostapdDir, r.bss[0], func(cmd string, send func(string)) {
			send("<3>AP-STA-CONNECTED " + during.String())
			if !hang {
				send("")
			}
			time.Sleep(400 * time.Millisecond)
			send("<3>AP-STA-CONNECTED " + after.String())
		})
		r.syncMonitors()
		waitSeen(t, r, during, "a walk that hangs holds events back")
		waitSeen(t, r, after, "the subscription ended with the limit of the walk")
		r.Close()
	}
}

// A walk that ends after its subscription was replaced must not record
// anything.
func TestStationWalkAfterClose(t *testing.T) {
	r, _ := testRelay(t)
	r.bss = r.bss[:1]
	r.HostapdDir = controlDir(t)
	client := MAC{2, 0, 0, 0, 0, 1}
	closed := make(chan struct{})
	fakeHostapd(t, r.HostapdDir, r.bss[0], func(cmd string, send func(string)) {
		switch cmd {
		case "STA-FIRST":
			send(client.String() + "\nflags=[AUTH][ASSOC][AUTHORIZED]\nconnected_time=100\n")
		case "STA-NEXT " + client.String():
			r.Close()
			close(closed)
		}
	})
	r.syncMonitors()
	<-closed
	time.Sleep(100 * time.Millisecond)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.seen) != 0 {
		t.Error("a walk recorded clients after Close")
	}
}

// Close ends the subscriptions, and neither Close nor Sync runs into a Sync
// that is still probing.
func TestCloseAndSyncWait(t *testing.T) {
	for name, f := range map[string]func(*Relay){"Close": (*Relay).Close, "Sync": func(r *Relay) { r.Sync(nil) }} {
		r, _ := testRelay(t)
		r.bss = r.bss[:1]
		r.HostapdDir = controlDir(t)
		detached := make(chan struct{})
		fakeHostapd(t, r.HostapdDir, r.bss[0], func(cmd string, send func(string)) {
			if cmd == "DETACH" {
				close(detached)
			} else {
				send("")
			}
		})
		r.syncMonitors()
		monitors := func() int {
			r.mu.Lock()
			defer r.mu.Unlock()
			return len(r.monitors)
		}
		r.syncing.Lock()
		done := make(chan struct{})
		go func() { f(r); close(done) }()
		select {
		case <-done:
			t.Errorf("%s did not wait for the running Sync", name)
		case <-time.After(50 * time.Millisecond):
		}
		if monitors() != 1 {
			t.Errorf("%s changed the relay during a Sync", name)
		}
		r.syncing.Unlock()
		<-done
		if monitors() != 0 {
			t.Errorf("%s left a subscription open", name)
		}
		select {
		case <-detached:
		case <-time.After(3 * time.Second):
			t.Errorf("%s did not detach from hostapd", name)
		}
	}
}

// A hostapd without a station list still delivers events.
func TestStationListMissing(t *testing.T) {
	r, _ := testRelay(t)
	r.bss = r.bss[:1]
	r.HostapdDir = controlDir(t)
	defer r.Close()
	client := MAC{2, 0, 0, 0, 0, 1}
	fakeHostapd(t, r.HostapdDir, r.bss[0], func(cmd string, send func(string)) {
		if cmd == "STA-FIRST" {
			send("UNKNOWN COMMAND\n")
			send("<3>AP-STA-CONNECTED " + client.String())
		}
	})
	r.syncMonitors()
	waitSeen(t, r, client, "no events without a station list")
}

// A control socket that does not answer must not hold up the relay.
func TestSilentSocketLeavesRelayFree(t *testing.T) {
	r, _ := testRelay(t)
	r.bss = r.bss[:1]
	r.HostapdDir = controlDir(t)
	s, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Net: "unixgram", Name: filepath.Join(r.HostapdDir, r.bss[0].Iface)})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	done := make(chan struct{})
	go func() { r.syncMonitors(); close(done) }()
	// the probe has started once its request is here
	var buf [64]byte
	s.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := s.Read(buf[:]); err != nil {
		t.Fatal(err)
	}
	if !r.mu.TryLock() {
		t.Error("the relay is locked while a socket is probed")
	} else {
		r.mu.Unlock()
	}
	<-done
}

// The DETACH must not wait for a hostapd that does not read.
func TestDetachDoesNotWait(t *testing.T) {
	path := filepath.Join(controlDir(t), "phy0-ap0")
	s, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Net: "unixgram", Name: path})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// One sender runs out of its own buffer before the queue is full: Go on
	// until a new one cannot send anything.
	for full := false; !full; {
		c, err := dialStationSocket(path)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		full = true
		for {
			c.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
			if _, err := c.Write([]byte("PING")); err != nil {
				break
			}
			full = false
		}
	}
	best := time.Hour // of several tries: The machine may be busy
	for i := 0; i < 5; i++ {
		c, err := dialStationSocket(path)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		detachStations(c)
		best = min(best, time.Since(start))
	}
	if best > 25*time.Millisecond {
		t.Errorf("detaching from a full socket took %s", best)
	}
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
