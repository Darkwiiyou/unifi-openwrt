// SPDX-License-Identifier: GPL-2.0-or-later

package ftrelay

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Monitor only the per-BSS hostapd control socket. A connected Linux
// unixgram socket accepts packets only from its peer. An abstract return
// address lets jailed hostapd reply without a writable client path in /tmp.
type stationMonitor struct {
	bss    BSS
	socket os.FileInfo
	conn   *net.UnixConn
}

// The daemon normally runs as root. OpenWrt may drop hostapd's privileges
// to the network account, whose numeric ID need not be the same on all APs.
func hostapdOwner(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	if st.Uid == 0 || st.Uid == uint32(os.Geteuid()) {
		return true
	}
	owner, err := user.LookupId(strconv.FormatUint(uint64(st.Uid), 10))
	return err == nil && (owner.Username == "network" || owner.Username == "hostapd")
}

func stationSocket(dir, iface string) (string, os.FileInfo, error) {
	if iface == "" || iface == "." || iface == ".." || iface == "global" || filepath.Base(iface) != iface {
		return "", nil, errors.New("invalid BSS interface")
	}
	d, err := os.Lstat(dir)
	if err != nil {
		return "", nil, err
	}
	// Under OpenWrt's protected /var/run, hostapd owns this directory
	// and may run as the network user.
	if !d.IsDir() || d.Mode().Perm()&0022 != 0 || !hostapdOwner(d) {
		return "", nil, errors.New("unsafe hostapd control directory")
	}
	path := filepath.Join(dir, iface)
	s, err := os.Lstat(path)
	if err != nil {
		return "", nil, err
	}
	if s.Mode()&os.ModeSocket == 0 || !hostapdOwner(s) {
		return "", nil, errors.New("untrusted hostapd control socket")
	}
	return path, s, nil
}

// A reload can renumber an OpenWrt VAP without renaming hostapd's
// control socket. GET_CONFIG identifies the BSS on that specific socket.
// Read only its first line, never log the rest of the configuration.
func stationBSSID(c *net.UnixConn, deadline time.Time) (MAC, bool) {
	if c.SetDeadline(deadline) != nil {
		return MAC{}, false
	}
	if _, err := c.Write([]byte("GET_CONFIG")); err != nil {
		return MAC{}, false
	}
	var buf [32]byte
	n, err := c.Read(buf[:])
	if err != nil {
		return MAC{}, false
	}
	line, _, ok := strings.Cut(string(buf[:n]), "\n")
	addr, prefix := strings.CutPrefix(line, "bssid=")
	if !ok || !prefix {
		return MAC{}, false
	}
	mac, err := ParseMAC(addr)
	return mac, err == nil && mac != (MAC{}) && mac[0]&1 == 0
}

// syncMonitors follows BSS changes and replacement sockets after a reload.
// A failed subscription is retried at the next Sync. Caller holds
// r.syncing, which keeps r.bss as it is, and not r.mu: A silent socket must
// not hold up the key exchange.
func (r *Relay) syncMonitors() {
	if r.HostapdDir == "" {
		return
	}
	want := r.staleMonitors()
	if len(want) == 0 {
		return
	}
	found := r.probeStations(want)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.monitors == nil {
		r.monitors = make(map[string]*stationMonitor)
	}
	for _, m := range found {
		r.monitors[m.bss.Iface] = m
		go r.readStations(m)
	}
}

// staleMonitors ends the subscriptions that no longer match and returns
// the BSSes without one.
func (r *Relay) staleMonitors() map[string]BSS {
	r.mu.Lock()
	defer r.mu.Unlock()
	want := make(map[string]BSS)
	for _, b := range r.bss {
		want[b.Iface] = b
	}
	for iface, m := range r.monitors {
		if b, ok := want[iface]; ok {
			_, socket, err := stationSocket(r.HostapdDir, m.socket.Name())
			if err == nil && os.SameFile(m.socket, socket) && m.bss.BSSID == b.BSSID &&
				m.bss.WLAN == b.WLAN && m.bss.Bridge == b.Bridge && bytes.Equal(m.bss.Key, b.Key) {
				delete(want, iface)
				continue
			}
		}
		r.stopMonitor(m)
	}
	return want
}

// probeStations connects to the control socket of each wanted BSS.
func (r *Relay) probeStations(want map[string]BSS) (found []*stationMonitor) {
	addrs := make(map[string]MAC)
	for iface, b := range want {
		addrs[iface] = b.BSSID
	}
	for iface, p := range probeSockets(r.HostapdDir, addrs) {
		found = append(found, &stationMonitor{bss: want[iface], socket: p.socket, conn: p.conn})
		delete(want, iface)
	}
	for iface := range want {
		r.logOnce("station "+iface, "ROAM: cannot monitor %s: no matching hostapd control socket", iface)
	}
	return found
}

type probedSocket struct {
	socket os.FileInfo
	conn   *net.UnixConn
}

// probeSockets connects to the control socket of each BSS in want
// (interface to BSSID), whatever the socket is called.
func probeSockets(dir string, want map[string]MAC) map[string]probedSocket {
	found := make(map[string]probedSocket)
	// Probe the expected names first. Check each socket at most once and
	// bound the total wait: The daemon's main loop waits for it.
	deadline := time.Now().Add(500 * time.Millisecond)
	tried := make(map[string]bool)
	probe := func(name string) {
		if tried[name] || time.Now().After(deadline) {
			return
		}
		tried[name] = true
		path, socket, err := stationSocket(dir, name)
		if err != nil {
			return
		}
		conn, err := dialStationSocket(path)
		if err != nil {
			return
		}
		limit := time.Now().Add(100 * time.Millisecond)
		if deadline.Before(limit) {
			limit = deadline
		}
		id, ok := stationBSSID(conn, limit)
		if ok {
			for iface, bssid := range want {
				if _, done := found[iface]; done || bssid != id {
					continue
				}
				found[iface] = probedSocket{socket, conn}
				return
			}
		}
		conn.Close()
	}
	for iface := range want {
		probe(iface)
	}
	if len(found) < len(want) {
		entries, _ := os.ReadDir(dir)
		for _, entry := range entries {
			if len(found) == len(want) || time.Now().After(deadline) {
				break
			}
			if entry.Type()&os.ModeSocket != 0 {
				probe(entry.Name())
			}
		}
	}
	return found
}

func dialStationSocket(path string) (*net.UnixConn, error) {
	local := &net.UnixAddr{Net: "unixgram", Name: "@uow-ft-" + rand.Text()}
	peer := &net.UnixAddr{Net: "unixgram", Name: path}
	return net.DialUnix("unixgram", local, peer)
}

func attachStations(c *net.UnixConn) error {
	if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	if _, err := c.Write([]byte("ATTACH")); err != nil {
		return err
	}
	var reply [16]byte
	n, err := c.Read(reply[:])
	if err != nil {
		return err
	}
	if string(reply[:n]) != "OK\n" {
		return errors.New("hostapd rejected ATTACH")
	}
	return c.SetDeadline(time.Time{})
}

// Subscribe attaches to the events of the BSS with this address on its
// hostapd control socket, for a reader outside the relay. The FileInfo tells
// the socket from one that replaces it (Subscribed). End it with Unsubscribe.
func Subscribe(dir, iface string, bssid MAC) (*net.UnixConn, os.FileInfo, error) {
	p, ok := probeSockets(dir, map[string]MAC{iface: bssid})[iface]
	if !ok {
		return nil, nil, errors.New("no matching hostapd control socket")
	}
	if err := attachStations(p.conn); err != nil {
		p.conn.Close()
		return nil, nil, err
	}
	return p.conn, p.socket, nil
}

// Subscribed reports whether the socket of a subscription is still there.
// A new socket can get the inode number of the old one, so the time counts too.
func Subscribed(dir string, socket os.FileInfo) bool {
	_, now, err := stationSocket(dir, socket.Name())
	return err == nil && os.SameFile(socket, now) && socket.ModTime().Equal(now.ModTime())
}

// StationEvent reads a message of a subscription that says a client joined or
// left the BSS. hostapd gives no reason for a leave.
func StationEvent(msg string) (client MAC, joined, ok bool) { return parseEvent(msg) }

// Unsubscribe ends a subscription.
func Unsubscribe(c *net.UnixConn) { detachStations(c) }

// walkTimeout bounds the reading of the station list. Events wait for its end.
const walkTimeout = 5 * time.Second

// stationEvent is an event that arrived while the station list was read.
type stationEvent struct {
	client MAC
	joined bool
	at     time.Time
}

// listStations asks an attached socket which clients are on the BSS and
// since when. Events share the socket with the replies: They are returned
// in order, to be handled after the list.
func listStations(c *net.UnixConn, limit time.Duration) (list map[MAC]time.Time, events []stationEvent, err error) {
	if err := c.SetDeadline(time.Now().Add(limit)); err != nil {
		return nil, nil, err
	}
	defer c.SetDeadline(time.Time{})
	buf := make([]byte, 4097)
	ask := func(cmd string) (string, error) {
		if _, err := c.Write([]byte(cmd)); err != nil {
			return "", err
		}
		for {
			n, err := c.Read(buf)
			if err != nil {
				return "", err
			}
			if n == 0 || buf[0] != '<' {
				return string(buf[:n]), nil
			}
			if client, joined, ok := parseEvent(string(buf[:n])); ok {
				events = append(events, stationEvent{client, joined, time.Now()})
			}
		}
	}
	// A client that leaves between two requests breaks the walk (FAIL).
	for try := 0; try < 3; try++ {
		list = make(map[MAC]time.Time)
		walked := make(map[MAC]bool)
		cmd := "STA-FIRST"
		for {
			reply, err := ask(cmd)
			if err != nil {
				return list, events, err
			}
			if reply == "" {
				return list, events, nil // the end of the list
			}
			if reply == "FAIL\n" {
				break
			}
			client, since, authorized, ok := parseStation(reply, time.Now())
			if !ok {
				return list, events, errors.New("hostapd does not list its stations")
			}
			if walked[client] || len(walked) >= maxAssociations {
				return list, events, nil
			}
			walked[client] = true
			if authorized {
				list[client] = since
			}
			cmd = "STA-NEXT " + client.String()
		}
	}
	return list, events, errors.New("the station list keeps changing")
}

// seedStations records clients that joined before the subscription. They are
// not announced: One may have moved on to another AP since, and a late
// announcement could make that AP drop it. Caller holds r.mu.
func (r *Relay) seedStations(iface string, list map[MAC]time.Time) {
	for client, since := range list {
		if a, known := r.seen[client]; !known || a.at.Before(since) {
			r.record(client, arrival{iface: iface, at: since})
		}
	}
}

// detachStations makes one attempt that neither waits nor depends on a
// timer. If hostapd's queue is full the DETACH is lost, and hostapd drops
// the subscriber itself when it cannot reach the closed socket.
func detachStations(c *net.UnixConn) {
	if raw, err := c.SyscallConn(); err == nil {
		raw.Control(func(fd uintptr) { syscall.Write(int(fd), []byte("DETACH")) })
	}
	c.Close()
}

// Caller holds r.mu. Drop associations when their subscription ends.
func (r *Relay) stopMonitor(m *stationMonitor) {
	delete(r.monitors, m.bss.Iface)
	detachStations(m.conn)
	for mac, a := range r.seen {
		if a.iface == m.bss.Iface {
			delete(r.seen, mac)
		}
	}
}

// Caller holds r.mu.
func (r *Relay) stationEvent(iface string, e stationEvent) {
	if e.joined {
		r.joined(iface, e.client, e.at)
	} else if r.seen[e.client].iface == iface {
		delete(r.seen, e.client)
	}
}

func (r *Relay) readStations(m *stationMonitor) {
	iface := m.bss.Iface
	err := attachStations(m.conn)
	if err == nil {
		// Subscribe first, then list: A client that joins in between is
		// in the list, in the events or in both, never in neither.
		limit := r.walkTime
		if limit == 0 {
			limit = walkTimeout
		}
		list, events, listErr := listStations(m.conn, limit)
		r.mu.Lock()
		if r.monitors[iface] != m {
			r.mu.Unlock()
			return
		}
		r.seedStations(iface, list)
		for _, e := range events {
			r.stationEvent(iface, e)
		}
		r.mu.Unlock()
		if listErr != nil {
			r.logOnce("stations "+iface, "ROAM: Clients already on %s may be missed (%v)", iface, listErr)
		}
	}
	var buf [2049]byte
	for err == nil {
		var n int
		n, err = m.conn.Read(buf[:])
		if err != nil || n == len(buf) {
			continue
		}
		client, joined, ok := parseEvent(string(buf[:n]))
		if !ok {
			continue
		}
		r.mu.Lock()
		if r.monitors[iface] != m {
			r.mu.Unlock()
			return
		}
		r.stationEvent(iface, stationEvent{client, joined, time.Now()})
		r.mu.Unlock()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.monitors[iface] == m {
		r.stopMonitor(m)
		r.logOnce("station "+iface, "ROAM: cannot monitor %s: %v", iface, err)
	}
}
