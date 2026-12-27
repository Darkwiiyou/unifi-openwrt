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

// syncMonitors follows BSS changes and replacement sockets after a reload.
// A failed subscription is retried at the next Sync. Caller holds r.mu.
func (r *Relay) syncMonitors() {
	if r.HostapdDir == "" {
		return
	}
	want := make(map[string]BSS)
	for _, b := range r.bss {
		want[b.Iface] = b
	}
	for iface, m := range r.monitors {
		if _, ok := want[iface]; !ok {
			r.stopMonitor(m)
		}
	}
	for iface, b := range want {
		path, socket, err := stationSocket(r.HostapdDir, iface)
		if old := r.monitors[iface]; old != nil {
			if err == nil && os.SameFile(old.socket, socket) && old.bss.BSSID == b.BSSID &&
				old.bss.WLAN == b.WLAN && old.bss.Bridge == b.Bridge && bytes.Equal(old.bss.Key, b.Key) {
				continue
			}
			r.stopMonitor(old)
		}
		if err != nil {
			r.logOnce("station "+iface, "ROAM: cannot monitor %s: %v", iface, err)
			continue
		}
		conn, err := dialStationSocket(path)
		if err != nil {
			r.logOnce("station "+iface, "ROAM: cannot monitor %s: %v", iface, err)
			continue
		}
		m := &stationMonitor{bss: b, socket: socket, conn: conn}
		if r.monitors == nil {
			r.monitors = make(map[string]*stationMonitor)
		}
		r.monitors[iface] = m
		go r.readStations(m)
	}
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

func detachStations(c *net.UnixConn) {
	c.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	c.Write([]byte("DETACH"))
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

func (r *Relay) readStations(m *stationMonitor) {
	iface := m.bss.Iface
	err := attachStations(m.conn)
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
		if joined {
			r.joined(iface, client, time.Now())
		} else if r.seen[client].iface == iface {
			delete(r.seen, client)
		}
		r.mu.Unlock()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.monitors[iface] == m {
		r.stopMonitor(m)
		r.logOnce("station "+iface, "ROAM: cannot monitor %s: %v", iface, err)
	}
}
