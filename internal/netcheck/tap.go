// SPDX-License-Identifier: GPL-2.0-or-later

package netcheck

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	pktType  = 1<<32 - 4096 + 4 // SKF_AD_OFF + SKF_AD_PKTTYPE
	snapARP  = 14 + 28
	snapDNS  = 14 + 8 + 12 // plus the IP header: Up to the end of the DNS header
	snapDHCP = 1500        // its options are needed
)

// filter runs in the kernel, on every frame of an AP interface. It passes ARP
// replies, the clients' ARP requests, DHCP, DNS and pings (IPv4). Of DNS only
// the headers pass, so no name reaches the daemon.
var filter = []syscall.SockFilter{
	0:  {Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 12},
	1:  {Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 0x0806, Jf: 5},
	2:  {Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 20}, // ARP operation
	3:  {Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 2, Jt: 23},
	4:  {Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 1, Jf: 23},
	5:  {Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: pktType},
	6:  {Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: packetOutgoing, Jt: 21, Jf: 20},
	7:  {Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 0x0800, Jf: 20},
	8:  {Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 20}, // no later fragments
	9:  {Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, K: 0x1fff, Jt: 18},
	10: {Code: unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH, K: 14}, // X: length of the IP header
	11: {Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 23},  // protocol
	12: {Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 17, Jt: 3},
	13: {Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 1, Jf: 14},
	14: {Code: unix.BPF_LD | unix.BPF_B | unix.BPF_IND, K: 14}, // ICMP type: 0 or 8
	15: {Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, K: 0xf7, Jt: 12, Jf: 7},
	16: {Code: unix.BPF_LD | unix.BPF_H | unix.BPF_IND, K: 14}, // UDP source port
	17: {Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 53, Jt: 5},
	18: {Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 67, Jt: 7},
	19: {Code: unix.BPF_LD | unix.BPF_H | unix.BPF_IND, K: 16}, // and destination
	20: {Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 53, Jt: 2},
	21: {Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 67, Jt: 4},
	22: {Code: unix.BPF_JMP | unix.BPF_JA, K: 5},
	23: {Code: unix.BPF_MISC | unix.BPF_TXA},
	24: {Code: unix.BPF_ALU | unix.BPF_ADD | unix.BPF_K, K: snapDNS},
	25: {Code: unix.BPF_RET | unix.BPF_A},
	26: {Code: unix.BPF_RET | unix.BPF_K, K: snapDHCP},
	27: {Code: unix.BPF_RET | unix.BPF_K, K: snapARP},
	28: {Code: unix.BPF_RET | unix.BPF_K, K: 0},
}

const packetOutgoing = 4

// tapPause is how long an interface is left alone after its socket failed.
const tapPause = 15 * time.Second

// tap is the socket on one interface.
type tap struct {
	index int
	f     *os.File
	ended chan struct{}
}

// Taps keeps a listening socket on each AP interface. A nil Taps does nothing.
type Taps struct {
	Watch
	Logf func(format string, args ...any)

	open  func(index int) (*os.File, error)
	list  func() ([]net.Interface, error)
	now   func() time.Time
	taps  map[string]*tap
	pause map[string]time.Time // interfaces whose socket failed, until when
	off   bool                 // this AP cannot do it
	said  string               // the last line about the interfaces
	err   string               // the last failure logged
}

func NewTaps(logf func(string, ...any)) *Taps {
	return &Taps{Logf: logf, open: openTap, list: net.Interfaces, now: time.Now, taps: map[string]*tap{}, pause: map[string]time.Time{}}
}

// refused reports whether the kernel or the user's rights do not allow the
// socket at all. Anything else (no memory, no free descriptor) can pass.
func refused(err error) bool {
	for _, e := range []error{syscall.EPERM, syscall.EACCES, syscall.ENOPROTOOPT, syscall.EPROTONOSUPPORT,
		syscall.EAFNOSUPPORT, syscall.ESOCKTNOSUPPORT, syscall.EOPNOTSUPP, syscall.ENOSYS, syscall.EINVAL} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// openTap opens a socket that hears only what the filter passes.
func openTap(index int) (*os.File, error) {
	// Protocol 0: Nothing arrives before the filter is on and bind asks for it.
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, os.NewSyscallError("packet socket", err)
	}
	if err := syscall.AttachLsf(fd, filter); err != nil {
		syscall.Close(fd)
		return nil, os.NewSyscallError("socket filter", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: binary.NativeEndian.Uint16([]byte{0, syscall.ETH_P_ALL}), Ifindex: index}); err != nil {
		syscall.Close(fd)
		return nil, os.NewSyscallError("bind", err)
	}
	return os.NewFile(uintptr(fd), "netcheck"), nil
}

// Follow listens on these interfaces and on no others. Call it at every
// reading of the AP, before Check. If the AP cannot listen it says so once and
// stays off.
func (t *Taps) Follow(ifaces []string) {
	if t == nil || t.off {
		return
	}
	now := t.now()
	t.Clean(now)
	index := map[string]int{}
	all, _ := t.list()
	for _, i := range all {
		if i.Flags&net.FlagUp == 0 { // its socket would end at once
			continue
		}
		if slices.ContainsFunc(ifaces, func(ap string) bool { return i.Name == ap || vlanOf(i.Name, ap) }) {
			index[i.Name] = i.Index
		}
	}
	for name, p := range t.taps {
		ended := false
		select {
		case <-p.ended:
			ended = true
		default:
		}
		if ended || index[name] != p.index {
			p.f.Close()
			delete(t.taps, name)
			t.Lost(name)
			if ended {
				t.pause[name] = now.Add(tapPause)
			}
		} else if p.dropped() {
			t.Lost(name)
		}
	}
	for name, until := range t.pause {
		if !now.Before(until) {
			delete(t.pause, name)
		}
	}
	for name, i := range index {
		if _, wait := t.pause[name]; wait || t.taps[name] != nil {
			continue
		}
		f, err := t.open(i)
		if refused(err) {
			t.Logf("EXPERIENCE: Connection checks off, this AP cannot listen to its clients: %v", err)
			t.Close()
			t.off = true
			return
		}
		if err != nil {
			t.pause[name] = now.Add(tapPause)
			if s := err.Error(); s != t.err {
				t.err = s
				t.Logf("EXPERIENCE: Not watching %s for now: %v", name, err)
			}
			continue
		}
		t.err = ""
		p := &tap{index: i, f: f, ended: make(chan struct{})}
		t.taps[name] = p
		go p.read(&t.Watch, name)
	}
	var names []string
	for name := range t.taps {
		names = append(names, name)
	}
	slices.Sort(names)
	if s := strings.Join(names, ", "); s != t.said {
		if t.said = s; s != "" {
			t.Logf("EXPERIENCE: Watching DHCP, ARP, DNS and pings on %s", s)
		}
	}
}

// vlanOf: netifd names the AP/VLAN interfaces of a BSS <BSS>-v<vid>.
func vlanOf(name, ap string) bool {
	vid, ok := strings.CutPrefix(name, ap+"-v")
	return ok && vid != "" && strings.Trim(vid, "0123456789") == ""
}

// Close ends all listening.
func (t *Taps) Close() {
	if t == nil {
		return
	}
	for name, p := range t.taps {
		p.f.Close()
		delete(t.taps, name)
	}
}

func (p *tap) read(w *Watch, iface string) {
	defer close(p.ended)
	c, err := p.f.SyscallConn()
	if err != nil {
		return
	}
	buf := make([]byte, snapDHCP)
	for {
		var n int
		var from syscall.Sockaddr
		var rerr error
		err := c.Read(func(fd uintptr) bool {
			n, from, rerr = syscall.Recvfrom(int(fd), buf, 0)
			return rerr != syscall.EAGAIN
		})
		if err != nil {
			return // closed
		}
		if rerr == syscall.EINTR {
			continue
		}
		if rerr != nil {
			return // the interface went down: Follow opens it again
		}
		if ll, ok := from.(*syscall.SockaddrLinklayer); ok {
			w.Frame(iface, buf[:n], ll.Pkttype == packetOutgoing, time.Now())
		}
	}
}

// dropped reports whether the kernel had to drop frames since the last call.
func (p *tap) dropped() bool {
	c, err := p.f.SyscallConn()
	if err != nil {
		return false
	}
	lost := false
	c.Control(func(fd uintptr) {
		st, err := unix.GetsockoptTpacketStats(int(fd), unix.SOL_PACKET, unix.PACKET_STATISTICS)
		lost = err == nil && st.Drops > 0
	})
	return lost
}
