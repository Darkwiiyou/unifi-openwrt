// SPDX-License-Identifier: GPL-2.0-or-later

package netcheck

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

const clientMAC = "02:00:00:00:50:01"

var (
	hwClient  = mac{2, 0, 0, 0, 0x50, 1}
	hwGateway = mac{2, 0, 0, 0, 0x50, 0xfe}
	hwAll     = mac{255, 255, 255, 255, 255, 255}
	ipClient  = []byte{192, 0, 2, 10}
	ipGateway = []byte{192, 0, 2, 1}
	ipServer  = []byte{198, 51, 100, 53}
	ipNone    = []byte{0, 0, 0, 0}
	ipAll     = []byte{255, 255, 255, 255}
	t0        = time.Unix(100000, 0)
)

func cat(parts ...[]byte) (out []byte) {
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func be16(v ...uint16) (out []byte) {
	for _, x := range v {
		out = binary.BigEndian.AppendUint16(out, x)
	}
	return out
}

func eth(dst, src mac, kind uint16, p []byte) []byte { return cat(dst[:], src[:], be16(kind), p) }

func ipv4(dst, src mac, proto byte, from, to, p []byte) []byte {
	return eth(dst, src, 0x0800, cat([]byte{0x45, 0}, be16(uint16(20+len(p)), 1, 0), []byte{64, proto, 0, 0}, from, to, p))
}

func udp(dst, src mac, from, to []byte, sport, dport uint16, p []byte) []byte {
	return ipv4(dst, src, 17, from, to, cat(be16(sport, dport, uint16(8+len(p)), 0), p))
}

func dhcpFrame(kind byte) []byte {
	answer := kind == 2 || kind == 5 || kind == 6
	p := make([]byte, 240)
	p[0], p[1], p[2] = 1, 1, 6
	copy(p[28:], hwClient[:])
	copy(p[236:], []byte{0x63, 0x82, 0x53, 0x63})
	p = append(p, 0, 53, 1, kind)
	if !answer {
		return udp(hwAll, hwClient, ipNone, ipAll, 68, 67, append(p, 255))
	}
	p[0] = 2
	p = cat(p, []byte{3, 4}, ipGateway, []byte{255})
	return udp(hwAll, hwGateway, ipGateway, ipAll, 67, 68, p)
}

func arpAsk(target []byte) []byte {
	return eth(hwAll, hwClient, 0x0806, cat(be16(1, 0x0800, 0x0604, 1), hwClient[:], ipClient, make([]byte, 6), target))
}

func arpReply(sender []byte) []byte {
	return eth(hwClient, hwGateway, 0x0806, cat(be16(1, 0x0800, 0x0604, 2), hwGateway[:], sender, hwClient[:], ipClient))
}

var dnsName = []byte("\x07example\x00\x00\x01\x00\x01")

func dnsAsk(id uint16) []byte {
	return udp(hwGateway, hwClient, ipClient, ipServer, 40000+id, 53, cat(be16(id, 0x0100, 1, 0, 0, 0), dnsName))
}

func dnsReply(id, rcode uint16) []byte {
	return udp(hwClient, hwGateway, ipServer, ipClient, 53, 40000+id, cat(be16(id, 0x8180|rcode, 1, 0, 0, 0), dnsName))
}

func pingAsk(seq uint16) []byte {
	return ipv4(hwGateway, hwClient, 1, ipClient, ipServer, be16(0x0800, 0, 7, seq))
}

func pingReply(seq uint16) []byte {
	return ipv4(hwClient, hwGateway, 1, ipServer, ipClient, be16(0, 0, 7, seq))
}

// pingTo is another host's ping to the client, pongFrom the client's answer.
func pingTo(seq uint16) []byte {
	return ipv4(hwClient, hwGateway, 1, ipServer, ipClient, be16(0x0800, 0, 7, seq))
}

func pongFrom(seq uint16) []byte {
	return ipv4(hwGateway, hwClient, 1, ipClient, ipServer, be16(0, 0, 7, seq))
}

// step is a frame at a time (ms after t0). A frame of the client comes in.
type step struct {
	ms int
	f  []byte
}

func fromClient(f []byte) bool { return mac(f[6:12]) == hwClient }

func feed(w *Watch, steps []step) {
	for _, s := range steps {
		w.Frame("ap0", s.f, !fromClient(s.f), t0.Add(time.Duration(s.ms)*time.Millisecond))
	}
}

func TestChecks(t *testing.T) {
	const s = 1000
	clean := Checks{DNSLatency: -1, PingRTT: -1}
	is := func(f func(*Checks)) Checks { c := clean; f(&c); return c }
	noIP := is(func(c *Checks) { c.NoIP = true })
	noDHCP := is(func(c *Checks) { c.NoIP, c.NoDHCP = true, true })
	noARP := is(func(c *Checks) { c.NoARP = true })
	timeouts := func(n int) Checks { return is(func(c *Checks) { c.DNSTimeouts = n }) }
	lease := []step{{0, dhcpFrame(1)}, {20, dhcpFrame(2)}, {30, dhcpFrame(3)}, {60, dhcpFrame(5)}}
	with := func(steps []step, more ...step) []step { return append(append([]step{}, steps...), more...) }

	for _, c := range []struct {
		name  string
		steps []step
		since int // ms, when the client joined
		at    int // ms
		want  Checks
	}{
		{"silent client", nil, 0, 60 * s, clean},

		{"DHCP answered", lease, 0, 30 * s, clean},
		{"DHCP not answered yet", []step{{0, dhcpFrame(1)}}, 0, 9999, clean},
		{"DHCP not answered", []step{{0, dhcpFrame(1)}}, 0, 10 * s, noDHCP},
		{"DHCP asked again", []step{{0, dhcpFrame(1)}, {8 * s, dhcpFrame(1)}}, 0, 12 * s, clean},
		{"DHCP not answered, long ago", []step{{0, dhcpFrame(1)}}, 0, 121 * s, clean},
		{"DHCP answered late", []step{{0, dhcpFrame(1)}, {15 * s, dhcpFrame(2)}, {15 * s, dhcpFrame(3)}, {15 * s, dhcpFrame(5)}}, 0, 16 * s, clean},
		{"DHCP answered just before the rounded join", with(lease, step{3600 * s, dhcpFrame(3)}), 1060, 3615 * s, clean},
		{"offer, but no lease", []step{{0, dhcpFrame(1)}, {20, dhcpFrame(2)}, {30, dhcpFrame(3)}}, 0, 11 * s, noIP},
		{"offer not taken", []step{{0, dhcpFrame(1)}, {20, dhcpFrame(2)}}, 0, 11 * s, clean},
		{"request refused", []step{{0, dhcpFrame(3)}, {20, dhcpFrame(6)}}, 0, 11 * s, clean},
		{"renewal not answered", with(lease, step{50 * s, dhcpFrame(3)}), 0, 65 * s, clean},
		{"DHCP not answered after a new join", with(lease, step{50 * s, dhcpFrame(3)}), 40 * s, 65 * s, noDHCP},
		{"DHCP not answered before a new join", []step{{0, dhcpFrame(1)}}, 5 * s, 15 * s, clean},

		{"ARP answered", with(lease, step{100, arpAsk(ipGateway)}, step{110, arpReply(ipGateway)}), 0, 5 * s, clean},
		{"ARP answered just before the rounded join", with(lease, step{100, arpAsk(ipGateway)}, step{110, arpReply(ipGateway)}, step{60 * s, arpAsk(ipGateway)}), 1110, 65 * s, clean},
		{"ARP not answered yet", with(lease, step{1000, arpAsk(ipGateway)}), 0, 3000, clean},
		{"ARP not answered", with(lease, step{1000, arpAsk(ipGateway)}), 0, 3001, noARP},
		{"ARP answered late", with(lease, step{1000, arpAsk(ipGateway)}, step{4000, arpReply(ipGateway)}), 0, 5 * s, clean},
		{"ARP not answered, long ago", with(lease, step{1000, arpAsk(ipGateway)}), 0, 62 * s, clean},
		{"ARP not answered after an answer", with(lease, step{100, arpAsk(ipGateway)}, step{110, arpReply(ipGateway)}, step{9 * s, arpAsk(ipGateway)}), 0, 15 * s, clean},
		{"ARP for a neighbour not answered", with(lease, step{1000, arpAsk(ipServer)}), 0, 5 * s, clean},
		{"ARP answered by a neighbour", with(lease, step{1000, arpAsk(ipGateway)}, step{1010, arpReply(ipServer)}), 0, 5 * s, noARP},
		{"ARP without a lease seen", []step{{0, arpAsk(ipGateway)}}, 0, 5 * s, clean},

		{"DNS answered", []step{{0, dnsAsk(1)}, {30, dnsReply(1, 0)}, {s, dnsAsk(2)}, {s + 50, dnsReply(2, 0)}}, 0, 16 * s, is(func(c *Checks) { c.DNSLatency = 40 })},
		{"DNS answered, window still open", []step{{0, dnsAsk(1)}, {30, dnsReply(1, 0)}}, 0, 14 * s, clean},
		{"DNS answered, a window ago", []step{{0, dnsAsk(1)}, {30, dnsReply(1, 0)}}, 0, 31 * s, clean},
		{"DNS answered late", []step{{0, dnsAsk(1)}, {3 * s, dnsReply(1, 0)}}, 0, 20 * s, is(func(c *Checks) { c.DNSLatency = 3000 })},
		{"DNS answered too late", []step{{0, dnsAsk(1)}, {11 * s, dnsReply(1, 0)}}, 0, 12 * s, timeouts(1)},
		{"DNS answered with an error", []step{{0, dnsAsk(1)}, {3 * s, dnsReply(1, 3)}}, 0, 20 * s, clean},
		{"DNS not answered yet", []step{{0, dnsAsk(1)}}, 0, 9999, clean},
		{"DNS not answered", []step{{0, dnsAsk(1)}, {0, dnsAsk(2)}, {0, dnsAsk(3)}}, 0, 10 * s, timeouts(3)},
		{"DNS not answered, at most four", []step{{0, dnsAsk(1)}, {0, dnsAsk(2)}, {0, dnsAsk(3)}, {0, dnsAsk(4)}, {0, dnsAsk(5)}}, 0, 10 * s, timeouts(4)},
		{"DNS not answered, 30 s later", []step{{0, dnsAsk(1)}}, 0, 41 * s, clean},
		{"DNS not answered before a new join", []step{{0, dnsAsk(1)}}, 5 * s, 15 * s, clean},
		{"DNS answer to another query", []step{{0, dnsAsk(1)}, {10, dnsReply(2, 0)}}, 0, 10 * s, timeouts(1)},

		{"ping answered", []step{{0, arpAsk(ipServer)}, {0, pingAsk(1)}, {250, pingReply(1)}}, 0, 20 * s, is(func(c *Checks) { c.PingRTT = 250 })},
		{"ping to the client", []step{{0, arpAsk(ipServer)}, {0, pingTo(1)}, {900, pongFrom(1)}}, 0, 20 * s, clean},
		{"ping not answered", []step{{0, arpAsk(ipServer)}, {0, pingAsk(1)}, {5 * s, pingAsk(2)}}, 0, 20 * s, clean},
		{"ping answered late", []step{{0, arpAsk(ipServer)}, {0, pingAsk(1)}, {2001, pingReply(1)}}, 0, 20 * s, clean},
		{"ping answered, long ago", []step{{0, arpAsk(ipServer)}, {0, pingAsk(1)}, {250, pingReply(1)}}, 0, 90 * s, clean},
	} {
		w := &Watch{}
		feed(w, c.steps)
		now := t0.Add(time.Duration(c.at) * time.Millisecond)
		if got := w.Check(clientMAC, t0.Add(time.Duration(c.since)*time.Millisecond), now); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

// Missed frames may have held the answers, on that interface only.
func TestLost(t *testing.T) {
	w := &Watch{}
	feed(w, []step{{0, dhcpFrame(1)}, {0, dnsAsk(1)}})
	w.Lost("ap1")
	if got := w.Check(clientMAC, t0, t0.Add(15*time.Second)); !got.NoIP || got.DNSTimeouts != 1 {
		t.Errorf("frames lost elsewhere: %+v", got)
	}
	w = &Watch{}
	feed(w, []step{{0, dhcpFrame(1)}, {0, dnsAsk(1)}})
	w.Lost("ap0")
	if got := w.Check(clientMAC, t0, t0.Add(15*time.Second)); got.NoIP || got.DNSTimeouts != 0 {
		t.Errorf("%+v", got)
	}
}

func TestCaps(t *testing.T) {
	w := &Watch{}
	from := func(i int) []byte {
		f := dnsAsk(1)
		f[9], f[10], f[11] = 1, byte(i>>8), byte(i)
		return f
	}
	for i := range maxClients + 100 {
		w.Frame("ap0", from(i), false, t0)
	}
	if len(w.clients) != maxClients {
		t.Errorf("%d clients, want %d", len(w.clients), maxClients)
	}
	// one client too many has a clean record
	if got := w.Check(net.HardwareAddr(from(maxClients)[6:12]).String(), t0, t0.Add(15*time.Second)); got.DNSTimeouts != 0 {
		t.Errorf("client over the cap: %+v", got)
	}
	// quiet ones make room
	later := t0.Add(forgetClient + time.Second)
	w.Frame("ap0", from(maxClients), false, later)
	if len(w.clients) != 1 {
		t.Errorf("%d clients after the others expired, want 1", len(w.clients))
	}
	w.Clean(later.Add(forgetClient + time.Second))
	if len(w.clients) != 0 {
		t.Errorf("%d clients after all expired", len(w.clients))
	}

	w = &Watch{}
	for i := range 1000 {
		w.Frame("ap0", dnsAsk(uint16(i)), false, t0)
	}
	c := w.clients[hwClient]
	if len(c.queries) != dnsQueries {
		t.Errorf("%d open queries, want %d", len(c.queries), dnsQueries)
	}
	for sec := 10; sec < 600; sec += 10 {
		w.Frame("ap0", dnsAsk(uint16(sec)), false, t0.Add(time.Duration(sec)*time.Second))
	}
	if len(c.timeouts) > dnsTimeouts || len(c.queries) > 1 {
		t.Errorf("%d timeouts, %d queries", len(c.timeouts), len(c.queries))
	}
}

// Nothing a client can send makes the reader fail.
func TestShortFrames(t *testing.T) {
	for _, f := range [][]byte{dhcpFrame(1), dhcpFrame(5), arpAsk(ipGateway), arpReply(ipGateway), dnsAsk(1), dnsReply(1, 0), pingAsk(1), pingReply(1)} {
		for n := range len(f) {
			w := &Watch{}
			feed(w, []step{{0, dhcpFrame(5)}})
			for _, out := range []bool{false, true} {
				w.Frame("ap0", f[:n], out, t0)
				for _, i := range []int{14, 20, 23, 283, 284, 285} {
					if i < n {
						g := append([]byte{}, f[:n]...)
						g[i] = 0xff
						w.Frame("ap0", g, out, t0)
					}
				}
			}
		}
	}
}

// bpf runs the filter as the kernel does and returns how much of a frame it
// passes.
func bpf(t *testing.T, f []byte, out bool) int {
	t.Helper()
	var a, x uint32
	load := func(at, n uint32) (v uint32, ok bool) {
		if at == pktType && n == 4 {
			if out {
				return packetOutgoing, true
			}
			return 0, true
		}
		if uint64(at)+uint64(n) > uint64(len(f)) {
			return 0, false
		}
		for _, b := range f[at : at+n] {
			v = v<<8 | uint32(b)
		}
		return v, true
	}
	for pc := 0; pc < len(filter); pc++ {
		i := filter[pc]
		ok := true
		jump := func(yes bool) {
			if yes {
				pc += int(i.Jt)
			} else {
				pc += int(i.Jf)
			}
		}
		switch i.Code {
		case 0x28: // ldh [k]
			a, ok = load(i.K, 2)
		case 0x30: // ldb [k]
			a, ok = load(i.K, 1)
		case 0x20: // ld [k]
			a, ok = load(i.K, 4)
		case 0x48: // ldh [x+k]
			a, ok = load(x+i.K, 2)
		case 0x50: // ldb [x+k]
			a, ok = load(x+i.K, 1)
		case 0xb1: // ldxb 4*([k]&0xf)
			x, ok = load(i.K, 1)
			x = x & 15 * 4
		case 0x15:
			jump(a == i.K)
		case 0x45:
			jump(a&i.K != 0)
		case 0x05:
			pc += int(i.K)
		case 0x87: // txa
			a = x
		case 0x04: // add #k
			a += i.K
		case 0x16: // ret a
			return int(a)
		case 0x06:
			return int(i.K)
		default:
			t.Fatalf("instruction %d: unknown code %#x", pc, i.Code)
		}
		if !ok {
			return 0
		}
	}
	t.Fatal("the filter runs off its end")
	return 0
}

func TestFilter(t *testing.T) {
	options := func(f []byte) []byte { // 8 bytes of IP options
		g := append(append(append([]byte{}, f[:34]...), make([]byte, 8)...), f[34:]...)
		g[14] = 0x47
		return g
	}
	fragment := func(f []byte) []byte { g := append([]byte{}, f...); g[21] = 9; return g }
	v6 := func(f []byte) []byte { g := append([]byte{}, f...); g[12], g[13] = 0x86, 0xdd; return g }
	unreachable := pingReply(1)
	unreachable[34] = 3
	for _, c := range []struct {
		name string
		f    []byte
		out  bool
		want int
	}{
		{"DISCOVER", dhcpFrame(1), false, snapDHCP},
		{"ACK", dhcpFrame(5), true, snapDHCP},
		{"ARP request of a client", arpAsk(ipGateway), false, snapARP},
		{"ARP request to the clients", arpAsk(ipGateway), true, 0},
		{"ARP reply", arpReply(ipGateway), true, snapARP},
		{"DNS query", dnsAsk(1), false, 20 + snapDNS},
		{"DNS answer", dnsReply(1, 0), true, 20 + snapDNS},
		{"DNS query with IP options", options(dnsAsk(1)), false, 28 + snapDNS},
		{"DNS answer with IP options", options(dnsReply(1, 0)), true, 28 + snapDNS},
		{"later fragment", fragment(dnsAsk(1)), false, 0},
		{"ping", pingAsk(1), false, 20 + snapDNS},
		{"ping answer", pingReply(1), true, 20 + snapDNS},
		{"ICMP unreachable", unreachable, true, 0},
		{"UDP", udp(hwGateway, hwClient, ipClient, ipServer, 5000, 5001, nil), false, 0},
		{"TCP to port 53", ipv4(hwGateway, hwClient, 6, ipClient, ipServer, be16(5000, 53, 0, 0)), false, 0},
		{"IPv6", v6(dnsAsk(1)), false, 0},
		{"EAPOL", eth(hwGateway, hwClient, 0x888e, make([]byte, 60)), false, 0},
		{"short", dnsAsk(1)[:30], false, 0},
	} {
		if got := bpf(t, c.f, c.out); got != c.want {
			t.Errorf("%s: %d bytes, want %d", c.name, got, c.want)
		}
	}
	// what passes ends with the DNS header, and is enough for the checks
	cut := func(f []byte, out bool) []byte { return f[:min(len(f), bpf(t, f, out))] }
	for _, opt := range []func([]byte) []byte{func(f []byte) []byte { return f }, options} {
		w := &Watch{}
		q, a := cut(opt(dnsAsk(1)), false), cut(opt(dnsReply(1, 0)), true)
		for _, f := range [][]byte{q, a} {
			if header := 14 + int(f[14]&15)*4 + 8 + 12; len(f) != header {
				t.Errorf("%d bytes pass, the DNS header ends at %d", len(f), header)
			}
		}
		w.Frame("ap0", q, false, t0)
		w.Frame("ap0", a, true, t0.Add(30*time.Millisecond))
		if got := w.Check(clientMAC, t0, t0.Add(16*time.Second)); got.DNSLatency != 30 {
			t.Errorf("from cut frames: %+v", got)
		}
	}
}

func loopback(t *testing.T) string {
	t.Helper()
	all, err := net.Interfaces()
	if err != nil {
		t.Skip(err)
	}
	for _, i := range all {
		if i.Flags&net.FlagLoopback != 0 {
			return i.Name
		}
	}
	t.Skip("no loopback interface")
	return ""
}

// An AP that cannot listen says so once, and the checks stay off.
func TestTapsUnable(t *testing.T) {
	var log []string
	taps := NewTaps(func(f string, a ...any) { log = append(log, fmt.Sprintf(f, a...)) })
	now, opened := t0, 0
	taps.now = func() time.Time { return now }
	taps.open = func(int) (*os.File, error) {
		opened++
		return nil, os.NewSyscallError("socket filter", syscall.EPERM)
	}
	for range 5 {
		taps.Follow([]string{loopback(t)})
		now = now.Add(time.Hour)
	}
	if opened != 1 || len(log) != 1 || !strings.Contains(log[0], "Connection checks off") {
		t.Errorf("opened %d times, log %q", opened, log)
	}
	if got := taps.Check(clientMAC, t0, t0); got != (Checks{DNSLatency: -1, PingRTT: -1}) {
		t.Errorf("%+v", got)
	}
	taps.Close()
	var off *Taps
	off.Follow([]string{"lo"})
	off.Close()
}

func fakeTap(t *testing.T) *os.File {
	t.Helper()
	fd, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fd[1]) })
	return os.NewFile(uintptr(fd[0]), "tap")
}

// A failure that can pass is logged once and tried again after a pause.
func TestTapsRetry(t *testing.T) {
	var log []string
	taps := NewTaps(func(f string, a ...any) { log = append(log, fmt.Sprintf(f, a...)) })
	defer taps.Close()
	now, opened := t0, 0
	taps.now = func() time.Time { return now }
	taps.open = func(int) (*os.File, error) {
		if opened++; opened < 3 {
			return nil, os.NewSyscallError("packet socket", syscall.ENOMEM)
		}
		return fakeTap(t), nil
	}
	lo := loopback(t)
	for range 5 {
		taps.Follow([]string{lo})
		now = now.Add(time.Second)
	}
	if opened != 1 {
		t.Errorf("opened %d times in 5 s", opened)
	}
	for range 5 {
		now = now.Add(tapPause)
		taps.Follow([]string{lo})
	}
	if opened != 3 || len(log) != 2 || !strings.Contains(log[0], "Not watching "+lo) || !strings.HasSuffix(log[1], " on "+lo) {
		t.Errorf("opened %d times, log %q", opened, log)
	}
	p := taps.taps[lo]
	taps.Follow(nil) // the interface is no longer an AP
	select {
	case <-p.ended:
	case <-time.After(3 * time.Second):
		t.Error("the reader did not end")
	}
	if len(taps.taps) != 0 {
		t.Error("still listening")
	}
}

// A reader that ends costs only its own interface the open requests, and is
// not started again at once.
func TestTapsEnded(t *testing.T) {
	taps := NewTaps(t.Logf)
	defer taps.Close()
	lo := loopback(t)
	now, opened := t0, 0
	taps.now = func() time.Time { return now }
	taps.open = func(int) (*os.File, error) {
		opened++
		return fakeTap(t), nil
	}
	taps.Follow([]string{lo})
	other := dnsAsk(1)
	other[11] = 2
	taps.Frame(lo, dnsAsk(1), false, t0)
	taps.Frame("ap1", other, false, t0)
	p := taps.taps[lo]
	p.f.Close()
	<-p.ended
	for range 5 {
		now = now.Add(time.Second)
		taps.Follow([]string{lo})
	}
	if opened != 1 || len(taps.taps) != 0 {
		t.Errorf("opened %d times in 5 s", opened)
	}
	now = t0.Add(12 * time.Second)
	if a, b := taps.Check(clientMAC, t0, now), taps.Check("02:00:00:00:50:02", t0, now); a.DNSTimeouts != 0 || b.DNSTimeouts != 1 {
		t.Errorf("this interface %+v, the other %+v", a, b)
	}
	now = now.Add(tapPause)
	taps.Follow([]string{lo})
	if opened != 2 {
		t.Errorf("opened %d times after the pause, want 2", opened)
	}
}

// An interface that is down is left alone, without a log line.
func TestTapsDown(t *testing.T) {
	var log []string
	taps := NewTaps(func(f string, a ...any) { log = append(log, fmt.Sprintf(f, a...)) })
	defer taps.Close()
	ap := net.Interface{Index: 7, Name: "ap0"}
	opened := 0
	taps.list = func() ([]net.Interface, error) { return []net.Interface{ap}, nil }
	taps.open = func(int) (*os.File, error) {
		opened++
		return fakeTap(t), nil
	}
	taps.Follow([]string{"ap0"})
	if opened != 0 || len(log) != 0 {
		t.Errorf("down: opened %d times, log %q", opened, log)
	}
	ap.Flags = net.FlagUp
	taps.Follow([]string{"ap0"})
	if opened != 1 {
		t.Errorf("up: opened %d times", opened)
	}
}

func TestRefused(t *testing.T) {
	for err, want := range map[error]bool{syscall.EPERM: true, syscall.EACCES: true, syscall.ENOPROTOOPT: true, syscall.EAFNOSUPPORT: true,
		syscall.ENOMEM: false, syscall.ENOBUFS: false, syscall.EMFILE: false, syscall.ENETDOWN: false, syscall.ENODEV: false} {
		if refused(os.NewSyscallError("x", err)) != want {
			t.Errorf("%v: %v, want %v", err, !want, want)
		}
	}
	if refused(nil) {
		t.Error("no error is no refusal")
	}
}

func TestVLANOf(t *testing.T) {
	for name, want := range map[string]bool{"phy0-ap0-v20": true, "phy0-ap0": false, "phy0-ap0-v": false, "phy0-ap0-vx": false, "phy0-ap01": false} {
		if vlanOf(name, "phy0-ap0") != want {
			t.Errorf("%s: %v", name, !want)
		}
	}
}

// The kernel takes the filter and frames arrive. Needs root.
func TestTapKernel(t *testing.T) {
	lo, err := net.InterfaceByName(loopback(t))
	if err != nil {
		t.Skip(err)
	}
	f, err := openTap(lo.Index)
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Skipf("not run as root: %v", err)
		}
		t.Fatal(err)
	}
	p := &tap{index: lo.Index, f: f, ended: make(chan struct{})}
	var w Watch
	go p.read(&w, lo.Name)
	if p.dropped() {
		t.Error("frames dropped at once")
	}
	f.Close()
	select {
	case <-p.ended:
	case <-time.After(3 * time.Second):
		t.Error("the reader did not end")
	}
}
