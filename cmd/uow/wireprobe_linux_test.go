// SPDX-License-Identifier: GPL-2.0-or-later

//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

// The packet socket's protocol is the EtherType as it stands in a frame,
// whatever the CPU's byte order.
func TestHtons(t *testing.T) {
	var b [2]byte
	binary.NativeEndian.PutUint16(b[:], htons(0x0806))
	if b != [2]byte{0x08, 0x06} {
		t.Errorf("htons(0x0806) is % x in memory, want 08 06", b)
	}
}

func TestARPProbe(t *testing.T) {
	mac := net.HardwareAddr{0x02, 0, 0, 0, 0, 1}
	gw := net.IPv4(192, 0, 2, 1).To4()
	req := arpProbe(mac, gw)
	if len(req) != 42 || req[21] != 1 || string(req[28:32]) != "\x00\x00\x00\x00" || !net.IP(req[38:42]).Equal(gw) {
		t.Fatalf("request % x", req)
	}
	// the gateway's answer: its MAC and address as sender, ours and 0.0.0.0 as target
	ans := make([]byte, 60)
	copy(ans, req)
	gmac := []byte{0x02, 0, 0, 0, 0, 9}
	copy(ans[0:6], mac)
	copy(ans[6:12], gmac)
	ans[21] = 2
	copy(ans[22:28], gmac)
	copy(ans[28:32], gw)
	copy(ans[32:38], mac)
	copy(ans[38:42], []byte{0, 0, 0, 0})
	macs := [][]byte{mac}
	if !arpProbeAnswer(ans, gw, macs) {
		t.Error("the answer was not recognised")
	}
	// an answer to the kernel's own request names our address as target
	own := append([]byte{}, ans...)
	copy(own[38:42], []byte{192, 0, 2, 7})
	if arpProbeAnswer(own, gw, macs) {
		t.Error("an answer to another request was taken")
	}
	other := append([]byte{}, ans...)
	copy(other[28:32], []byte{192, 0, 2, 2})
	if arpProbeAnswer(other, gw, macs) || arpProbeAnswer(req, gw, macs) || arpProbeAnswer(ans[:30], gw, macs) {
		t.Error("another host's answer, a request or a short frame was taken")
	}
	// our own request, as it comes back through another interface
	if !arpProbeOwn(req, gw, macs) {
		t.Error("our own request was not recognised")
	}
	foreign := append([]byte{}, req...)
	copy(foreign[6:12], gmac)
	copy(foreign[22:28], gmac)
	asked := append([]byte{}, req...)
	copy(asked[38:42], []byte{192, 0, 2, 2})
	if arpProbeOwn(foreign, gw, macs) || arpProbeOwn(asked, gw, macs) || arpProbeOwn(ans, gw, macs) || arpProbeOwn(req[:30], gw, macs) {
		t.Error("another host's request, one for another address, an answer or a short frame was taken")
	}
}

// An interface that cannot be asked is an error, not "no answer": On "no
// answer" the watcher keeps the wireless uplink and the cable stays out.
func TestWireProbeMissingInterface(t *testing.T) {
	if got := wireProbe([]string{"192.0.2.1", "1", "nosuchport0"}); got != 2 {
		t.Errorf("exit %d for a missing interface, want 2", got)
	}
}

// A probe that hangs ends with 2, and one that ends in time keeps its result.
func TestProbeWithin(t *testing.T) {
	code := make(chan int, 1)
	hang := make(chan struct{})
	probeWithin(20*time.Millisecond, func(c int) { code <- c; close(hang) }, func() int {
		select {
		case <-hang:
		case <-time.After(10 * time.Second):
		}
		return 1
	})
	select {
	case c := <-code:
		if c != 2 {
			t.Errorf("exit %d, want 2", c)
		}
	default:
		t.Error("the probe was not ended")
	}
	if got := probeWithin(time.Hour, func(int) { t.Error("ended early") }, func() int { return 3 }); got != 3 {
		t.Errorf("result %d, want 3", got)
	}
}

// A read timeout that cannot be set is an error (here: Not a socket).
func TestProbeTimeoutError(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Skip(err)
	}
	defer r.Close()
	defer w.Close()
	if probeTimeout(int(r.Fd())) == nil {
		t.Error("no error")
	}
}

func TestProbeTries(t *testing.T) {
	no := errors.New("network is down")
	for name, c := range map[string]struct {
		sends          [][]error // per try, per port
		answered, back bool
		want           int
	}{
		"silence":              {[][]error{{nil}}, false, false, 1},
		"answer":               {[][]error{{nil}}, true, false, 0},
		"answer and own":       {[][]error{{nil}}, true, true, 0},
		"own request":          {[][]error{{nil}}, false, true, 3},
		"never sent":           {[][]error{{no}, {no}}, false, false, 2},
		"one port never sent":  {[][]error{{nil, no}, {nil, no}}, false, false, 2},
		"sent on second try":   {[][]error{{no}, {nil}}, false, false, 1},
		"one not sent, answer": {[][]error{{nil, no}}, true, false, 0},
	} {
		try := -1
		got := probeTries(len(c.sends), len(c.sends[0]),
			func(port int) error {
				if port == 0 {
					try++
				}
				return c.sends[try][port]
			},
			func() (bool, bool) { return c.answered, c.back })
		if got != c.want {
			t.Errorf("%s: exit %d, want %d", name, got, c.want)
		}
	}
}
