// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/device"
	"github.com/antoniocosta/unifi-openwrt/internal/inform"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// After a restart the daemon must start even when the AP cannot resolve
// the inform host (.invalid never resolves): it uses the learned address.
func TestLocalIPTowardLearnedAddr(t *testing.T) {
	inform.SetInformAddr("unifi.invalid", "127.0.0.1")
	ip, err := localIPToward("http://unifi.invalid:8080/inform")
	if err != nil || ip != "127.0.0.1" {
		t.Fatalf("%q %v", ip, err)
	}
}

// The check after an apply dials the controller like the inform POST does,
// so a name the AP cannot resolve does not roll every apply back.
func TestReachableLearnedAddr(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	inform.SetInformAddr("ctrl.invalid", "127.0.0.1")
	if err := reachable("http://ctrl.invalid:" + port + "/inform"); err != nil {
		t.Errorf("learned address: %v", err)
	}
}

func TestWaitWifiHealth(t *testing.T) {
	noSleep := func(time.Duration) {}

	t.Run("rides out 60s DFS CAC and judges siblings healthy", func(t *testing.T) {
		calls := 0
		ok, why := waitWifiHealth(func() (bool, bool, string) {
			calls++
			if calls <= 6 {
				return false, true, "WLANs waiting on DFS: [phy1-ap1 (waiting on DFS)]"
			}
			return true, false, "2 radios ok"
		}, noSleep)
		if !ok || why != "2 radios ok" || calls != 7 {
			t.Fatalf("got ok=%v why=%q calls=%d, want ok=true why=2 radios ok calls=7", ok, why, calls)
		}
	})

	t.Run("rides out 60s DFS CAC and rolls back dropped sibling", func(t *testing.T) {
		calls := 0
		ok, why := waitWifiHealth(func() (bool, bool, string) {
			calls++
			if calls <= 6 {
				return false, true, "WLANs waiting on DFS: [phy1-ap1 (waiting on DFS)]"
			}
			return false, false, "WLANs not on the air: [phy1-ap1 (no channel)]"
		}, noSleep)
		if ok || !strings.Contains(why, "phy1-ap1 (no channel)") || calls != 7 {
			t.Fatalf("got ok=%v why=%q calls=%d, want rollback after CAC at call 7", ok, why, calls)
		}
	})

	t.Run("accepts DFS alone once tries run out for 10-minute CAC", func(t *testing.T) {
		calls := 0
		ok, why := waitWifiHealth(func() (bool, bool, string) {
			calls++
			return false, true, "WLANs waiting on DFS: [phy1-ap1 (waiting on DFS)]"
		}, noSleep)
		if !ok || !strings.Contains(why, "WLANs waiting on DFS:") || calls != 16 {
			t.Fatalf("got ok=%v why=%q calls=%d, want ok=true after 16 checks", ok, why, calls)
		}
	})

	t.Run("does not accept when another radio is still stuck in ACS", func(t *testing.T) {
		calls := 0
		ok, why := waitWifiHealth(func() (bool, bool, string) {
			calls++
			return false, true, "WLANs still starting: [phy0-ap0 (ACS) phy1-ap1 (waiting on DFS)]"
		}, noSleep)
		if ok || !strings.Contains(why, "phy0-ap0 (ACS)") || calls != 16 {
			t.Fatalf("got ok=%v why=%q calls=%d, want ok=false after 16 checks", ok, why, calls)
		}
	})
}

func TestInformOnceUsesOnlyCurrentReplyKey(t *testing.T) {
	const currentKey = "0123456789abcdef0123456789abcdef"
	mac := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	newAdopted := func() *device.Session {
		return &device.Session{
			S:    device.State{Key: currentKey, GCM: true, Adopted: true, CfgVersion: "0", InformURL: "http://192.0.2.1:8080/inform", Version: inform.U7PG2Version},
			Dev:  inform.Device{MAC: mac, IP: "192.0.2.2", Netmask: "255.255.255.0", Gateway: "192.0.2.1", Hostname: "test"},
			Boot: time.Now(), StateDir: t.TempDir(),
		}
	}
	clientFor := func(reply []byte) *http.Client {
		return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(reply))}, nil
		})}
	}
	noop := []byte(`{"_type":"noop","interval":10}`)

	factoryReply, err := inform.Encode(mac, inform.DefaultKeyHex, inform.GCM, noop, nil)
	if err != nil {
		t.Fatal(err)
	}
	x := newAdopted()
	if _, ok := informOnce(x, clientFor(factoryReply), x.StateDir+"/state.json"); ok {
		t.Fatal("adopted session accepted a factory-key reply")
	}

	currentReply, err := inform.Encode(mac, currentKey, inform.GCM, noop, nil)
	if err != nil {
		t.Fatal(err)
	}
	x = newAdopted()
	if o, ok := informOnce(x, clientFor(currentReply), x.StateDir+"/state.json"); !ok || o.Interval != 10*time.Second {
		t.Fatalf("current-key GCM reply failed: ok=%v outcome=%+v", ok, o)
	}
}
