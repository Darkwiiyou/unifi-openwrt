// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
)

type stationLog chan string

func (l stationLog) StationEvents(iface string, on bool, _ time.Time) {
	l <- fmt.Sprint(iface, " events ", on)
}
func (l stationLog) StationJoined(iface, mac string, _ time.Time) { l <- iface + " joined " + mac }
func (l stationLog) StationLeft(iface, mac string, _ time.Time)   { l <- iface + " left " + mac }

func TestClientWatch(t *testing.T) {
	dir := radarDir(t)
	path := filepath.Join(dir, "phy1-ap0")
	s := fakeHostapd(t, path)
	// made long before the one that replaces it, as on an AP
	if err := os.Chtimes(path, time.Time{}, time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	log := make(stationLog, 16)
	expect := func(want string) {
		t.Helper()
		select {
		case got := <-log:
			if got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("no %q", want)
		}
	}
	w := newClientWatch(dir, log)
	w.addr = radarAddr
	snap := &openwrt.Snapshot{Radios: []openwrt.Radio{{VAPs: []openwrt.Radio{{Iface: "phy1-ap0", Mode: "Master"}, {Iface: "phy1-sta0", Mode: "Client"}}}}}
	w.follow(snap)
	addr := hostapdAttach(t, s)
	expect("phy1-ap0 events true")
	for _, line := range []string{
		"<3>AP-STA-CONNECTED 02:00:00:00:00:0a auth_alg=ft",
		"<3>DFS-NEW-CHANNEL freq=5180 chan=36 sec_chan=1",
		"AP-STA-DISCONNECTED 02:00:00:00:00:0b",
		"<3>AP-STA-DISCONNECTED 02:00:00:00:00:0a",
	} {
		s.WriteToUnix([]byte(line), addr)
	}
	expect("phy1-ap0 joined 02:00:00:00:00:0a")
	expect("phy1-ap0 left 02:00:00:00:00:0a")

	// hostapd restarts: The lists count until its new socket is found
	s.Close()
	os.Remove(path)
	s = fakeHostapd(t, path)
	w.follow(snap)
	expect("phy1-ap0 events false")
	hostapdAttach(t, s)
	expect("phy1-ap0 events true")
	w.close()
	expect("phy1-ap0 events false")

	var off *clientWatch
	off.follow(snap)
	off.close()
}

// No control socket: Nothing says events, so the station lists count.
func TestClientWatchNoSocket(t *testing.T) {
	log := make(stationLog, 16)
	w := newClientWatch(t.TempDir(), log)
	w.addr = radarAddr
	defer w.close()
	snap := &openwrt.Snapshot{Radios: []openwrt.Radio{{VAPs: []openwrt.Radio{{Iface: "phy1-ap0", Mode: "Master"}}}}}
	for range 20 {
		w.follow(snap)
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case got := <-log:
		t.Errorf("got %q", got)
	default:
	}
}
