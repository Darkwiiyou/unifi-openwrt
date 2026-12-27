// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/antoniocosta/unifi-openwrt/internal/ftrelay"
	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
)

type neighborRecorder struct{ list []openwrt.Neighbor }

func (r *neighborRecorder) SyncNeighbors(_ string, n []openwrt.Neighbor) (bool, error) {
	r.list = n
	return false, nil
}

func TestRoamingPolicySources(t *testing.T) {
	dir := t.TempDir()
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("ft_peers.json", `{"example":{"psk":"2099-01-01T00:00:00Z"}}`)
	const peer = "02:00:00:00:00:02"
	sc := scanner{peers: loadRoamingPeers(dir), snap: &openwrt.Snapshot{Radios: []openwrt.Radio{
		{VAPs: []openwrt.Radio{{Mode: "Master", Iface: "phy0-ap0", SSID: "example", BSSID: "02:00:00:00:00:01"}}},
	}}, results: map[string]openwrt.ScanResult{"na": {Band: "na", BSS: []openwrt.BSS{
		{SSID: "example", BSSID: peer, Freq: 5745, Channel: 149, AKMs: []string{"PSK", "SAE"}},
	}}}}
	ap := new(neighborRecorder)
	sc.syncRRM(ap)
	psk, sae := sc.peers.FTLimits()
	if len(ap.list) != 0 || psk["example"] || sae["example"] {
		t.Fatal("scan or legacy cache affected policy")
	}
	write("roaming_peers.json", `[{"ssid":"example","bssid":"02:00:00:00:00:02","freq":5180,"akms":["PSK","SAE","FT/SAE"]}]`)
	sc.peers = loadRoamingPeers(dir)
	sc.syncRRM(ap)
	psk, sae = sc.peers.FTLimits()
	if len(ap.list) != 1 || ap.list[0].Channel != 36 || !psk["example"] || sae["example"] {
		t.Fatal("configured peer settings lost")
	}
	write("roaming_peers.json", "[")
	if loadRoamingPeers(dir) != nil {
		t.Fatal("accepted invalid peer settings")
	}
}

func TestLiveFTBSS(t *testing.T) {
	conf := []ftrelay.BSS{{Iface: "phy0-ap1", BSSID: ftrelay.MAC{2, 0, 0, 0, 0, 1}, Bridge: "br-lan"}, {Iface: "old"}, {Iface: "down"}, {Iface: "missing"}}
	actual := net.HardwareAddr{2, 0, 0, 0, 0, 2}
	got := liveFTBSS(conf, []net.Interface{
		{Name: "phy0-ap1", Flags: net.FlagUp, HardwareAddr: actual},
		{Name: "down", HardwareAddr: actual},
		{Name: "old", Flags: net.FlagUp},
	})
	if len(got) != 1 || got[0].BSSID != ftrelay.MAC(actual) || got[0].Iface != "phy0-ap1" || got[0].Bridge != "br-lan" {
		t.Fatal("relay did not follow the live BSS")
	}
}
