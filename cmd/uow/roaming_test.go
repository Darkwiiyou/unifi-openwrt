// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/ftrelay"
	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
	"github.com/antoniocosta/unifi-openwrt/internal/unifiapi"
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
	write("roaming_peers.json", `[{"bssid":"02:00:00:00:00:03"},{"ssid":"example","bssid":"02:00:00:00:00:02","akms":["PSK"]}]`)
	var logged strings.Builder
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	if len(loadRoamingPeers(dir)) != 1 || strings.Count(logged.String(), "roaming_peers.json: Skipping entry 1: No ssid") != 1 {
		t.Fatalf("one bad entry: %s", &logged)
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

// After every later sync, not before it, the relay looks at hostapd's
// sockets again.
func TestResyncFollowsReload(t *testing.T) {
	oldScans, oldRelay, oldServing := scans, ftRelay, ftServing
	defer func() { scans, ftRelay, ftServing = oldScans, oldRelay, oldServing }()
	scans = &scanner{lastRRM: time.Now()}
	ftRelay, ftServing = &ftrelay.Relay{}, "before the reload"
	ap := openwrt.NewClient(openwrt.Target{Addr: "local"})
	var logged strings.Builder
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	guests, _ := newGuestRuntime(t, false)
	resyncAP(ap, guests, filepath.Join(t.TempDir(), "system_cfg.txt"), false, nil, unifiapi.Health{}, "", nil)
	if ftServing == "before the reload" {
		t.Error("the relay did not look at hostapd again")
	}
	// syncAP finds no system_cfg, syncFT no WLAN: One line each.
	synced, looked := strings.Index(logged.String(), "plan: "), strings.Index(logged.String(), "FT: no WLAN")
	if synced < 0 || looked < synced {
		t.Errorf("the relay looked before the Wi-Fi was synced:\n%s", &logged)
	}
	if !scans.lastRRM.IsZero() {
		t.Error("the neighbour lists are not due")
	}
}

// main cannot run in a test. Check that its loop syncs only with resyncAP,
// for a new configuration, for an automatic channel, to plan again and for guest
// WLANs that were kept off.
func TestMainLoopResyncs(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string]int{}
	for _, d := range f.Decls {
		if m, ok := d.(*ast.FuncDecl); ok && m.Name.Name == "main" {
			for _, s := range m.Body.List {
				if loop, ok := s.(*ast.ForStmt); ok {
					ast.Inspect(loop, func(n ast.Node) bool {
						if c, ok := n.(*ast.CallExpr); ok {
							if id, ok := c.Fun.(*ast.Ident); ok {
								calls[id.Name]++
							}
						}
						return true
					})
				}
			}
		}
	}
	if calls["resyncAP"] != 4 || calls["syncAP"] != 0 {
		t.Errorf("the main loop calls resyncAP %d times and syncAP %d times, want 4 and 0", calls["resyncAP"], calls["syncAP"])
	}
}
