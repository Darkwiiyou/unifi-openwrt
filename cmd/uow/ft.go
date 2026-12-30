// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/antoniocosta/unifi-openwrt/internal/ftrelay"
	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
)

// 802.11r with UniFi APs: see internal/ftrelay.

var (
	ftRelay   *ftrelay.Relay // nil = no relay on this AP
	ftServing string         // what the relay served at the last look, for the log
	ftProblem string
)

var ifaceName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

// startFT finds out whether the relay can run here and starts it. The relay
// needs the daemon on the AP itself: it works on the AP's own interfaces.
func startFT(ap *openwrt.Client, verbose bool) {
	if err := ftrelay.Probe(); err != nil {
		log.Printf("FT: no fast roaming to and from UniFi APs: %v", err)
		return
	}
	ftRelay = &ftrelay.Relay{Logf: log.Printf, Verbose: verbose, HostapdDir: "/var/run/hostapd"}
	ftRelay.Kick = func(iface string, client ftrelay.MAC) {
		if !ifaceName.MatchString(iface) {
			return
		}
		openwrt.SentAway(client.String())
		// reason 8: the client left the BSS
		cmd := fmt.Sprintf(`ubus call hostapd.%s del_client '{"addr":"%s","reason":8,"deauth":false,"ban_time":0}'`, iface, client)
		if _, err := ap.Run(cmd); err != nil {
			log.Printf("ROAM: dropping %s from %s: %v", client, iface, err)
		}
	}
}

// When netifd renumbers an existing BSS, the interface keeps its
// address even if the generated hostapd file lists a new one. Relay
// frames and subscriptions must use the address actually on the air.
func liveFTBSS(config []ftrelay.BSS, interfaces []net.Interface) []ftrelay.BSS {
	live := make(map[string]ftrelay.MAC)
	for _, i := range interfaces {
		if len(i.HardwareAddr) == 6 && i.Flags&net.FlagUp != 0 {
			mac := ftrelay.MAC(i.HardwareAddr)
			if mac != (ftrelay.MAC{}) && mac[0]&1 == 0 {
				live[i.Name] = mac
			}
		}
	}
	var out []ftrelay.BSS
	for _, b := range config {
		if mac, ok := live[b.Iface]; ok {
			b.BSSID = mac
			out = append(out, b)
		}
	}
	return out
}

// syncFT points the relay at the BSSes hostapd runs right now. Called after
// every Wi-Fi change and every few informs: hostapd needs some seconds to
// bring a changed BSS up, and a network reload takes the relay's bridge
// port away.
func syncFT(ap *openwrt.Client) {
	if ftRelay == nil {
		return
	}
	out, _ := ap.Run("cat /var/run/hostapd-*.conf 2>/dev/null")
	interfaces, err := net.Interfaces()
	if err == nil {
		err = ftRelay.Sync(liveFTBSS(ftrelay.ParseHostapd(string(out)), interfaces))
	} else {
		ftRelay.Sync(nil)
	}
	var names []string
	for _, b := range ftRelay.Serving() {
		names = append(names, fmt.Sprintf("%s (%s, on %s)", b.Iface, b.BSSID, b.Bridge))
	}
	sort.Strings(names)
	if s := strings.Join(names, ", "); s != ftServing {
		ftServing = s
		if s == "" {
			log.Printf("FT: no WLAN with the controller's fast-roaming key is up: relay idle")
		} else {
			log.Printf("FT: relaying 802.11r key exchange and roam announcements for %s", s)
		}
	}
	problem := ""
	if err != nil {
		problem = err.Error()
	}
	if problem != ftProblem {
		ftProblem = problem
		if problem != "" {
			log.Printf("FT: %s", problem)
		}
	}
}

func closeFT() {
	if ftRelay != nil {
		ftRelay.Close()
	}
}

// Only an administrator can supply remote BSSes. Never import the old
// ft_peers.json cache: its entries came from unauthenticated scan results.
func loadRoamingPeers(dir string) openwrt.RoamingPeers {
	b, err := os.ReadFile(filepath.Join(dir, "roaming_peers.json"))
	if os.IsNotExist(err) {
		return nil
	}
	var peers openwrt.RoamingPeers
	var notes []string
	if err == nil {
		peers, notes, err = openwrt.ParseRoamingPeers(b)
	}
	if err != nil {
		log.Printf("ignoring roaming_peers.json: %v", err)
		return nil
	}
	for _, n := range notes {
		log.Printf("roaming_peers.json: %s", n)
	}
	return peers
}
