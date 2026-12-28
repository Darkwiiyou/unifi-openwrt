// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const stationDump = `00000000-0000-4000-8000-000000000001
192.0.2.3 0x1 0x2 02:00:00:00:00:03 * br-lan
BSS phy0-ap1
{"clients":{"02:00:00:00:00:03":{"assoc":true,"authorized":true}}}
IW
Station 02:00:00:00:00:03 (on phy0-ap1)
 associated at [boottime]: 123.001s
`

func TestGuestStations(t *testing.T) {
	for _, s := range []string{
		strings.Replace(stationDump, "0x2", "0x0", 1),
		strings.Replace(stationDump, "123.001s", "", 1),
		strings.Replace(stationDump, "true", "false", 1),
		strings.Replace(stationDump, "true}", "false}", 1),
		strings.Replace(stationDump, "\nBSS", "\n192.0.2.4 0x1 0x2 02:00:00:00:00:03 * br-lan\nBSS", 1),
		stationDump + strings.Replace(stationDump[strings.Index(stationDump, "\nBSS"):], "phy0-ap1", "phy1-ap1", 1),
	} {
		if live, _, err := parseGuestStations(s); err != nil || len(live) != 0 {
			t.Fatal("invalid association", live, err)
		}
	}
}

func TestGuestGrantRules(t *testing.T) {
	const mac = "02:00:00:00:00:03"
	live, up, err := parseGuestStations(stationDump)
	if err != nil || len(up) != 1 || up[0] != "phy0-ap1" || len(live) != 1 {
		t.Fatal(live, err)
	}
	now := time.Now()
	for _, tt := range []struct {
		ttl  time.Duration
		want string
	}{
		{time.Hour, "6s"}, {2800 * time.Millisecond, "2s"}, {time.Millisecond, ""},
	} {
		rules, err := guestGrantRules(map[string]GuestGrant{mac: {live[mac], now.Add(tt.ttl)}}, now)
		if tt.want == "" {
			if err != nil || strings.Contains(rules, "add element") {
				t.Fatal("issued expired grant")
			}
		} else if err != nil || !strings.Contains(rules, `{ "phy0-ap1" . 02:00:00:00:00:03 . 192.0.2.3 timeout `+tt.want+" }") {
			t.Fatal(rules, err)
		}
	}
	// One guest in its last second does not cost the others their access
	const other = "02:00:00:00:00:04"
	rules, err := guestGrantRules(map[string]GuestGrant{mac: {live[mac], now.Add(time.Hour)}, other: {live[mac], now.Add(time.Millisecond)}}, now)
	if err != nil || !strings.Contains(rules, mac) || strings.Contains(rules, other) {
		t.Fatal("expiring guest not skipped alone", rules, err)
	}
}

// While hostapd or ubus restarts no BSS is listed. That says nothing about
// the guests.
func TestGuestStationsNoBSS(t *testing.T) {
	if _, _, err := parseGuestStations(stationDump[:strings.Index(stationDump, "\nBSS")]); err == nil {
		t.Fatal("a dump without a BSS was taken as a successful read")
	}
}

func TestNeighborMACs(t *testing.T) {
	defer func(f string) { arpFile = f }(arpFile)
	arpFile = filepath.Join(t.TempDir(), "arp")
	if err := os.WriteFile(arpFile, []byte(`IP address       HW type     Flags       HW address            Mask     Device
192.0.2.10       0x1         0x2         02:00:00:00:00:A1     *        br-lan
192.0.2.11       0x1         0x0         00:00:00:00:00:00     *        br-lan
192.0.2.12       0x1         0x0         02:00:00:00:00:a3     *        br-lan
192.0.2.10       0x1         0x6         02:00:00:00:00:a2     *        br-guest
192.0.2.1        0x1
`), 0o600); err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]string{
		"192.0.2.10": "02:00:00:00:00:a1 02:00:00:00:00:a2", "::ffff:192.0.2.10": "02:00:00:00:00:a1 02:00:00:00:00:a2",
		"192.0.2.11": "", "192.0.2.12": "", "192.0.2.1": "", "192.0.2.100": "",
	} {
		if got := strings.Join(NeighborMACs(netip.MustParseAddr(ip)), " "); got != want {
			t.Errorf("%s: %q, want %q", ip, got, want)
		}
	}
}
