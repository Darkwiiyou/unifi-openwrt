// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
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
		if live, err := parseGuestStations(s); err != nil || len(live) != 0 {
			t.Fatal("invalid association", live, err)
		}
	}
}

func TestGuestGrantRules(t *testing.T) {
	const mac = "02:00:00:00:00:03"
	live, err := parseGuestStations(stationDump)
	if err != nil || len(live) != 1 {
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
			if err == nil || rules != "" {
				t.Fatal("issued expired grant")
			}
		} else if err != nil || !strings.Contains(rules, `{ "phy0-ap1" . 02:00:00:00:00:03 . 192.0.2.3 timeout `+tt.want+" }") {
			t.Fatal(rules, err)
		}
	}
}
