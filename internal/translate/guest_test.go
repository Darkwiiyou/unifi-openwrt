// SPDX-License-Identifier: GPL-2.0-or-later

package translate

import (
	"slices"
	"strings"
	"testing"
)

// VAPs leaves out the WLANs of a radio that the AP does not report.
func TestVAPs(t *testing.T) {
	cfg := ParseCfg(`wireless.1.devname=ath0
wireless.1.parent=wifi0
wireless.1.ssid=Home
aaa.1.devname=ath0
wireless.2.devname=ath1
wireless.2.parent=wifi0
wireless.2.schedule_enabled=enabled
aaa.2.ssid=Guest
aaa.2.devname=ath1
aaa.2.is_guest=true
wireless.3.devname=ath2
wireless.3.parent=wifi1
wireless.3.ssid=Home
aaa.3.devname=ath2
aaa.3.is_guest=true
`)
	got, want := VAPs(cfg, map[string]string{"wifi0": "radio0"}), []VAP{{SSID: "Home", Device: "radio0"}, {"Guest", "radio0", true, true}}
	if !slices.Equal(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// One SSID twice on a radio: The order in the settings does not matter.
func TestVAPsTwice(t *testing.T) {
	entry := func(n, status, guest string) string {
		return strings.NewReplacer("#", n, "STATUS", status, "GUEST", guest).Replace("wireless.#.devname=ath#\nwireless.#.parent=wifi0\nwireless.#.ssid=Net\nwireless.#.status=STATUS\naaa.#.devname=ath#\naaa.#.is_guest=GUEST\n")
	}
	for _, tc := range []struct {
		guest, ordinary string
		want            bool
	}{{"enabled", "enabled", true}, {"disabled", "enabled", false}, {"enabled", "disabled", true}, {"disabled", "disabled", true}} {
		for _, cfg := range []string{entry("1", tc.guest, "true") + entry("2", tc.ordinary, "false"), entry("1", tc.ordinary, "false") + entry("2", tc.guest, "true")} {
			if got := VAPs(ParseCfg(cfg), map[string]string{"wifi0": "radio0"}); len(got) != 1 || got[0].Guest != tc.want {
				t.Errorf("guest %s, ordinary %s: %+v", tc.guest, tc.ordinary, got)
			}
		}
	}
}
