// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"testing"

	"github.com/antoniocosta/unifi-openwrt/internal/translate"
)

// Of two WLANs with one SSID on one radio, the devname must always be that of
// the WLAN on air: The guest rules and rate limits go by it.
func TestDevNameSameSSIDTwice(t *testing.T) {
	const two = "wireless.1.ssid=a\nwireless.1.parent=wifi0\nwireless.1.devname=wifi0ap0\naaa.1.devname=wifi0ap0\n" +
		"wireless.2.ssid=a\nwireless.2.parent=wifi0\nwireless.2.devname=wifi0ap1\naaa.2.devname=wifi0ap1\n"
	s := &Snapshot{Radios: []Radio{{VAPs: []Radio{{SSID: "a", Iface: "phy0-ap0", Mode: "Master"}}}}}
	for name, tc := range map[string]struct{ cfg, want string }{
		"lower index":   {two + "aaa.1.is_guest=true\n", "wifi0ap0"},
		"with password": {two + "aaa.2.is_guest=true\naaa.2.wpa=2\naaa.2.wpa.psk=password-one\n", "wifi0ap1"},
	} {
		for i := range 1000 {
			info := InfoFromCfg(tc.cfg)
			g := translate.GuestPolicy(translate.ParseCfg(tc.cfg)).Devnames
			if d := info.DevName["a|wifi0"]; d != tc.want || len(g) != 1 || s.IfnamesByDevname(info)[g[0]] != "phy0-ap0" {
				t.Fatalf("%s, run %d: devname %q, want %q, guests %v", name, i, d, tc.want, g)
			}
		}
	}
}
