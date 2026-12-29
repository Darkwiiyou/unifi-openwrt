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

// The WLAN id reported for an interface is that of the WLAN on air on its
// radio, also when the SSID stands in aaa.N only.
func TestWLANIDSameSSIDTwice(t *testing.T) {
	const cfg = "wireless.1.ssid=a\nwireless.1.parent=wifi0\nwireless.1.devname=wifi0ap0\nwireless.1.id=id-open\n" +
		"aaa.2.ssid=a\nwireless.2.parent=wifi0\nwireless.2.devname=wifi0ap1\nwireless.2.id=id-password\naaa.2.wpa.psk=password-one\n" +
		"wireless.3.ssid=a\nwireless.3.parent=wifi1\nwireless.3.devname=wifi1ap0\nwireless.3.id=id-open\n"
	vap := []Radio{{SSID: "a", Mode: "Master"}}
	s := &Snapshot{Radios: []Radio{{Band: "ng", VAPs: vap}, {Band: "na", VAPs: vap}, {Band: "na", VAPs: vap}}}
	for i := range 1000 {
		info := InfoFromCfg(cfg)
		if d := info.DevName["a|wifi0"]; d != "wifi0ap1" {
			t.Fatalf("run %d: devname %q", i, d)
		}
		var ids []any
		for _, v := range s.Fields(nil, info, nil)["vap_table"].([]map[string]any) {
			ids = append(ids, v["id"])
		}
		// the third radio has no WLAN from the controller: The id of the SSID
		if len(ids) != 3 || ids[0] != "id-password" || ids[1] != "id-open" || ids[2] != "id-password" {
			t.Fatalf("run %d: ids %v", i, ids)
		}
	}
}

// Without an id in the config the field is left out, not sent empty. The id of
// another WLAN with the same SSID is not sent in its place.
func TestWLANIDMissing(t *testing.T) {
	info := InfoFromCfg("wireless.1.ssid=a\nwireless.1.parent=wifi0\nwireless.2.ssid=a\nwireless.2.parent=wifi1\nwireless.2.id=id-2\n")
	s := &Snapshot{Radios: []Radio{{Band: "ng", VAPs: []Radio{{SSID: "a", Mode: "Master"}}}}}
	if id, has := s.Fields(nil, info, nil)["vap_table"].([]map[string]any)[0]["id"]; has {
		t.Errorf("id %q", id)
	}
}
