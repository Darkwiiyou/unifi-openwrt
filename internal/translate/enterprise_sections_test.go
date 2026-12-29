// SPDX-License-Identifier: GPL-2.0-or-later

package translate

import (
	"maps"
	"strings"
	"testing"
)

// A complete Enterprise WLAN is one with supported security, whatever the AP
// can do: It goes before an open one with its SSID and radio.
func TestPreferWLANEnterprise(t *testing.T) {
	for name, tc := range map[string]struct{ cfg, want string }{
		"open":       {"", "1"},
		"password":   {"aaa.0.wpa.psk=p\n", "0"}, // equal rank, lower index
		"incomplete": {"aaa.1.radius.auth.1.secret=\n", "0"},
		"VLANs":      {"aaa.1.dynamic_vlan=2\n", "1"},
	} {
		c := ParseCfg(enterpriseCfg + "wireless.0.ssid=home\nwireless.0.parent=wifi0\n" + tc.cfg)
		if got := winner(c, "home", "wifi0"); got != tc.want {
			t.Errorf("%s: wireless.%s, want wireless.%s", name, got, tc.want)
		}
	}
}

// An Enterprise WLAN with two sections uses the one that is on, also when the
// capabilities could not be read, and the other one is marked.
func TestEnterpriseSectionChoice(t *testing.T) {
	c, u := liveEnterprise()
	const live, dup = "wireless.unifi_radio0_1", "wireless.ap0"
	for k, v := range maps.Clone(u) {
		if o, ok := strings.CutPrefix(k, dup); ok {
			u[live+o] = v
		}
	}
	u[dup+".encryption"], u[dup+".key"] = "psk2", "password-old"
	for name, f := range map[string]Features{"known": knownFeatures, "unknown": {EnterpriseUnknown: true}} {
		after := maps.Clone(u)
		r := Plan(c, u, f)
		applyOps(t, after, r.Ops)
		if after[live+".disabled"] == "1" || after[live+".auth_server"] != "192.0.2.1" || after[dup+".disabled"] != "1" || after[dup+"."+duplicateOpt] != "1" {
			t.Errorf("%s: %v", name, r.Ops)
		}
		for _, op := range r.Ops {
			if strings.HasPrefix(op.Key, live+".") {
				t.Errorf("%s: changed %s", name, op.Key)
			}
		}
		if ops := Plan(c, after, f).Ops; len(ops) != 0 {
			t.Errorf("%s: a second plan changes %v", name, ops)
		}
	}
}

// The number of a new Enterprise WLAN is in the name of another WLAN's
// section: Local RADIUS options count in the section it gets, not in that one.
func TestEnterpriseNewSection(t *testing.T) {
	c := ParseCfg(enterpriseCfg + "wireless.2.ssid=other\nwireless.2.parent=wifi0\naaa.2.wpa.psk=password-two\n")
	u := testUCI()
	const other = "wireless.unifi_radio0_1"
	u[other], u[other+".mode"], u[other+".device"], u[other+".ssid"] = "wifi-iface", "ap", "radio0", "other"
	u[other+".auth_server_addr"] = "192.0.2.9"
	applyOps(t, u, Plan(c, u, knownFeatures).Ops)
	if s := other + "x2"; u[s+".ssid"] != "home" || u[s+".encryption"] != "wpa3" || u[s+".disabled"] == "1" || u[s+".auth_server"] != "192.0.2.1" {
		t.Errorf("not in a section of its own: %v", u)
	}
	if u[other+".ssid"] != "other" || u[other+".auth_secret"] != "" {
		t.Errorf("the other WLAN's section changed: %v", u)
	}
	if ops := Plan(c, u, knownFeatures).Ops; len(ops) != 0 {
		t.Errorf("a second plan changes %v", ops)
	}
}
