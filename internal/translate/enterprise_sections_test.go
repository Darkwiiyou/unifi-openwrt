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

// Plan goes by that rank, wherever the two are in the config. An incomplete
// Enterprise WLAN never goes before another. A complete one and one with a
// password have the same rank, so the lower index counts. That a failed read
// left the capabilities unknown changes nothing: The choice would flip with it.
func TestEnterpriseRankInPlan(t *testing.T) {
	const password = "aaa.0.wpa.psk=password-two\n"
	unknown := Features{EnterpriseUnknown: true}
	for name, tc := range map[string]struct {
		other, eap string
		f          Features
		want       string // the encryption on air, "" = none
		last       string // the same with the Enterprise WLAN first
	}{
		"open":                {"", "", knownFeatures, "wpa3", "wpa3"},
		"open, unknown":       {"", "", unknown, "", ""},
		"password":            {password, "", knownFeatures, "psk2+ccmp", "wpa3"}, // equal rank, lower index
		"password, unknown":   {password, "", unknown, "psk2+ccmp", ""},
		"password, no server": {password, "aaa.1.radius.auth.1.ip=\n", knownFeatures, "psk2+ccmp", "psk2+ccmp"},
		"password, no secret": {password, "aaa.1.radius.auth.1.secret=\n", unknown, "psk2+ccmp", "psk2+ccmp"},
		"open, no server":     {"", "aaa.1.radius.auth.1.ip=\n", knownFeatures, "none", "none"},
	} {
		first := ParseCfg(enterpriseCfg + "wireless.0.ssid=home\nwireless.0.parent=wifi0\n" + tc.other + tc.eap)
		second := Cfg{}
		for k, v := range first { // the other WLAN gets the higher index
			k = strings.Replace(strings.Replace(k, "wireless.0.", "wireless.2.", 1), "aaa.0.", "aaa.2.", 1)
			second[k] = v
		}
		for c, want := range map[*Cfg]string{&first: tc.want, &second: tc.last} {
			u := testUCI()
			applyOps(t, u, Plan(*c, u, tc.f).Ops)
			got := ""
			for k, v := range u {
				if v == "wifi-iface" && u[k+".disabled"] != "1" {
					got += u[k+".encryption"]
				}
			}
			if got != want {
				t.Errorf("%s, other WLAN first %t: %q on air, want %q", name, c == &first, got, want)
			}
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
