// SPDX-License-Identifier: GPL-2.0-or-later

package translate

import (
	"fmt"
	"math/rand"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// applyOps is a small `uci batch`: It changes u as the AP would and leaves
// it in the form ParseUCI gives.
func applyOps(t *testing.T, u UCI, ops []Op) {
	t.Helper()
	for _, op := range ops {
		if p := strings.Split(op.Key, "."); len(p) == 3 && !op.Del && u[p[0]+"."+p[1]] == "" {
			t.Fatalf("option set in a section that does not exist: %s", op)
		}
		switch {
		case op.Del:
			delete(u, op.Key)
			if strings.Count(op.Key, ".") == 1 {
				for k := range u {
					if strings.HasPrefix(k, op.Key+".") {
						delete(u, k)
					}
				}
			}
		case len(op.List) > 1:
			u[op.Key] = strings.Join(quoteEach(op.List), " ")
		case op.List != nil:
			delete(u, op.Key)
			if len(op.List) == 1 {
				u[op.Key] = op.List[0]
			}
		default:
			u[op.Key] = op.Value
		}
	}
}

// testWLAN is one WLAN of a generated controller config.
type testWLAN struct {
	ssid, sec, key, vlan, mac string // sec: open, wpa2, wpa3, mixed, ppsk, eap
	radio                     int
	isolate, hidden, disabled bool
	scheduled                 bool
}

func (w testWLAN) encryption() string {
	return map[string]string{"open": "none", "wpa2": "psk2+ccmp", "ppsk": "psk2+ccmp", "wpa3": "sae", "mixed": "sae-mixed"}[w.sec]
}

// testCfg numbers the WLANs from 1 in the given order, as the controller does.
func testCfg(ws []testWLAN) Cfg {
	c := Cfg{
		"radio.1.phyname": "wifi0", "radio.1.ieee_mode": "11nght20", "radio.1.channel": "6",
		"radio.2.phyname": "wifi1", "radio.2.ieee_mode": "11naht80", "radio.2.channel": "36",
		"macacl.status": "enabled",
	}
	onOff := map[bool]string{true: "enabled", false: "disabled"}
	ports := map[string]int{}
	for i, w := range ws {
		n := strconv.Itoa(i + 1)
		p, a, dev := "wireless."+n+".", "aaa."+n+".", "vap"+n
		c[p+"ssid"], c[a+"ssid"] = w.ssid, w.ssid
		c[p+"parent"], c[p+"devname"], c[a+"devname"] = fmt.Sprintf("wifi%d", w.radio), dev, dev
		c[p+"status"] = onOff[!w.disabled]
		c[p+"l2_isolation"] = onOff[w.isolate]
		c[p+"hide_ssid"] = strconv.FormatBool(w.hidden)
		if w.scheduled {
			c[p+"schedule_enabled"], c[p+"schedule_mon.0"] = "enabled", "0800-1200"
		}
		if w.sec != "open" {
			c[a+"wpa"], c[a+"wpa.psk"] = "2", w.key
			c[a+"wpa.key.1.mgmt"] = map[string]string{"wpa2": "WPA-PSK", "ppsk": "WPA-PSK", "wpa3": "SAE", "mixed": "SAE", "eap": "WPA-EAP"}[w.sec]
		}
		switch w.sec {
		case "mixed":
			c[a+"wpa3.transition"] = "enabled"
		case "ppsk":
			delete(c, a+"wpa.psk")
			c[a+"dynamic_vlan"], c[a+"wpa.psk_file.status"] = "1", "enabled"
			c[a+"wpa.psk_file.1.psk"], c[a+"wpa.psk_file.1.vlanid"] = w.key, "99"
		}
		if w.mac != "" {
			m := "macacl." + n + "."
			c[m+"devname"], c[m+"status"], c[m+"acl.status"], c[m+"acl.policy"] = dev, "enabled", "enabled", "allow"
			c[m+"acl.1.mac"] = w.mac
		}
		if w.vlan != "" {
			ports[w.vlan]++
			c["bridge."+w.vlan+".devname"] = "br0." + w.vlan
			c[fmt.Sprintf("bridge.%s.port.%d.devname", w.vlan, ports[w.vlan])] = dev
		}
	}
	return c
}

// testUCI is an AP with two radios and no WLANs.
func testUCI() UCI {
	return UCI{
		"wireless.radio0": "wifi-device", "wireless.radio0.band": "2g",
		"wireless.radio1": "wifi-device", "wireless.radio1.band": "5g",
		"network.lan": "interface", "network.lan.device": "br-lan",
		"network.br": "device", "network.br.name": "br-lan", "network.br.ports": "eth0",
	}
}

// better: whether w, the later one, goes before old on the same SSID and radio.
func better(w, old testWLAN) bool {
	if w.disabled != old.disabled {
		return old.disabled
	}
	if eap := old.sec == "eap"; eap != (w.sec == "eap") {
		return eap
	}
	return old.sec == "open" && w.sec != "open" && w.sec != "eap"
}

type wlanID struct{ ssid, dev string }

// wantedWLANs: the WLANs Plan sets up, on air or not.
func wantedWLANs(ws []testWLAN) map[wlanID]testWLAN {
	want := map[wlanID]testWLAN{}
	for _, w := range ws {
		k := wlanID{w.ssid, fmt.Sprintf("radio%d", w.radio)}
		if old, dup := want[k]; !dup || better(w, old) {
			want[k] = w
		}
	}
	for k, w := range want {
		if w.sec == "eap" {
			delete(want, k)
		}
	}
	return want
}

// staleStarts: The daemon installs the schedules before it applies the plan,
// and the schedule script then switches on each section that is in its window.
// These are the WLANs that would come up with other security than wanted, all
// windows being open.
func staleStarts(u UCI, ss []Schedule, ws []testWLAN) map[wlanID]string {
	out := map[wlanID]string{}
	want := wantedWLANs(ws)
	for _, x := range ss {
		s := "wireless." + x.Section
		if u[s+".disabled"] != "1" {
			continue
		}
		k := wlanID{u[s+".ssid"], u[s+".device"]}
		w, ok := want[k]
		key := u[s+".key"]
		if w.sec == "ppsk" {
			key = u["wireless.uowppsk_"+x.Section+"_s1.key"]
		}
		if !ok || u[s+".encryption"] != w.encryption() || w.sec != "open" && key != w.key {
			out[k] = x.Section
		}
	}
	return out
}

// checkAir compares every AP interface of u with the WLANs the controller
// wants, both ways. Of WLANs with one SSID and radio the best one counts.
func checkAir(u UCI, ws []testWLAN) error {
	want := wantedWLANs(ws)
	for k, w := range want {
		if w.disabled {
			delete(want, k)
		}
	}
	seen := map[wlanID]bool{}
	for s, v := range u {
		if v != "wifi-iface" || u[s+".disabled"] == "1" {
			continue
		}
		k := wlanID{u[s+".ssid"], u[s+".device"]}
		w, ok := want[k]
		if !ok {
			return fmt.Errorf("%s: %v is on air and not wanted", s, k)
		}
		if seen[k] {
			return fmt.Errorf("%s: %v is on air twice", s, k)
		}
		seen[k] = true
		network := "lan"
		if w.vlan != "" {
			network = "uow" + w.vlan
		}
		opts := map[string]string{"encryption": w.encryption(), "network": network, "maclist": w.mac}
		station := u["wireless.uowppsk_"+strings.TrimPrefix(s, "wireless.")+"_s1.key"]
		switch w.sec {
		case "ppsk":
			opts["key"] = ""
			if station != w.key {
				return fmt.Errorf("%s: %v has the private key %q, want %q", s, k, station, w.key)
			}
		case "open":
		default:
			opts["key"] = w.key
		}
		if w.sec != "ppsk" && station != "" {
			return fmt.Errorf("%s: %v has a private key", s, k)
		}
		for o, x := range opts {
			if u[s+"."+o] != x {
				return fmt.Errorf("%s: %v has %s %q, want %q", s, k, o, u[s+"."+o], x)
			}
		}
		for o, x := range map[string]bool{"isolate": w.isolate, "hidden": w.hidden, "macfilter": w.mac != ""} {
			if v := u[s+"."+o]; (v != "" && v != "0") != x {
				return fmt.Errorf("%s: %v has %s %q, want %v", s, k, o, v, x)
			}
		}
	}
	for k, w := range want {
		if w.scheduled && !seen[k] { // the schedule may have it off
			delete(want, k)
		}
	}
	if len(seen) != len(want) {
		return fmt.Errorf("%d of %d WLANs on air", len(seen), len(want))
	}
	return nil
}

var testFeatures = Features{K: true, V: true, R: true, APVLAN: map[string]bool{"wifi0": true, "wifi1": true},
	Phys: map[string]string{"wifi0": "2g", "wifi1": "5g"}, Sections: map[string]string{"wifi0": "radio0", "wifi1": "radio1"}}

// step plans and applies ws, checks the result, and checks that a second
// plan has nothing left to do.
func step(t *testing.T, u UCI, ws []testWLAN) error {
	t.Helper()
	c := testCfg(ws)
	applyOps(t, u, Plan(c, u, testFeatures).Ops)
	if err := checkAir(u, ws); err != nil {
		return err
	}
	if r := Plan(c, u, testFeatures); len(r.Ops) > 0 {
		return fmt.Errorf("second plan: %v", r.Ops)
	}
	for s, v := range u {
		if v == "wifi-iface" && ownSection(strings.TrimPrefix(s, "wireless."), u[s+".device"]) && !slices.ContainsFunc(ws, func(w testWLAN) bool {
			return w.ssid == u[s+".ssid"] && fmt.Sprintf("radio%d", w.radio) == u[s+".device"]
		}) {
			return fmt.Errorf("%s is left of the deleted WLAN %q", s, u[s+".ssid"])
		}
	}
	return nil
}

// A deleted WLAN moves the later ones down one index, so a new WLAN gets the
// index in the name of a section that another WLAN still has.
func TestSectionOfAnotherWLAN(t *testing.T) {
	open := func(s string) testWLAN { return testWLAN{ssid: s, sec: "open"} }
	wpa := func(s string) testWLAN { return testWLAN{ssid: s, sec: "wpa2", key: "password-of-" + s} }
	guest := testWLAN{ssid: "guest", sec: "wpa2", key: "password-of-guest", vlan: "77", isolate: true, hidden: true, mac: "02:00:00:00:00:01"}
	const s2, s2x = "wireless.unifi_radio0_2", "wireless.unifi_radio0_2x2"
	for name, tc := range map[string]struct {
		steps [][]testWLAN
		want  map[string]string // section -> SSID at the end
	}{
		"password after open": {[][]testWLAN{{wpa("a"), wpa("b")}, {wpa("b")}, {open("b"), wpa("c")}},
			map[string]string{s2: "b", s2x: "c"}},
		"open after password": {[][]testWLAN{{wpa("a"), wpa("b")}, {wpa("b")}, {wpa("b"), open("c")}},
			map[string]string{s2: "b", s2x: "c"}},
		"plain after guest VLAN": {[][]testWLAN{{wpa("a"), guest}, {guest}, {guest, wpa("c")}},
			map[string]string{s2: "guest", s2x: "c"}},
		"guest VLAN after plain": {[][]testWLAN{{wpa("a"), wpa("b")}, {wpa("b")}, {wpa("b"), guest}},
			map[string]string{s2: "b", s2x: "guest"}},
		"three shift at once": {[][]testWLAN{{wpa("a"), wpa("b"), open("c"), guest}, {open("b"), wpa("c"), guest, wpa("d")}},
			map[string]string{"wireless.unifi_radio0_1": "", s2: "b", "wireless.unifi_radio0_3": "c", "wireless.unifi_radio0_4": "guest", "wireless.unifi_radio0_4x2": "d"}},
		"rename in the extra section": {[][]testWLAN{{wpa("a"), wpa("b")}, {wpa("b"), wpa("c")}, {wpa("b"), open("d")}},
			map[string]string{s2: "b", s2x: "d"}},
		"extra section held too": {[][]testWLAN{{wpa("a"), wpa("b")}, {wpa("b"), wpa("c")}, {wpa("b"), open("d"), wpa("c")}},
			map[string]string{s2: "b", s2x: "c", "wireless.unifi_radio0_2x3": "d"}},
	} {
		t.Run(name, func(t *testing.T) {
			u := testUCI()
			for i, ws := range tc.steps {
				if err := step(t, u, ws); err != nil {
					t.Fatalf("step %d: %v", i+1, err)
				}
			}
			for s, ssid := range tc.want {
				if u[s+".ssid"] != ssid {
					t.Errorf("%s has SSID %q, want %q", s, u[s+".ssid"], ssid)
				}
			}
		})
	}
}

// The sequence as first reproduced, with Personal WLANs: "b" lives in
// unifi_radio0_2 (it was index 2, now index 1). One config makes b open and
// adds the password WLAN "c" at index 2.
func TestSectionReuseOpen(t *testing.T) {
	base := ParseCfg(cfg)
	c := Cfg{}
	for k, v := range base {
		if strings.HasPrefix(k, "wireless.") || strings.HasPrefix(k, "aaa.") {
			continue
		}
		c[k] = v
	}
	radioDev := base["wireless.1.parent"]
	dev := base["wireless.1.devname"]
	set := func(n, ssid string, psk string) {
		c["wireless."+n+".status"] = "enabled"
		c["wireless."+n+".ssid"] = ssid
		c["wireless."+n+".parent"] = radioDev
		c["wireless."+n+".devname"] = dev + n
		c["wireless."+n+".mode"] = "master"
		c["aaa."+n+".status"] = "enabled"
		c["aaa."+n+".ssid"] = ssid
		if psk != "" {
			c["aaa."+n+".wpa"] = "2"
			c["aaa."+n+".wpa.key.1.mgmt"] = "WPA-PSK"
			c["aaa."+n+".wpa.1.pairwise"] = "CCMP"
			c["aaa."+n+".wpa.psk"] = psk
		}
	}
	set("1", "b", "")
	set("2", "c", "password-of-c")
	u := UCI{}
	for k, v := range ParseUCI(cur) {
		if strings.HasPrefix(k, "wireless.ap0") {
			continue
		}
		u[k] = v
	}
	sec := "wireless.unifi_radio0_2"
	u[sec] = "wifi-iface"
	u[sec+".mode"] = "ap"
	u[sec+".device"] = "radio0"
	u[sec+".ssid"] = "b"
	u[sec+".encryption"] = "psk2+ccmp"
	u[sec+".key"] = "password-of-b"
	u[sec+".network"] = "lan"
	u[sec+".disabled"] = "0"
	r := Plan(c, u, Features{})
	for _, op := range r.Ops {
		if strings.Contains(op.Key, "unifi_radio0") {
			t.Log(op.String())
		}
	}
	for _, n := range r.Notes {
		t.Log("note:", n)
	}
	applyOps(t, u, r.Ops)
	var keys []string
	for k := range u {
		if strings.Contains(k, "unifi_radio0") && (strings.HasSuffix(k, ".ssid") || strings.HasSuffix(k, ".encryption") || strings.HasSuffix(k, ".disabled") || strings.HasSuffix(k, ".key")) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := u[k]
		if strings.HasSuffix(k, ".key") {
			v = "<set>"
		}
		t.Logf("after: %s=%s", k, v)
	}
	for _, k := range keys {
		if strings.HasSuffix(k, ".ssid") && u[k] == "c" {
			s := strings.TrimSuffix(k, ".ssid")
			if u[s+".encryption"] == "none" && u[s+".disabled"] != "1" {
				t.Errorf("password WLAN c is on air open in %s", s)
			}
		}
	}
	r2 := Plan(c, u, Features{})
	for _, op := range r2.Ops {
		if strings.Contains(op.Key, "unifi_radio0") {
			t.Errorf("second plan: %s", op)
		}
	}
}

// Two WLANs with one SSID on one radio: One is used, with nothing of the
// other, and which one does not change when the controller renumbers them.
func TestSameSSIDTwice(t *testing.T) {
	a := testWLAN{ssid: "a", sec: "wpa2", key: "password-one", vlan: "77"}
	b := testWLAN{ssid: "a", sec: "open"}
	eap := testWLAN{ssid: "a", sec: "eap"}
	off := a
	off.disabled = true
	for i, ws := range [][]testWLAN{{a, b}, {off, a}, {off, b}, {off, off}, {eap, a}, {eap, b}, {off, eap}} {
		u := testUCI()
		if err := step(t, u, ws); err != nil {
			t.Errorf("case %d: %v", i, err)
		}
		if r := Plan(testCfg([]testWLAN{ws[1], ws[0]}), u, testFeatures); len(r.Ops) > 0 {
			t.Errorf("case %d: renumbering gives %v", i, r.Ops)
		}
		notes := strings.Join(Plan(testCfg(ws), testUCI(), testFeatures).Notes, "\n")
		if !strings.Contains(notes, "same SSID and radio") {
			t.Errorf("case %d: no note: %s", i, notes)
		}
	}
	// Version 0.5.2 made a section for each of the two: The one that is no
	// longer used must not stay on air.
	u := testUCI()
	for _, s := range []string{"wireless.unifi_radio0_1", "wireless.unifi_radio0_2"} {
		u[s], u[s+".mode"], u[s+".device"], u[s+".ssid"], u[s+".encryption"] = "wifi-iface", "ap", "radio0", "a", "none"
	}
	if err := step(t, u, []testWLAN{a, b}); err != nil {
		t.Error(err)
	}
}

func winner(c Cfg, ssid, radio string) string {
	for n, k := range Winners(c) {
		if k == (WLANKey{ssid, radio}) {
			return n
		}
	}
	return ""
}

// Every step of the order, with the better WLAN at the higher index. The last
// two have equal rank, so the lower index stays.
func TestPreferWLAN(t *testing.T) {
	for name, tc := range map[string]struct{ first, second, want string }{
		"wireless status": {"wireless.1.status=disabled\naaa.1.wpa.psk=p", "", "2"},
		"aaa status":      {"aaa.1.status=disabled\naaa.1.wpa.psk=p", "", "2"},
		"WPA-EAP":         {"aaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=WPA-EAP", "", "2"},
		"bad PPSK":        {"aaa.1.wpa.psk=p\naaa.1.wpa.psk_file.status=enabled", "", "2"},
		"password":        {"", "aaa.2.wpa.psk=p", "2"},
		"mesh":            {"wireless.1.vwire=enabled\naaa.1.wpa.psk=p", "wireless.2.status=disabled", "2"},
		"index":           {"aaa.1.wpa.psk=p", "aaa.2.wpa.psk=q", "1"},
		"both disabled":   {"aaa.1.status=disabled", "wireless.2.status=disabled", "1"},
	} {
		c := ParseCfg("wireless.1.ssid=a\nwireless.1.parent=wifi0\nwireless.2.ssid=a\nwireless.2.parent=wifi0\n" + tc.first + "\n" + tc.second)
		if got := winner(c, "a", "wifi0"); got != tc.want {
			t.Errorf("%s: wireless.%s, want wireless.%s", name, got, tc.want)
		}
		if a, b := preferWLAN(c, nil, "1", "2"), preferWLAN(c, nil, "2", "1"); a != tc.want || b != tc.want {
			t.Errorf("%s: depends on the order asked: %s, %s", name, a, b)
		}
	}
}

// A private key without a VLAN is not supported on a WLAN that has one, so
// the WPA2 WLAN goes first although its index is higher.
func TestPreferWLANUntaggedPPSKOnVLAN(t *testing.T) {
	c := testCfg([]testWLAN{
		{ssid: "a", sec: "ppsk", key: "password-one", vlan: "77"},
		{ssid: "a", sec: "wpa2", key: "password-two"},
	})
	delete(c, "aaa.1.wpa.psk_file.1.vlanid")
	if got := winner(c, "a", "wifi0"); got != "2" {
		t.Errorf("Winners: wireless.%s, want wireless.2", got)
	}
	u := testUCI()
	applyOps(t, u, Plan(c, u, testFeatures).Ops)
	const s = "wireless.unifi_radio0_2"
	if u[s+".ssid"] != "a" || u[s+".key"] != "password-two" || u[s+".network"] != "lan" || u[s+".disabled"] == "1" {
		t.Errorf("Plan: the WPA2 WLAN is not on air: %v", u)
	}
}

// An SSID may stand in aaa.N only. Everything that reads one must see it.
func TestSSIDFromAAA(t *testing.T) {
	c := testCfg([]testWLAN{{ssid: "a", sec: "open"}, {ssid: "a", sec: "wpa2", key: "password-two"}})
	delete(c, "wireless.2.ssid")
	c["wireless.2.btm_disassoc.status"], c["wireless.2.btm_disassoc.threshold"] = "enabled", "-70"
	c["stamgr.1.radio"], c["stamgr.1.loadbalance.status"], c["stamgr.1.loadbalance.maxsta"] = "ng", "true", "20"
	if got := winner(c, "a", "wifi0"); got != "2" {
		t.Errorf("Winners: wireless.%s, want wireless.2", got)
	}
	if got := RoamAssist(c)["a|wifi0"]; got != -70 {
		t.Errorf("roaming threshold %d, want -70", got)
	}
	delete(c, "wireless.1.ssid")
	u := testUCI()
	u["wireless.ap0"], u["wireless.ap0.mode"], u["wireless.ap0.device"], u["wireless.ap0.ssid"] = "wifi-iface", "ap", "radio0", "a"
	applyOps(t, u, Plan(c, u, testFeatures).Ops)
	if u["wireless.ap0.key"] != "password-two" || u["wireless.ap0.maxassoc"] != "20" {
		t.Errorf("Plan: %v", u)
	}
}

// Two sections with the SSID and radio of one WLAN, for every mix of on and
// off, with a name before and one after "unifi_" for the one made by hand.
func TestSectionChoice(t *testing.T) {
	const unifi = "wireless.unifi_radio0_1"
	wpa := testWLAN{ssid: "a", sec: "wpa2", key: "password-one"}
	off, eap := wpa, wpa
	off.disabled, eap.sec = true, "eap"
	for _, name := range []string{"wireless.ap0", "wireless.zlocal"} {
		// state: "1" on, "0" off, "" no section (own, then unifi_). want: the
		// same after the plan. managed: The section with the current settings.
		for i, tc := range []struct {
			wlan            testWLAN
			own, unifi      string
			wantOwn, wantUn string
			managed         string // "own", "unifi", "any": One of the two
		}{
			{wpa, "1", "", "1", "", "own"},     // a
			{wpa, "1", "0", "1", "0", "own"},   // b
			{wpa, "0", "1", "0", "1", "unifi"}, // c
			{wpa, "1", "1", "0", "1", "unifi"}, // d
			{wpa, "0", "0", "", "", "any"},     // e
			{off, "1", "", "0", "", ""},        // a, WLAN off
			{off, "1", "0", "0", "0", ""},      // b, WLAN off
			{off, "0", "1", "0", "0", ""},      // c, WLAN off
			{off, "1", "1", "0", "0", ""},      // d, WLAN off
			{off, "0", "0", "0", "0", ""},      // e, WLAN off
			{eap, "1", "1", "0", "0", ""},      // d, WLAN left off
		} {
			u := testUCI()
			set := func(s, on, key string) {
				if on == "" {
					return
				}
				u[s], u[s+".mode"], u[s+".device"], u[s+".ssid"] = "wifi-iface", "ap", "radio0", "a"
				u[s+".encryption"], u[s+".key"], u[s+".network"], u[s+".uapsd"] = "psk2+ccmp", key, "lan", "0"
				u[s+".hostapd_bss_options"] = "wpa_key_mgmt=WPA-PSK"
				u[s+".disabled"] = map[string]string{"1": "0", "0": "1"}[on]
			}
			// The one in use has the settings of the controller, the other not.
			ownKey, unifiKey := "password-old", "password-old"
			if tc.managed == "own" {
				ownKey = wpa.key
			}
			if tc.managed == "unifi" {
				unifiKey = wpa.key
			}
			set(name, tc.own, ownKey)
			set(unifi, tc.unifi, unifiKey)
			c := testCfg([]testWLAN{tc.wlan})
			r := Plan(c, u, testFeatures)
			for _, op := range r.Ops {
				if (tc.managed == "own" || tc.managed == "unifi") && !strings.HasPrefix(op.Key, "wireless.radio") && op.Key != name+"."+duplicateOpt && op.Key != unifi+"."+duplicateOpt && !(i == 3 && op.Key == name+".disabled") {
					t.Errorf("%s, case %d: settled AP gets %s", name, i, op)
				}
			}
			if noted := strings.Contains(strings.Join(r.Notes, "\n"), strings.TrimPrefix(name, "wireless.")+` ("a") has the SSID and radio of the managed section unifi_radio0_1`); i < 5 && noted != (i == 3) {
				t.Errorf("%s, case %d: notes %q", name, i, r.Notes)
			}
			// a and b with ap0 are settled states of earlier versions
			if len(r.Ops) > 0 && name == "wireless.ap0" && i < 2 && slices.ContainsFunc(r.Ops, func(o Op) bool { return strings.HasSuffix(o.Key, duplicateOpt) }) {
				t.Errorf("%s, case %d: marks a section on a settled AP", name, i)
			}
			applyOps(t, u, r.Ops)
			on := func(s string) string {
				if u[s] == "" {
					return ""
				}
				return map[bool]string{true: "0", false: "1"}[u[s+".disabled"] == "1"]
			}
			if tc.managed == "any" {
				if err := checkAir(u, []testWLAN{tc.wlan}); err != nil {
					t.Errorf("%s, case %d: %v", name, i, err)
				}
			} else if on(name) != tc.wantOwn || on(unifi) != tc.wantUn {
				t.Errorf("%s, case %d: on air: own %q, unifi_ %q", name, i, on(name), on(unifi))
			}
			if r := Plan(c, u, testFeatures); len(r.Ops) > 0 {
				t.Errorf("%s, case %d: second plan %v", name, i, r.Ops)
			}
		}
	}
}

// "disabled" of a scheduled WLAN is the work of the schedule: It must not move
// the WLAN to another section.
func TestSectionChoiceScheduled(t *testing.T) {
	for managed, other := range map[string]string{"wireless.ap0": "wireless.unifi_radio0_1", "wireless.unifi_radio0_1": "wireless.zlocal"} {
		for _, off := range []string{"0", "1"} {
			u := testUCI()
			for _, s := range []string{managed, other} {
				u[s], u[s+".mode"], u[s+".device"], u[s+".ssid"] = "wifi-iface", "ap", "radio0", "a"
			}
			u[managed+".disabled"] = off
			c := testCfg([]testWLAN{{ssid: "a", sec: "wpa2", key: "password-one"}})
			c["wireless.1.schedule_enabled"], c["wireless.1.schedule_mon.0"] = "enabled", "0800-1200"
			if s := Plan(c, u, testFeatures).Schedules; len(s) != 1 || "wireless."+s[0].Section != managed {
				t.Errorf("%s, disabled %s: schedule on %v", managed, off, s)
			}
		}
	}
}

// Of two sections made by hand with the SSID of a WLAN one is used. The other
// is disabled, not deleted, and the plan names it.
func TestOwnSectionsWithManagedSSID(t *testing.T) {
	u := testUCI()
	for _, s := range []string{"wireless.ap0", "wireless.ap1"} {
		u[s], u[s+".mode"], u[s+".device"], u[s+".ssid"], u[s+".encryption"] = "wifi-iface", "ap", "radio0", "a", "none"
	}
	ws := []testWLAN{{ssid: "a", sec: "wpa2", key: "password-one"}}
	r := Plan(testCfg(ws), u, testFeatures)
	for _, op := range r.Ops {
		if strings.HasPrefix(op.Key, "wireless.ap1") && op.Key != "wireless.ap1."+duplicateOpt && (op.Key != "wireless.ap1.disabled" || op.Value != "1") {
			t.Errorf("changes more than disabled and the mark: %s", op)
		}
	}
	if !strings.Contains(strings.Join(r.Notes, "\n"), `ap1 ("a") has the SSID and radio of the managed section ap0`) {
		t.Errorf("notes: %q", r.Notes)
	}
	if err := step(t, u, ws); err != nil {
		t.Error(err)
	}
}

// A section that lost to another one has old settings. While the other one is
// there it must not come back, whatever the controller or the user switches.
func TestDuplicateStaysOff(t *testing.T) {
	const ap0, unifi, zlocal = "wireless.ap0", "wireless.unifi_radio0_1", "wireless.zlocal"
	wpa := testWLAN{ssid: "a", sec: "wpa2", key: "password-one"}
	off, eap, sched := wpa, wpa, wpa
	off.disabled, eap.sec, sched.scheduled = true, "eap", true
	for name, tc := range map[string]struct{ winner, loser, loserOff string }{
		"unifi_ wins over ap0":         {unifi, ap0, "0"},
		"unifi_ wins over ap0, off":    {unifi, ap0, "1"},
		"unifi_ wins over zlocal":      {unifi, zlocal, "0"},
		"zlocal wins over unifi_, off": {zlocal, unifi, "1"},
	} {
		settle := func() UCI {
			u := testUCI()
			for _, s := range []string{tc.winner, tc.loser} {
				u[s], u[s+".mode"], u[s+".device"], u[s+".ssid"], u[s+".encryption"] = "wifi-iface", "ap", "radio0", "a", "none"
			}
			u[tc.loser+".disabled"] = tc.loserOff
			if err := step(t, u, []testWLAN{wpa}); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if u[tc.winner+".disabled"] == "1" || u[tc.loser+".disabled"] != "1" {
				t.Fatalf("%s: wrong winner: %v", name, u)
			}
			return u
		}
		for what, tc2 := range map[string]struct {
			steps []testWLAN
			hand  func(UCI)
		}{
			"schedule on":              {[]testWLAN{sched, wpa}, nil},
			"off, then schedule":       {[]testWLAN{off, sched, off, wpa}, nil},
			"left off, then schedule":  {[]testWLAN{eap, sched}, nil},
			"loser switched on":        {[]testWLAN{wpa, sched}, func(u UCI) { u[tc.loser+".disabled"] = "0" }},
			"both switched by hand":    {[]testWLAN{wpa, sched}, func(u UCI) { u[tc.loser+".disabled"], u[tc.winner+".disabled"] = "0", "1" }},
			"both switched, scheduled": {[]testWLAN{sched, wpa}, func(u UCI) { u[tc.loser+".disabled"], u[tc.winner+".disabled"] = "0", "1" }},
		} {
			u := settle()
			if tc2.hand != nil {
				tc2.hand(u)
			}
			for i, w := range tc2.steps {
				ws := []testWLAN{w}
				r := Plan(testCfg(ws), u, testFeatures)
				if x := staleStarts(u, r.Schedules, ws); len(x) > 0 {
					t.Errorf("%s, %s, step %d: the schedule switches on %v", name, what, i, x)
				}
				if err := step(t, u, ws); err != nil {
					t.Errorf("%s, %s, step %d: %v", name, what, i, err)
				}
				if u[tc.loser+".disabled"] != "1" {
					t.Errorf("%s, %s, step %d: the duplicate is back", name, what, i)
				}
				if w == sched {
					u[tc.winner+".disabled"] = "1" // outside the window
					if ops := Plan(testCfg(ws), u, testFeatures).Ops; len(ops) > 0 {
						t.Errorf("%s, %s, step %d: outside the window: %v", name, what, i, ops)
					}
				}
			}
		}
		// Without the winner the duplicate is the only one: It is used again,
		// with the settings of the controller and without the mark.
		u := settle()
		applyOps(t, u, []Op{{Del: true, Key: tc.winner}})
		if err := step(t, u, []testWLAN{wpa}); err != nil {
			t.Errorf("%s, winner deleted: %v", name, err)
		}
		if _, has := u[tc.loser+"."+duplicateOpt]; has || u[tc.loser+".disabled"] == "1" {
			t.Errorf("%s, winner deleted: the other one is not used: %v", name, u)
		}
	}
}

// A new WLAN does not take the section of a duplicate either: With a schedule
// that section would come up with the SSID and the old settings it has.
func TestNewWLANBesideDuplicate(t *testing.T) {
	u := testUCI()
	for _, s := range []string{"wireless.ap0", "wireless.unifi_radio0_2"} {
		u[s], u[s+".mode"], u[s+".device"], u[s+".ssid"], u[s+".encryption"] = "wifi-iface", "ap", "radio0", "a", "none"
	}
	u["wireless.unifi_radio0_2.disabled"] = "1"
	ws := []testWLAN{{ssid: "a", sec: "wpa2", key: "password-one"}, {ssid: "b", sec: "wpa2", key: "password-two", scheduled: true}}
	if x := staleStarts(u, Plan(testCfg(ws), u, testFeatures).Schedules, ws); len(x) > 0 {
		t.Errorf("the schedule switches on %v", x)
	}
	if err := step(t, u, ws); err != nil {
		t.Error(err)
	}
	if u["wireless.unifi_radio0_2x2.ssid"] != "b" {
		t.Errorf("sections: %v", u)
	}
	// Nor an extra section that is left over from another WLAN.
	u["wireless.unifi_radio0_2x2.disabled"], ws[1].ssid = "1", "c"
	if x := staleStarts(u, Plan(testCfg(ws), u, testFeatures).Schedules, ws); len(x) > 0 {
		t.Errorf("the schedule switches on %v", x)
	}
	if err := step(t, u, ws); err != nil {
		t.Error(err)
	}
}

// A renamed or new WLAN takes the switched-off section of its own number, also
// with a schedule, and an extra section left by another WLAN when it has none.
func TestOldSectionReused(t *testing.T) {
	wpa := func(ssid string, scheduled bool) testWLAN {
		return testWLAN{ssid: ssid, sec: "wpa2", key: "password-one", scheduled: scheduled}
	}
	for name, tc := range map[string]struct {
		ws   []testWLAN
		want string
	}{
		"own number, scheduled": {[]testWLAN{wpa("new", true)}, "wireless.unifi_radio0_1"},
		"extra, no schedule":    {[]testWLAN{wpa("b", false), wpa("new", false)}, "wireless.unifi_radio0_2x2"},
	} {
		u := testUCI()
		for s, ssid := range map[string]string{"wireless.unifi_radio0_1": "old", "wireless.unifi_radio0_2": "b", "wireless.unifi_radio0_2x2": "old"} {
			u[s], u[s+".mode"], u[s+".device"], u[s+".ssid"], u[s+".disabled"] = "wifi-iface", "ap", "radio0", ssid, "1"
		}
		if err := step(t, u, tc.ws); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if u[tc.want+".ssid"] != "new" {
			t.Errorf("%s: not in %s: %v", name, tc.want, u)
		}
	}
}

// A scheduled WLAN that is renamed while it is off, and whose section number
// another WLAN holds, gets another section each time. The old one goes.
func TestScheduledRenames(t *testing.T) {
	u := testUCI()
	const base = "wireless.unifi_radio0_2"
	u[base], u[base+".mode"], u[base+".device"], u[base+".ssid"] = "wifi-iface", "ap", "radio0", "b"
	ws := []testWLAN{{ssid: "b", sec: "open"}, {sec: "wpa2", key: "password-one", scheduled: true}}
	for i, ssid := range []string{"c", "d", "e"} {
		ws[1].ssid = ssid
		s, old := base+"x2", base+"x3"
		if i == 1 {
			s, old = old, s
		}
		if err := step(t, u, ws); err != nil {
			t.Fatalf("%s: %v", ssid, err)
		}
		if u[s+".ssid"] != ssid || u[old] != "" {
			t.Errorf("%s is not in %s: %v", ssid, s, u)
		}
		u[s+".disabled"] = "1" // outside the window
	}
}

// The sections of a deleted WLAN go with everything in them, those of its
// private keys too, and nothing else is written to them. Neither a section
// that the user made nor one of a WLAN that is only off is deleted.
func TestDeletedWLAN(t *testing.T) {
	wpa := func(ssid string) testWLAN { return testWLAN{ssid: ssid, sec: "wpa2", key: "password-of-" + ssid} }
	const own = "wireless.unifi_radio0_2"
	left := func(u UCI, s string) (out []string) {
		for k := range u {
			if strings.HasPrefix(k+".", s+".") || strings.HasPrefix(k, "wireless.uowppsk_") {
				out = append(out, k)
			}
		}
		return out
	}
	gone := wpa("gone")
	ppsk, eap, vlan, off, sched := gone, gone, gone, gone, gone
	ppsk.sec, eap.sec, vlan.vlan, off.disabled, sched.scheduled = "ppsk", "eap", "77", true, true
	for name, w := range map[string]testWLAN{"password": gone, "private keys": ppsk, "VLAN": vlan, "off": off, "schedule": sched} {
		t.Run(name, func(t *testing.T) {
			u := testUCI()
			if err := step(t, u, []testWLAN{wpa("home"), w}); err != nil {
				t.Fatal(err)
			}
			u[own+".disabled"], u[own+".maxassoc"] = "1", "9"
			if r := Plan(testCfg([]testWLAN{wpa("home"), w}), u, testFeatures); slices.ContainsFunc(r.Ops, func(op Op) bool { return op.Del && op.Key == own }) {
				t.Fatal("deleted while the controller lists it")
			}
			c := testCfg([]testWLAN{wpa("home")})
			for _, op := range Plan(c, u, testFeatures).Ops {
				if strings.HasPrefix(op.Key, own+".") {
					t.Errorf("%s in a section that goes", op)
				}
				if strings.Contains(op.String(), w.key) {
					t.Errorf("secret leaked: %s", op)
				}
			}
			if err := step(t, u, []testWLAN{wpa("home")}); err != nil {
				t.Fatal(err)
			}
			if l := left(u, own); len(l) > 0 {
				t.Errorf("left behind: %v", l)
			}
			if err := step(t, u, []testWLAN{wpa("home"), w}); err != nil {
				t.Errorf("the WLAN comes back: %v", err)
			}
		})
	}

	// listed, but it cannot be set up
	u := testUCI()
	if err := step(t, u, []testWLAN{wpa("home"), gone}); err != nil {
		t.Fatal(err)
	}
	applyOps(t, u, Plan(testCfg([]testWLAN{wpa("home"), eap}), u, testFeatures).Ops)
	if u[own+".ssid"] != "gone" || u[own+".disabled"] != "1" {
		t.Errorf("unsupported security: %v", left(u, own))
	}

	// not made by the daemon
	for _, s := range []string{"wireless.ap0", "wireless.unifi_guest", "wireless.unifi_radio0_2b", "wireless.unifi_radio1_2", "wireless.@wifi-iface[0]"} {
		u := testUCI()
		u[s], u[s+".mode"], u[s+".device"], u[s+".ssid"], u[s+".key"] = "wifi-iface", "ap", "radio0", "gone", "password-old"
		if err := step(t, u, []testWLAN{wpa("home")}); err != nil {
			t.Fatal(err)
		}
		if u[s+".key"] != "password-old" || u[s+".disabled"] != "1" {
			t.Errorf("%s: %v", s, left(u, s))
		}
	}
}

// A radio is away, or the radios could not be read. The reported names are
// positions, so without radio0 the WLANs of wifi0 go to radio1. No section of a
// WLAN that is still listed is deleted, and one of a deleted WLAN goes when its
// radio is back.
func TestDeletedWLANRadioAway(t *testing.T) {
	wpa := func(ssid string, radio int) testWLAN {
		return testWLAN{ssid: ssid, sec: "wpa2", key: "password-of-" + ssid, radio: radio}
	}
	without0, unread, three := testFeatures, testFeatures, testFeatures
	without0.Phys, without0.Sections = map[string]string{"wifi0": "5g"}, map[string]string{"wifi0": "radio1"}
	unread.Phys, unread.Sections = nil, nil
	three.Phys = map[string]string{"wifi0": "2g", "wifi1": "5g", "wifi2": "5g"}
	three.Sections = map[string]string{"wifi0": "radio0", "wifi1": "radio1", "wifi2": "radio2"}
	ws := []testWLAN{wpa("O1", 0), wpa("O1", 1), wpa("O2", 0), wpa("O3", 1)}
	for name, tc := range map[string]struct {
		all, now     Features
		before, ws   []testWLAN
		sec          string
		goesInTheEnd bool
	}{
		"radio0 off, listed for it":         {testFeatures, without0, ws, ws, "wireless.unifi_radio0_3", false},
		"radio0 off, listed for the other":  {testFeatures, without0, ws, ws, "wireless.unifi_radio1_4", false},
		"radio0 off, deleted meanwhile":     {testFeatures, without0, ws, ws[:2], "wireless.unifi_radio0_3", true},
		"two 5 GHz radios, radios not read": {three, unread, []testWLAN{wpa("home", 1), wpa("home", 2)}, []testWLAN{wpa("home", 1), wpa("home", 2)}, "wireless.unifi_radio2_2", false},
	} {
		t.Run(name, func(t *testing.T) {
			u := testUCI()
			u["wireless.radio2"], u["wireless.radio2.band"] = "wifi-device", "5g"
			plan := func(ws []testWLAN, f Features) {
				c := testCfg(ws)
				c["radio.3.phyname"], c["radio.3.ieee_mode"], c["radio.3.channel"] = "wifi2", "11naht80", "149"
				applyOps(t, u, Plan(c, u, f).Ops)
			}
			plan(tc.before, tc.all)
			key := u[tc.sec+".key"]
			if key == "" {
				t.Fatalf("no %s: %v", tc.sec, u)
			}
			u[tc.sec+".local"] = "kept"
			plan(tc.ws, tc.now)
			if u[tc.sec+".key"] != key || u[tc.sec+".local"] != "kept" || u[tc.sec+".disabled"] != "1" {
				t.Errorf("while the radio is not reported: %v", u)
			}
			plan(tc.ws, tc.all)
			if tc.goesInTheEnd {
				if u[tc.sec] != "" {
					t.Error("still there when the radio is back")
				}
			} else if u[tc.sec+".local"] != "kept" || u[tc.sec+".disabled"] == "1" {
				t.Errorf("when the radio is back: %v", u)
			}
		})
	}
}

// Deleting a section gives those without a name behind it other numbers.
func TestDeletedAfterUnnamed(t *testing.T) {
	u := testUCI()
	for s, ssid := range map[string]string{"unifi_radio0_1": "gone", "@wifi-iface[1]": "home"} {
		s = "wireless." + s
		u[s], u[s+".mode"], u[s+".device"], u[s+".ssid"] = "wifi-iface", "ap", "radio0", ssid
	}
	deleted := false
	for _, op := range Plan(testCfg([]testWLAN{{ssid: "home", sec: "open", isolate: true}}), u, testFeatures).Ops {
		deleted = deleted || op.Del && op.Key == "wireless.unifi_radio0_1"
		if deleted && strings.Contains(op.Key, "@wifi-iface[") {
			t.Errorf("%s after the deletion", op)
		}
	}
	if !deleted {
		t.Error("not deleted")
	}
}

// For a WLAN that is off, in either status or for its security, the section is
// the first by name, not the one that is on.
func TestSectionChoiceOff(t *testing.T) {
	const ap0, unifi = "wireless.ap0", "wireless.unifi_radio0_1"
	for key, v := range map[string]string{"wireless.1.status": "disabled", "aaa.1.status": "disabled", "aaa.1.wpa.key.1.mgmt": "WPA-EAP"} {
		u := testUCI()
		for _, s := range []string{ap0, unifi} {
			u[s], u[s+".mode"], u[s+".device"], u[s+".ssid"], u[s+".encryption"] = "wifi-iface", "ap", "radio0", "a", "none"
		}
		u[ap0+".disabled"] = "1"
		c := testCfg([]testWLAN{{ssid: "a", sec: "wpa2", key: "password-one"}})
		c[key] = v
		applyOps(t, u, Plan(c, u, testFeatures).Ops)
		if u[ap0+"."+duplicateOpt] != "" || u[unifi+"."+duplicateOpt] == "" || u[unifi+".disabled"] != "1" || u[ap0+".disabled"] != "1" {
			t.Errorf("%s=%s: not the first by name: %v", key, v, u)
		}
		if ops := Plan(c, u, testFeatures).Ops; len(ops) > 0 {
			t.Errorf("%s=%s: second plan: %v", key, v, ops)
		}
	}
}

func TestWinnersWithoutSSID(t *testing.T) {
	c := ParseCfg("wireless.1.parent=wifi0\nwireless.2.parent=wifi0\nwireless.2.ssid=a\n")
	if got := Winners(c); len(got) != 1 || got["2"] != (WLANKey{"a", "wifi0"}) {
		t.Errorf("%v", got)
	}
}

func randomWLAN(r *rand.Rand, radios int) testWLAN {
	w := testWLAN{ssid: string(rune('a' + r.Intn(8))), radio: r.Intn(radios)}
	changeWLAN(r, &w)
	return w
}

func changeWLAN(r *rand.Rand, w *testWLAN) {
	w.sec = []string{"open", "open", "wpa2", "wpa2", "wpa3", "wpa3", "mixed", "ppsk", "eap"}[r.Intn(9)]
	w.key = fmt.Sprintf("password-%d", r.Intn(1000))
	w.vlan = []string{"", "", "77", "88"}[r.Intn(4)]
	w.mac = []string{"", "", "", "02:00:00:00:00:01"}[r.Intn(4)]
	w.isolate, w.hidden, w.disabled = r.Intn(3) == 0, r.Intn(4) == 0, r.Intn(6) == 0
	w.scheduled = r.Intn(6) == 0
}

// randomEdit makes one to three changes in the controller. SSIDs may repeat.
func randomEdit(r *rand.Rand, ws []testWLAN, radios int) []testWLAN {
	ws = slices.Clone(ws)
	for range 1 + r.Intn(3) {
		i := r.Intn(len(ws))
		switch op := r.Intn(5); {
		case op == 0 && len(ws) > 1:
			ws = slices.Delete(ws, i, i+1)
		case op <= 1 && len(ws) < 5:
			ws = append(ws, randomWLAN(r, radios))
		case op == 2:
			ws[i].ssid = string(rune('a' + r.Intn(8)))
		case op == 3:
			ws[i].disabled = !ws[i].disabled
		default:
			changeWLAN(r, &ws[i])
		}
	}
	return ws
}

// Whatever the controller sends in a row, after every plan each WLAN on air
// has its own settings. UOW_SECTION_SEQUENCES sets the number of sequences.
func TestSectionsRandom(t *testing.T) {
	sequences := 1000
	if n, err := strconv.Atoi(os.Getenv("UOW_SECTION_SEQUENCES")); err == nil {
		sequences = n
	}
	for seed := range sequences {
		r := rand.New(rand.NewSource(int64(seed)))
		radios := 1 + r.Intn(2)
		u := testUCI()
		if r.Intn(3) == 0 { // the user's own interface
			s := []string{"wireless.ap0", "wireless.zlocal"}[r.Intn(2)]
			u[s], u[s+".mode"], u[s+".device"] = "wifi-iface", "ap", "radio0"
			u[s+".ssid"], u[s+".encryption"], u[s+".key"] = "a", "psk2", "password-old"
			if s = "wireless.unifi_radio0_2"; r.Intn(2) == 0 { // a stale one beside it
				u[s], u[s+".mode"], u[s+".device"], u[s+".ssid"] = "wifi-iface", "ap", "radio0", "a"
				u[s+".encryption"], u[s+".disabled"] = "none", "1"
			}
		}
		ws := []testWLAN{randomWLAN(r, radios)}
		var log []string
		ready := map[wlanID]testWLAN{} // set up by the last plan
		for range 6 {
			ws = randomEdit(r, ws, radios)
			log = append(log, fmt.Sprintf("%+v", ws))
			if r.Intn(4) == 0 { // the user adds or changes an interface by hand
				s := "wireless." + []string{"ap1", "wifinet1", "zlocal"}[r.Intn(3)]
				u[s], u[s+".mode"], u[s+".device"] = "wifi-iface", "ap", fmt.Sprintf("radio%d", r.Intn(radios))
				u[s+".ssid"], u[s+".key"] = ws[r.Intn(len(ws))].ssid, "password-old"
				u[s+".encryption"] = []string{"none", "psk2"}[r.Intn(2)]
				u[s+".disabled"] = strconv.Itoa(r.Intn(4) / 3)
				log = append(log, fmt.Sprintf("by hand: %s %q on %s", s, u[s+".ssid"], u[s+".device"]))
				ready = nil
			}
			// A WLAN that was set up and keeps its security must not come up
			// with other security when the schedule script runs.
			want := wantedWLANs(ws)
			for k, s := range staleStarts(u, Plan(testCfg(ws), u, testFeatures).Schedules, ws) {
				if old, ok := ready[k]; ok && old.sec == want[k].sec && old.key == want[k].key {
					t.Fatalf("seed %d: the schedule switches on %s with old settings\n%s", seed, s, strings.Join(log, "\n"))
				}
			}
			ready = want
			if err := step(t, u, ws); err != nil {
				t.Fatalf("seed %d: %v\n%s", seed, err, strings.Join(log, "\n"))
			}
			// The schedule script switches its sections: Nothing to plan.
			c := testCfg(ws)
			for _, s := range Plan(c, u, testFeatures).Schedules {
				u["wireless."+s.Section+".disabled"] = strconv.Itoa(r.Intn(2))
			}
			if ops := Plan(c, u, testFeatures).Ops; len(ops) > 0 {
				t.Fatalf("seed %d: after the schedule: %v\n%s", seed, ops, strings.Join(log, "\n"))
			}
			if err := checkAir(u, ws); err != nil {
				t.Fatalf("seed %d: after the schedule: %v\n%s", seed, err, strings.Join(log, "\n"))
			}
		}
	}
}
