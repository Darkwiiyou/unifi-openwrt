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

// checkAir compares every AP interface of u with the WLANs the controller
// wants, both ways. Of WLANs with one SSID and radio the best one counts.
func checkAir(u UCI, ws []testWLAN) error {
	type id struct{ ssid, dev string }
	want := map[id]testWLAN{}
	for _, w := range ws {
		k := id{w.ssid, fmt.Sprintf("radio%d", w.radio)}
		if old, dup := want[k]; !dup || better(w, old) {
			want[k] = w
		}
	}
	for k, w := range want {
		if w.disabled || w.sec == "eap" {
			delete(want, k)
		}
	}
	seen := map[id]bool{}
	for s, v := range u {
		if v != "wifi-iface" || u[s+".disabled"] == "1" {
			continue
		}
		k := id{u[s+".ssid"], u[s+".device"]}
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
	if len(seen) != len(want) {
		return fmt.Errorf("%d of %d WLANs on air", len(seen), len(want))
	}
	return nil
}

var testFeatures = Features{K: true, V: true, R: true, APVLAN: map[string]bool{"wifi0": true, "wifi1": true}}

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
			map[string]string{"wireless.unifi_radio0_1": "a", s2: "b", "wireless.unifi_radio0_3": "c", "wireless.unifi_radio0_4": "guest", "wireless.unifi_radio0_4x2": "d"}},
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
		if got := WLANIndex(c)["a|wifi0"]; got != tc.want {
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
	if got := WLANIndex(c)["a|wifi0"]; got != "2" {
		t.Errorf("WLANIndex: wireless.%s, want wireless.2", got)
	}
	u := testUCI()
	applyOps(t, u, Plan(c, u, testFeatures).Ops)
	const s = "wireless.unifi_radio0_2"
	if u[s+".ssid"] != "a" || u[s+".key"] != "password-two" || u[s+".network"] != "lan" || u[s+".disabled"] == "1" {
		t.Errorf("Plan: the WPA2 WLAN is not on air: %v", u)
	}
}

// The user's own section with the SSID of a managed WLAN stays as it is, and
// the plan says so.
func TestOwnSectionWithManagedSSID(t *testing.T) {
	u := testUCI()
	for _, s := range []string{"wireless.ap0", "wireless.ap1"} {
		u[s], u[s+".mode"], u[s+".device"], u[s+".ssid"], u[s+".encryption"] = "wifi-iface", "ap", "radio0", "a", "none"
	}
	c := testCfg([]testWLAN{{ssid: "a", sec: "wpa2", key: "password-one"}})
	noted := func(r Result) bool {
		return strings.Contains(strings.Join(r.Notes, "\n"), `ap1 ("a") has the SSID of a managed WLAN`)
	}
	r := Plan(c, u, testFeatures)
	for _, op := range r.Ops {
		if strings.HasPrefix(op.Key, "wireless.ap1") {
			t.Errorf("changes the user's section: %s", op)
		}
	}
	if !noted(r) || strings.Contains(strings.Join(r.Notes, "\n"), `ap0 ("a") has the SSID`) {
		t.Errorf("notes: %q", r.Notes)
	}
	u["wireless.ap1.disabled"] = "1"
	if r := Plan(c, u, testFeatures); noted(r) {
		t.Errorf("note about a section that is off: %q", r.Notes)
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
			u["wireless.ap0"], u["wireless.ap0.mode"], u["wireless.ap0.device"] = "wifi-iface", "ap", "radio0"
			u["wireless.ap0.ssid"], u["wireless.ap0.encryption"], u["wireless.ap0.key"] = "a", "psk2", "password-old"
		}
		ws := []testWLAN{randomWLAN(r, radios)}
		var log []string
		for range 6 {
			ws = randomEdit(r, ws, radios)
			log = append(log, fmt.Sprintf("%+v", ws))
			if err := step(t, u, ws); err != nil {
				t.Fatalf("seed %d: %v\n%s", seed, err, strings.Join(log, "\n"))
			}
		}
	}
}
