// SPDX-License-Identifier: GPL-2.0-or-later

package translate

import (
	"slices"
	"strconv"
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

// One SSID twice on a radio: The WLAN that Plan sets up counts, guest or not.
func TestVAPsTwice(t *testing.T) {
	seen := map[bool]int{}
	for i := range 64 {
		a := testWLAN{ssid: "a", sec: "open", disabled: i&1 != 0, isolate: i&2 != 0}
		b := testWLAN{ssid: "a", sec: "open", disabled: i&4 != 0, isolate: !a.isolate}
		if i&8 != 0 {
			a.sec, a.key = "wpa2", "password-one"
		}
		if i&16 != 0 {
			b.sec, b.key = "wpa3", "password-two"
		}
		a.scheduled, b.scheduled = i&32 != 0, i&32 == 0
		c, u := testCfg([]testWLAN{a, b}), testUCI()
		for n, w := range map[string]testWLAN{"1": a, "2": b} { // isolated: a guest WLAN
			c["aaa."+n+".is_guest"] = strconv.FormatBool(w.isolate)
		}
		r := Plan(c, u, testFeatures)
		applyOps(t, u, r.Ops)
		var isolate string
		for k, v := range u {
			if strings.HasSuffix(k, ".isolate") {
				isolate = v
			}
		}
		got := VAPs(c, map[string]string{"wifi0": "radio0"})
		if len(got) != 1 || got[0].Guest != (isolate == "1") || got[0].Scheduled != (len(r.Schedules) == 1) {
			t.Errorf("%+v, %+v: got %+v, isolate %q, schedules %v", a, b, got, isolate, r.Schedules)
			continue
		}
		seen[got[0].Guest]++
	}
	if seen[true] == 0 || seen[false] == 0 {
		t.Errorf("not both kinds: %v", seen)
	}
}
