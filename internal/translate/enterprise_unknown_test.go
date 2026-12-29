// SPDX-License-Identifier: GPL-2.0-or-later

package translate

import (
	"fmt"
	"maps"
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

var knownFeatures = Features{RADIUS: true, EAPSHA256: true, DynamicVLAN: true, K: true, V: true, UplinkPort: "eth0",
	Sections: map[string]string{"wifi0": "radio0", "wifi1": "radio1"}, APVLAN: map[string]bool{"wifi0": true, "wifi1": true}}

// applyChanges puts the plan's changes into u, as uci would.
func applyChanges(u UCI, ops []Op) {
	for _, op := range ops {
		switch {
		case op.Del:
			for k := range u {
				if k == op.Key || strings.HasPrefix(k, op.Key+".") {
					delete(u, k)
				}
			}
		case len(op.List) > 1:
			u[op.Key] = "'" + strings.Join(op.List, "' '") + "'"
		case op.List != nil:
			u[op.Key] = op.List[0]
		default:
			u[op.Key] = op.Value
		}
	}
}

// liveEnterprise is an AP whose ap0 runs the WLAN of enterpriseCfg.
func liveEnterprise() (Cfg, UCI) {
	c, u := ParseCfg(enterpriseCfg), ParseUCI(cur)
	applyChanges(u, Plan(c, u, knownFeatures).Ops)
	return c, u
}

func TestEnterpriseUnknownSchedule(t *testing.T) {
	c, u := liveEnterprise()
	c["wireless.1.schedule_enabled"] = "enabled"
	c["wireless.1.schedule_mon.0"] = "0800-2000"
	for _, disabled := range []string{"0", "1"} { // "1": the schedule has it off now
		u["wireless.ap0.disabled"] = disabled
		want := Plan(c, u, knownFeatures).Schedules
		got := Plan(c, u, Features{EnterpriseUnknown: true})
		if len(want) != 1 || !reflect.DeepEqual(got.Schedules, want) {
			t.Errorf("disabled=%s: got %v, want %v", disabled, got.Schedules, want)
		}
		for _, op := range got.Ops {
			if strings.HasPrefix(op.Key, "wireless.ap0.") {
				t.Errorf("disabled=%s: changed %s", disabled, op.Key)
			}
		}
	}
	// Hand-made RADIUS options have no uow_radius. The WLAN is on all the same.
	hand := maps.Clone(u)
	delete(hand, "wireless.ap0.uow_radius")
	delete(hand, "wireless.ap0.disabled")
	want := Plan(c, hand, knownFeatures).Schedules
	if got := Plan(c, hand, Features{EnterpriseUnknown: true}).Schedules; len(want) != 1 || !reflect.DeepEqual(got, want) {
		t.Errorf("no uow_radius: got %v, want %v", got, want)
	}
	// A guest WLAN is unsupported and stays off. Its schedule must not turn
	// it on during a failed read.
	c["aaa.1.is_guest"] = "true"
	applyChanges(u, Plan(c, u, knownFeatures).Ops)
	r := Plan(c, u, Features{EnterpriseUnknown: true})
	if u["wireless.ap0.disabled"] != "1" || len(r.Schedules) != 0 {
		t.Errorf("disabled=%s, schedules %v for a WLAN that was left off", u["wireless.ap0.disabled"], r.Schedules)
	}
}

func TestEnterpriseUnknownRates(t *testing.T) {
	c, u := liveEnterprise()
	for k, v := range ParseCfg(`wireless.2.parent=wifi0
wireless.2.ssid=personal
wireless.2.minrate_data=12000
aaa.2.wpa=2
aaa.2.wpa.key.1.mgmt=WPA-PSK
aaa.2.wpa.psk=example-personal`) {
		c[k] = v
	}
	rates := func(f Features) UCI {
		after := maps.Clone(u)
		applyChanges(after, Plan(c, u, f).Ops)
		return radioRates(after)
	}
	want, got := rates(knownFeatures), rates(Features{EnterpriseUnknown: true})
	if !maps.Equal(got, want) || got["wireless.radio0.supported_rates"] != "" {
		t.Errorf("got %v, want %v", got, want)
	}
}

func radioRates(u UCI) UCI {
	out := UCI{}
	for k, v := range u {
		if strings.HasPrefix(k, "wireless.radio") && (strings.HasSuffix(k, "_rates") || strings.HasSuffix(k, "_rate")) {
			out[k] = v
		}
	}
	return out
}

func TestEnterpriseUnknownResult(t *testing.T) {
	c, u := liveEnterprise()
	u["wireless.ap0.macfilter"], u["wireless.ap0.maclist"] = "deny", "02:00:00:00:00:01"
	f := Features{EnterpriseUnknown: true, ProbeError: "example cause"}
	r := Plan(c, u, f)
	if r.EnterpriseDeferred != "example cause" || !strings.Contains(strings.Join(r.Notes, "\n"), "leaving WLAN unchanged") {
		t.Errorf("kept WLAN: %q %q", r.EnterpriseDeferred, r.Notes)
	}
	// hostapd's lists follow what stays in UCI.
	if want := ACLsFromUCI(u, []string{"ap0"}); !reflect.DeepEqual(r.ACLs, want) {
		t.Errorf("ACLs %v, want %v", r.ACLs, want)
	}
	f.ProbeError = ""
	if Plan(c, u, f).EnterpriseDeferred == "" {
		t.Error("a missing cause hides the wait")
	}
	if r := Plan(c, u, knownFeatures); r.EnterpriseDeferred != "" {
		t.Errorf("good read: %q", r.EnterpriseDeferred)
	}
	c["wireless.1.ssid"] = "new"
	r = Plan(c, u, f)
	notes := strings.Join(r.Notes, "\n")
	if r.EnterpriseDeferred == "" || !strings.Contains(notes, "off until they are known: left off") || strings.Contains(notes, "unchanged") {
		t.Errorf("new WLAN: %q %q", r.EnterpriseDeferred, r.Notes)
	}
	if r := Plan(ParseCfg(cfg), ParseUCI(cur), f); r.EnterpriseDeferred != "" {
		t.Errorf("no Enterprise WLAN: %q", r.EnterpriseDeferred)
	}
}

// A failed read and then a good one must end where a good one alone does,
// and leave the schedules and radio rates of live WLANs as they should be.
func TestEnterpriseUnknownConverges(t *testing.T) {
	r := rand.New(rand.NewSource(51))
	pick := func(s ...string) string { return s[r.Intn(len(s))] }
	// vary sets what may change on a WLAN that stays Enterprise or Personal.
	vary := func(c Cfg, i int) {
		w, a := fmt.Sprintf("wireless.%d.", i), fmt.Sprintf("aaa.%d.", i)
		c[w+"minrate_data"] = pick("1000", "6000", "12000", "24000")
		c[w+"schedule_enabled"] = pick("enabled", "disabled")
		c[w+"schedule_invert"] = pick("enabled", "disabled")
		c[w+"schedule_"+pick(days...)+".0"] = pick("0800-2000", "2200-0600")
		c[w+"hide_ssid"] = pick("true", "false")
		c[a+"11k.status"] = pick("enabled", "disabled")
		if c[a+"wpa.key.1.mgmt"] == "WPA-EAP" {
			c[a+"radius.auth.1.ip"] = pick("192.0.2.1", "192.0.2.2")
			c[a+"radius.auth.1.secret"] = pick("example-a", "example-b")
			c[a+"dynamic_vlan"] = pick("0", "1", "2")
		}
	}
	add := func(c Cfg, i int, eap bool) {
		w, a := fmt.Sprintf("wireless.%d.", i), fmt.Sprintf("aaa.%d.", i)
		c[w+"ssid"], c[w+"parent"] = fmt.Sprintf("wlan%d", i), pick("wifi0", "wifi1")
		c[w+"devname"] = fmt.Sprintf("%sap%d", c[w+"parent"], i)
		c[a+"wpa"], c[a+"wpa.1.pairwise"] = "2", "CCMP"
		c[a+"wpa.key.1.mgmt"], c[a+"wpa.psk"] = "WPA-PSK", "example-personal"
		if eap {
			delete(c, a+"wpa.psk")
			c[a+"wpa.key.1.mgmt"], c[a+"radius.auth.1.port"] = "WPA-EAP", "1812"
		}
		vary(c, i)
	}
	kept, schedules, limited := 0, 0, 0
	for n := 0; n < 3000; n++ {
		c, u := ParseCfg("radio.1.phyname=wifi0\nradio.1.ieee_mode=11nght20\nradio.2.phyname=wifi1\nradio.2.ieee_mode=11naht80\n"), ParseUCI(cur)
		add(c, 9, false) // a tagged WLAN brings the VLAN for dynamic_vlan
		c["bridge.2.devname"], c["bridge.2.port.1.devname"] = "br0.77", c["wireless.9.devname"]
		live := 1 + r.Intn(4)
		for i := 1; i <= live; i++ {
			add(c, i, r.Intn(3) > 0)
		}
		applyChanges(u, Plan(c, u, knownFeatures).Ops)
		for _, s := range Plan(c, u, knownFeatures).Schedules {
			u["wireless."+s.Section+".disabled"] = pick("0", "1") // the AP's script
		}
		for i := 1; i <= live; i++ {
			vary(c, i)
		}
		added := r.Intn(3) == 0
		if added {
			add(c, live+1, true)
		}

		// The script, the snapshot or both failed.
		bad := Features{EnterpriseUnknown: true, UplinkPort: "eth0"}
		switch r.Intn(3) {
		case 0:
			bad.Sections = knownFeatures.Sections
		case 1:
			bad.K, bad.V, bad.RADIUS, bad.EAPSHA256, bad.DynamicVLAN = true, true, true, true, true
		}
		good, failed := Plan(c, u, knownFeatures), Plan(c, u, bad)
		direct, later := maps.Clone(u), maps.Clone(u)
		applyChanges(direct, good.Ops)
		applyChanges(later, failed.Ops)

		// A new Enterprise WLAN is not on air yet: Leave it out.
		off := UCI{}
		if added {
			w := fmt.Sprintf("wireless.%d.", live+1)
			off["unifi_radio"+strings.TrimPrefix(c[w+"parent"], "wifi")+fmt.Sprintf("_%d", live+1)] = "new"
		}
		var want []Schedule
		for _, s := range good.Schedules {
			if off[s.Section] == "" {
				want = append(want, s)
			}
		}
		if !reflect.DeepEqual(failed.Schedules, want) {
			t.Fatalf("config %d: schedules %v, want %v", n, failed.Schedules, want)
		}
		if !added && !maps.Equal(radioRates(later), radioRates(direct)) {
			t.Fatalf("config %d: rates %v, want %v", n, radioRates(later), radioRates(direct))
		}
		for i := 1; i <= live; i++ {
			if c[fmt.Sprintf("aaa.%d.wpa.key.1.mgmt", i)] != "WPA-EAP" {
				continue
			}
			kept++
			sec := fmt.Sprintf("wireless.unifi_radio%s_%d.", strings.TrimPrefix(c[fmt.Sprintf("wireless.%d.parent", i)], "wifi"), i)
			for _, op := range failed.Ops {
				if strings.HasPrefix(op.Key, sec) {
					t.Fatalf("config %d: changed %s", n, op.Key)
				}
			}
		}
		if ops := Plan(c, later, bad).Ops; len(ops) != 0 {
			t.Fatalf("config %d: a second failed read changes %v", n, ops)
		}
		schedules += len(want)
		if len(radioRates(direct)) > 1 {
			limited++
		}

		applyChanges(later, Plan(c, later, knownFeatures).Ops)
		for _, x := range []UCI{direct, later} {
			for _, s := range good.Schedules {
				delete(x, "wireless."+s.Section+".disabled") // up to the AP's script
			}
			// An absent option means 0, except where OpenWrt defaults to 1.
			maps.DeleteFunc(x, func(k, v string) bool { return v == "0" && !strings.HasSuffix(k, ".uapsd") })
		}
		if !maps.Equal(direct, later) {
			for k := range direct {
				if later[k] != direct[k] {
					t.Errorf("%s: %q, want %q", k, later[k], direct[k])
				}
			}
			for k := range later {
				if _, ok := direct[k]; !ok {
					t.Errorf("%s: %q, want none", k, later[k])
				}
			}
			t.Fatalf("config %d: a failed read first ends elsewhere", n)
		}
	}
	if kept == 0 || schedules == 0 || limited == 0 {
		t.Fatalf("nothing tested: %d kept WLANs, %d schedules, %d limited radios", kept, schedules, limited)
	}
	t.Logf("%d kept WLANs, %d schedules, %d configs with radio rates", kept, schedules, limited)
}
