// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
	"github.com/antoniocosta/unifi-openwrt/internal/translate"
)

const planCfg = `radio.1.phyname=wifi0
radio.1.channel=6
aaa.1.status=enabled
aaa.1.devname=wifi0ap0
aaa.1.ssid=TestNet
aaa.1.wpa=2
aaa.1.wpa.psk=hunter2hunter2
aaa.1.wpa.key.1.mgmt=WPA-PSK
wireless.1.status=enabled
wireless.1.devname=wifi0ap0
wireless.1.parent=wifi0
wireless.1.ssid=TestNet
system.timezone=UTC0
`

func resetPlanVars(t *testing.T) {
	reset := func() {
		apHost, uplinkPort, detectedUplink, force11k, switchPorts, ftRelay = "", "", "", false, nil, nil
		scans.peers, acsPath, acsPicks = openwrt.RoamingPeers(nil), "", map[string]translate.AutoChannel{}
	}
	reset()
	t.Cleanup(reset)
}

func planAP(t *testing.T) *doctorAP {
	resetPlanVars(t)
	a := newDoctorAP(t)
	a.policy = "wireless.radio0=wifi-device\nwireless.radio0.band='2g'\nwireless.radio0.channel='1'\nsystem.@system[0]=system\nsystem.@system[0].timezone='GMT0'\n"
	a.writeState()
	if err := os.WriteFile(filepath.Join(a.stateDir, "system_cfg.txt"), []byte(planCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return a
}

// The plan is the daemon's own, from the saved settings. The stand-in AP
// refuses every command that is not a read, and nothing in the state directory
// changes.
func TestShowPlan(t *testing.T) {
	a := planAP(t)
	before := tree(t, a.stateDir)
	var out strings.Builder
	code := showPlan(&out, a.client(), a.stateDir)
	t.Log("\n" + out.String())
	if code != 0 {
		t.Fatalf("exit code %d", code)
	}
	for _, want := range []string{"PLAN (not applied): ", "uci set system.@system[0].timezone='UTC0'   (was 'GMT0')", "TestNet", "<secret>"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q", want)
		}
	}
	for _, bad := range []string{"hunter2", doctorTestKey, "not adopted now"} {
		if strings.Contains(out.String(), bad) {
			t.Errorf("%q is in the output", bad)
		}
	}
	if after := tree(t, a.stateDir); after != before {
		t.Errorf("the state directory changed:\n%s\n%s", before, after)
	}
	if len(a.dialled) != 0 {
		t.Errorf("dialled %v", a.dialled)
	}
	r, err := plan(a.client(), filepath.Join(a.stateDir, "system_cfg.txt"))
	if err != nil || len(r.Ops) == 0 {
		t.Fatalf("the daemon's plan: %d changes, %v", len(r.Ops), err)
	}
	for _, op := range r.Ops {
		if !strings.Contains(out.String(), op.String()) {
			t.Errorf("the daemon would also do: %s", op)
		}
	}
}

// Fast roaming with UniFi APs is planned as the applying daemon does: Only with
// the veth driver and option ft_relay.
func TestShowPlanFTRelay(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*doctorAP)
		want   bool
	}{
		{"veth", func(*doctorAP) {}, true},
		{"no veth", func(a *doctorAP) { a.setup = strings.Replace(a.setup, "have veth\n", "", 1) }, false},
		{"option off", func(a *doctorAP) { a.uci += "unifi-openwrt.main.ft_relay='0'\n" }, false},
	} {
		a := planAP(t)
		tc.change(a)
		var out strings.Builder
		if showPlan(&out, a.client(), a.stateDir); (ftRelay != nil) != tc.want {
			t.Errorf("%s: relay %v, want %v", tc.name, !tc.want, tc.want)
		}
	}
}

func TestShowPlanNotes(t *testing.T) {
	a := planAP(t)
	a.state.Adopted = false
	a.writeState()
	var out strings.Builder
	if code := showPlan(&out, a.client(), a.stateDir); code != 0 || !strings.Contains(out.String(), "not adopted now") {
		t.Errorf("exit code %d:\n%s", code, out.String())
	}
}

// What the output says about the saved settings when the state does not vouch
// for them, and about an AP that could not be read in full.
func TestShowPlanDoubts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*doctorAP)
		want   string // "" = no doubt
	}{
		{"complete", func(a *doctorAP) { a.state.SystemCfgN = len(planCfg) }, ""},
		{"earlier adoption", func(a *doctorAP) { a.state.SystemCfgN = 0 }, "from an earlier adoption"},
		{"features fail", func(a *doctorAP) { a.featuresErr = errors.New("exit status 2") }, "Not everything on the AP could be read"},
	} {
		a := planAP(t)
		tc.change(a)
		a.writeState()
		var out strings.Builder
		code := showPlan(&out, a.client(), a.stateDir)
		if code != 0 || !strings.Contains(out.String(), tc.want) {
			t.Errorf("%s: exit code %d\n%s", tc.name, code, out.String())
		}
		if tc.want == "" && (strings.Contains(out.String(), "earlier") || strings.Contains(out.String(), "Not everything")) {
			t.Errorf("%s:\n%s", tc.name, out.String())
		}
	}
	a := planAP(t)
	if err := os.WriteFile(filepath.Join(a.stateDir, "state.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if code := showPlan(&out, a.client(), a.stateDir); code != 0 || !strings.Contains(out.String(), "state.json cannot be read") {
		t.Errorf("broken state: exit code %d\n%s", code, out.String())
	}
}

// A RADIUS secret that root put into hostapd_bss_options is not printed.
func TestShowPlanHidesBSSOptions(t *testing.T) {
	a := planAP(t)
	a.policy += "wireless.w=wifi-iface\nwireless.w.device='radio0'\nwireless.w.mode='ap'\nwireless.w.ssid='TestNet'\nwireless.w.hostapd_bss_options='auth_server_shared_secret=topsecret'\n"
	var out strings.Builder
	showPlan(&out, a.client(), a.stateDir)
	if !strings.Contains(out.String(), "wireless.w.hostapd_bss_options") || strings.Contains(out.String(), "topsecret") {
		t.Errorf("got\n%s", out.String())
	}
}

func TestShowPlanNone(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*doctorAP)
		want   string
	}{
		{"nothing saved", func(a *doctorAP) { os.Remove(filepath.Join(a.stateDir, "system_cfg.txt")) }, "Adopt the AP first"},
		{"empty file", func(a *doctorAP) { os.WriteFile(filepath.Join(a.stateDir, "system_cfg.txt"), nil, 0o600) }, "is empty"},
		{"half a file", func(a *doctorAP) {
			a.state.SystemCfgN = len(planCfg)
			a.writeState()
			os.WriteFile(filepath.Join(a.stateDir, "system_cfg.txt"), []byte(planCfg[:30]), 0o600)
		}, "has 30 bytes"},
		{"no config", func(a *doctorAP) { a.uciErr = errors.New("not found") }, "/etc/config/unifi-openwrt"},
		{"unknown model", func(a *doctorAP) { a.uci += "unifi-openwrt.main.model='NOPE'\n" }, "NOPE"},
		{"no setup", func(a *doctorAP) { a.setupErr = errors.New("no") }, "The AP cannot be read"},
		{"unreadable", func(a *doctorAP) { a.collectErr = errors.New("no") }, "The AP cannot be read"},
		{"no radios", func(a *doctorAP) { a.collect = "=== board\n{}\n=== wstatus\n{}\n" }, "no radios"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := planAP(t)
			tc.change(a)
			var out strings.Builder
			code := showPlan(&out, a.client(), a.stateDir)
			if code != 1 || !regexp.MustCompile(`^No plan: [A-Z/]`).MatchString(out.String()) || !strings.Contains(out.String(), tc.want) {
				t.Errorf("exit code %d: %s", code, out.String())
			}
		})
	}
}
