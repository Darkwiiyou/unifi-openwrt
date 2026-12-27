// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"os"
	"strings"
	"testing"

	"github.com/antoniocosta/unifi-openwrt/internal/translate"
)

func TestMeshWant(t *testing.T) {
	full := translate.Cfg{"mesh.status": "enabled", "mesh.essid": "vwire-1", "aaa.5.ssid": "vwire-1", "aaa.5.wpa.psk": "p"}
	with := func(k, v string) translate.Cfg {
		c := translate.Cfg{}
		for a, b := range full {
			c[a] = b
		}
		if v == "" {
			delete(c, k)
		} else {
			c[k] = v
		}
		return c
	}
	for _, tc := range []struct {
		name  string
		cfg   translate.Cfg
		radio string
		want  string
	}{
		{"complete", full, "radio1", "arm"},
		{"disabled", with("mesh.status", "disabled"), "radio1", "disarm"},
		{"disabled, radios not read", with("mesh.status", "disabled"), "", "disarm"},
		{"no status", with("mesh.status", ""), "radio1", "leave"},
		{"no passphrase", with("aaa.5.wpa.psk", ""), "radio1", "leave"},
		{"no SSID", with("mesh.essid", ""), "radio1", "leave"},
		{"no 5 GHz radio", full, "", "leave"},
		{"nothing sent", translate.Cfg{}, "radio1", "leave"},
	} {
		if got, _, _ := meshWant(tc.cfg, tc.radio); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	if _, ssid, psk := meshWant(full, "radio1"); ssid != "vwire-1" || psk != "p" {
		t.Errorf("arm with %q %q", ssid, psk)
	}
}

// The controller's mesh policy is applied only after a clean plan or a
// confirmed apply, never from a defer: A deferred call also ran when the
// apply had failed or was rolled back.
func TestSyncMeshAfterConfirm(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	if strings.Contains(src, "defer syncMesh(") {
		t.Error("syncMesh is deferred")
	}
	if n := strings.Count(src, "\tsyncMesh(ap, cfgPath)\n"); n != 2 {
		t.Errorf("syncMesh is called in %d places, want 2 (clean plan, confirmed apply)", n)
	}
	i := strings.Index(src, `log.Printf("apply %s: confirmed (%s)", id, why)`)
	if i < 0 || !strings.HasPrefix(strings.TrimSpace(src[i+len(`log.Printf("apply %s: confirmed (%s)", id, why)`):]), "syncMesh(ap, cfgPath)") {
		t.Error("syncMesh does not follow the confirmation")
	}
}
