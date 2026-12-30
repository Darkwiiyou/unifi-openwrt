// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/device"
	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
	"github.com/antoniocosta/unifi-openwrt/internal/unifiapi"
)

func TestSNMPFailClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "system_cfg.txt")
	var config string
	ap := openwrt.NewFuncClient(func(cmd string, in []byte) ([]byte, error) {
		config = string(in)
		return []byte("changed"), nil
	})
	apply := func(settings string) {
		t.Helper()
		if err := os.WriteFile(path, []byte("snmp.status=enabled\n"+settings), 0600); err != nil {
			t.Fatal(err)
		}
		syncSNMP(ap, path)
	}
	const community = "snmp.community=test-only\n"
	const user = "snmp.user.1.name=monitor\nsnmp.user.1.password=test-only\n"
	for _, bad := range []string{
		"", community, "snmp.version=unknown\n" + community,
		"snmp.version=1_2c\n", "snmp.version=1_2c\nsnmp.community=bad value\n",
		"snmp.version=3\nsnmp.user.1.name=monitor\n",
		"snmp.version=3\nsnmp.user.1.password=test-only\n",
		"snmp.version=all\n" + user, "snmp.version=all\n" + community,
	} {
		apply("snmp.version=1_2c\n" + community)
		if !strings.HasPrefix(config, "# unifi-openwrt: explicit SNMP settings\n") || !strings.Contains(config, "rocommunity test-only default") || !strings.Contains(config, "rocommunity6 test-only default") {
			t.Fatal("valid v1/v2c settings not installed")
		}
		apply(bad)
		if config != "" {
			t.Fatal("incomplete settings left SNMP active")
		}
	}
	apply("snmp.version=3\n" + user)
	if !strings.Contains(config, "rouser monitor priv") || strings.Contains(config, "rocommunity") {
		t.Fatal("v3 enabled community access")
	}
}

func TestSNMPNoRadios(t *testing.T) {
	s := newSim(t, 1)
	s.noRadios = true
	if err := os.WriteFile(s.path, []byte("snmp.status=enabled\nsnmp.version=1_2c\n"), 0600); err != nil {
		t.Fatal(err)
	}
	removed := false
	ap := openwrt.NewFuncClient(func(cmd string, in []byte) ([]byte, error) {
		if strings.Contains(cmd, openwrt.SNMPConf) {
			removed = len(in) == 0
			return []byte("changed"), nil
		}
		return s.command(cmd, in)
	})
	syncAP(ap, s.run, s.path, false, nil, unifiapi.Health{}, "", nil)
	if removed {
		t.Fatal("changed SNMP in log-only mode")
	}
	syncAP(ap, s.run, s.path, true, nil, unifiapi.Health{}, "", nil)
	if !removed {
		t.Fatal("kept the previous credentials while waiting for radios")
	}
}

func TestSNMPSameVersion(t *testing.T) {
	g, _ := newGuestRuntime(t, false)
	cfg := filepath.Join(g.session.StateDir, "system_cfg.txt")
	var active bool
	ap := openwrt.NewFuncClient(func(cmd string, in []byte) ([]byte, error) {
		active = len(in) > 0
		return []byte("changed"), nil
	})
	apply := func(r device.Reply) {
		t.Helper()
		o := guestReply(t, g, r)
		checkSNMP(ap, cfg, o.SystemCfgSaved)
	}
	apply(device.Reply{Type: "setparam", CfgVersion: "one", SystemCfg: "snmp.status=enabled\nsnmp.version=1_2c\nsnmp.community=test-only\n"})
	apply(device.Reply{Type: "setparam", MgmtCfg: "cfgversion=two\n"})
	if !active || g.session.S.CfgVersion != "two" {
		t.Fatal("expected existing settings after management update")
	}
	apply(device.Reply{Type: "setparam", CfgVersion: "two", SystemCfg: "snmp.status=enabled\nsnmp.version=1_2c\n"})
	if active {
		t.Fatal("kept previous credentials at the same version")
	}
}

func TestSNMPRetryOnNoop(t *testing.T) {
	s := newSim(t, 1)
	t.Cleanup(func() { snmpRetryAt = time.Time{} })
	if err := os.WriteFile(s.path, []byte("snmp.status=disabled\n"), 0600); err != nil {
		t.Fatal(err)
	}
	attempts := 0
	ap := openwrt.NewFuncClient(func(cmd string, in []byte) ([]byte, error) {
		attempts++
		if attempts == 1 {
			return nil, errors.New("reload failed")
		}
		return []byte("changed"), nil
	})
	checkSNMP(ap, s.path, true)
	s.t += 29
	checkSNMP(ap, s.path, false)
	if attempts != 1 {
		t.Fatal("retried too soon")
	}
	s.t++
	checkSNMP(ap, s.path, false)
	if attempts != 2 {
		t.Fatal("failed removal was not retried")
	}
	s.t += 60
	checkSNMP(ap, s.path, false)
	if attempts != 2 {
		t.Fatal("retry continued after success")
	}
}
