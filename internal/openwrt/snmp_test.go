// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSNMPConfig(t *testing.T) {
	if c, err := SNMPConfig(map[string]string{}); c != "" || err != nil {
		t.Fatalf("off: %q %v", c, err)
	}
	c, err := SNMPConfig(map[string]string{"snmp.status": "enabled", "snmp.version": "all",
		"snmp.community": "s3cret", "snmp.location": "hall\nway", "snmp.contact": "me",
		"snmp.user.1.name": "mon", "snmp.user.1.password": "longenough"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"rocommunity s3cret default", "sysLocation hall way", "sysContact me",
		`createUser mon SHA "longenough" AES "longenough"`, "rouser mon priv"} {
		if !strings.Contains(c, want) {
			t.Errorf("missing %q in\n%s", want, c)
		}
	}
	c, _ = SNMPConfig(map[string]string{"snmp.status": "enabled", "snmp.version": "3"})
	if c != "" {
		t.Errorf("v3 without a user must be off:\n%s", c)
	}
	if _, err := SNMPConfig(map[string]string{"snmp.status": "enabled", "snmp.version": "1_2c", "snmp.community": `bad"q`}); err == nil {
		t.Error("a quote in the community must be refused")
	}
}

func TestSNMPUpgrade(t *testing.T) {
	init, err := os.ReadFile("../../packaging/files/etc/init.d/unifi-openwrt")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "snmpd"), []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	conf, err := SNMPConfig(map[string]string{"snmp.status": "enabled", "snmp.version": "1_2c", "snmp.community": "test-only"})
	if err != nil {
		t.Fatal(err)
	}
	// Run just the SNMP part of the packaged init script with a stand-in procd.
	script := strings.NewReplacer(SNMPConf, "./snmpd.conf", "/usr/sbin/snmpd", "./snmpd", "/etc/init.d/snmpd", "./absent", "/var/lib/snmp", "./var").Replace(string(init)) + `
procd_open_instance() { echo "$1"; }
procd_set_param() { :; }
procd_close_instance() { :; }
start_snmp
`
	for _, tc := range []struct{ name, config, want string }{
		{"empty", "", ""},
		{"legacy", "# written by unifi-openwrt from the UniFi's snmp settings\nrocommunity public default\n", ""},
		{"old header first", "# legacy\n" + conf, ""},
		{"validated", conf, "snmp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(dir, "snmpd.conf"), []byte(tc.config), 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("sh", "-c", script)
			cmd.Dir = dir
			if out, err := cmd.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != tc.want {
				t.Fatalf("instance: %q, %v", out, err)
			}
		})
	}
}

func TestSNMPRemovalRetry(t *testing.T) {
	dir := t.TempDir()
	put := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	put("conf", "old")
	put("reload", `#!/bin/sh
if [ ! -e attempted ]; then touch attempted; exit 1; fi
touch stopped
`)
	put("ubus", "#!/bin/sh\n[ ! -e stopped ] && echo true\n")
	put("jsonfilter", "#!/bin/sh\ncat\n")
	ap := NewFuncClient(func(command string, in []byte) ([]byte, error) {
		script := strings.NewReplacer(SNMPConf, "./conf", "/etc/init.d/unifi-openwrt", "./reload").Replace(command)
		cmd := exec.Command("sh", "-c", script)
		cmd.Stdin = bytes.NewReader(in)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
		return cmd.CombinedOutput()
	})
	if _, err := ap.SyncSNMP(""); err == nil {
		t.Fatal("expected reload failure")
	}
	if _, err := os.Stat(filepath.Join(dir, "conf")); !os.IsNotExist(err) {
		t.Fatal("old file still present")
	}
	if changed, err := ap.SyncSNMP(""); err != nil || !changed {
		t.Fatalf("reload not retried: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "stopped")); err != nil {
		t.Fatal("managed service still running")
	}
	if changed, err := ap.SyncSNMP(""); err != nil || changed {
		t.Fatalf("reloaded a stopped service: %v", err)
	}
}
