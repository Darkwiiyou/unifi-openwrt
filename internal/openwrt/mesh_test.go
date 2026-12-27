// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMeshDisarm(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "mesh.conf")
	watcher := filepath.Join(dir, "mesh.sh")
	for _, file := range []string{conf, watcher} {
		if err := os.WriteFile(file, []byte("# previous\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// Reconciliation cannot commit wireless or reload an AP, including
	// when a legacy watcher is still running from the original inode.
	c := exec.Command("sh", "-c", `uci() { exit 11; }
wifi() { exit 12; }
`+strings.ReplaceAll(disarmMesh, "/etc/unifi-openwrt", dir))
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("disarm: %v %s", err, out)
	}
	if data, err := os.ReadFile(conf); err != nil || string(data) != "# previous\n" {
		t.Fatal("disarm changed the config used by a legacy watcher")
	}
	if _, err := os.Stat(filepath.Join(dir, "mesh.disabled")); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(watcher); err != nil || string(data) != strings.ReplaceAll(meshScript, "/etc/unifi-openwrt", dir) {
		t.Fatal("watcher not updated")
	}
}

func TestMeshWatcherPolicy(t *testing.T) {
	// Run the actual loop past the 60-second recovery threshold, replacing OpenWrt operations.
	const stubs = `
wired() { [ "$cable" = yes ]; }
meshing() { [ "$sta" = yes ]; }
linked() { [ "$link" = yes ]; }
drop() { echo drop; sta=no; }
join() { echo join; sta=yes; }
sleep() { ticks=$((ticks + 1)); if [ "$ticks" -gt 60 ]; then exit 0; fi; }
cable=$1 sta=$2 link=$3 ticks=0
`
	for _, tc := range []struct{ policy, cable, sta, link, want string }{
		{"missing", "no", "yes", "yes", ""},
		{"disabled", "no", "yes", "yes", ""},
		{"disabled", "no", "no", "yes", ""},
		{"disabled", "yes", "yes", "yes", "drop"},
		{"enabled", "yes", "yes", "yes", "drop"},
		{"enabled", "no", "no", "yes", "join"},
		{"enabled", "no", "yes", "yes", ""},
		{"enabled", "no", "yes", "no", "drop"},
		{"disabled", "no", "yes", "no", ""},
		{"missing", "no", "yes", "no", ""},
	} {
		t.Run(tc.policy+"/wired="+tc.cable+"/sta="+tc.sta+"/link="+tc.link, func(t *testing.T) {
			dir := t.TempDir()
			if tc.policy != "missing" {
				if err := os.WriteFile(filepath.Join(dir, "mesh.conf"), []byte("# valid\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.policy == "disabled" {
				if err := os.WriteFile(filepath.Join(dir, "mesh.disabled"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			script := strings.ReplaceAll(meshScript, "/etc/unifi-openwrt", dir)
			script = strings.Replace(script, "while :; do", stubs+"while :; do", 1)
			c := exec.Command("sh", "-c", script, "mesh", tc.cable, tc.sta, tc.link)
			if out, err := c.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != tc.want {
				t.Fatalf("watcher: %v %q, want %q", err, out, tc.want)
			}
		})
	}
}

func TestMeshScript(t *testing.T) {
	c := exec.Command("sh", "-n")
	c.Stdin = strings.NewReader(meshScript)
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v %s", err, out)
	}
	// the order that prevents a loop: on cable, the link goes down first
	d := meshScript[strings.Index(meshScript, "drop() {"):]
	if strings.Index(d, `ip link set "$i" down`) > strings.Index(d, "uci -q delete") {
		t.Fatal("drop must take the link down before cleaning up")
	}
	// a cable must reset the wait for an uplink that does not associate
	if !strings.Contains(meshScript, "if wired; then\n\t\tlost=0 down=0 wait=60") {
		t.Fatal("the wired branch must reset down and wait")
	}
	if meshSafe.MatchString("a'b") || meshSafe.MatchString("a\nb") {
		t.Fatal("quote/newline accepted")
	}
}
