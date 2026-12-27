// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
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
	// Capture what SyncMesh actually sends, including any extra commands.
	var commands []string
	ap := NewCommandClient(func(cmd string, _ []byte) ([]byte, error) {
		commands = append(commands, cmd)
		return nil, nil
	})
	if err := ap.SyncMesh(false, "", "", "", nil); err != nil {
		t.Fatal(err)
	}
	if len(commands) != 1 || commands[0] != disarmMesh {
		t.Fatal("controller disable must only disarm future joins")
	}
	// Reconciliation cannot commit wireless or reload an AP, including
	// when a legacy watcher is still running from the original inode.
	c := exec.Command("sh", "-c", `uci() { exit 11; }
wifi() { exit 12; }
# Never query or signal the actual watcher on an AP running this test.
ubus() { return 1; }
jsonfilter() { return 1; }
kill() { exit 13; }
`+strings.ReplaceAll(commands[0], "/etc/unifi-openwrt", dir))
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

// With mesh_uplink off no watcher runs: The saved uplink, the config and the
// marker go. With no uplink saved, Wi-Fi is left alone.
func TestMeshRemove(t *testing.T) {
	for _, tc := range []struct{ section, want string }{
		{"wifi-iface", "delete wireless.unifi_mesh\ncommit wireless\nwifi reload"},
		{"", ""},
	} {
		dir := t.TempDir()
		for _, f := range []string{"mesh.conf", "mesh.disabled", "mesh.sh"} {
			if err := os.WriteFile(filepath.Join(dir, f), []byte("x\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		c := exec.Command("sh", "-c", `uci() { if [ "$1" = -q ]; then echo "$SECTION"; else echo "$@"; fi; }
wifi() { echo wifi "$@"; }
`+strings.ReplaceAll(removeMesh, "/etc/unifi-openwrt", dir))
		c.Env = append(os.Environ(), "SECTION="+tc.section)
		out, err := c.CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != tc.want {
			t.Fatalf("section %q: %v %q, want %q", tc.section, err, out, tc.want)
		}
		for _, f := range []string{"mesh.conf", "mesh.disabled"} {
			if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
				t.Errorf("section %q: %s left behind", tc.section, f)
			}
		}
	}
}

// A changed mesh.sh stops the running watcher (procd starts the new file).
// An unchanged one leaves it running.
func TestMeshWatcherRestart(t *testing.T) {
	for _, tc := range []struct {
		name, old string
		stopped   bool
	}{
		{"changed", "# a watcher from before the marker\n", true},
		{"unchanged", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			old := tc.old
			if old == "" {
				old = strings.ReplaceAll(meshScript, "/etc/unifi-openwrt", dir)
			}
			if err := os.WriteFile(filepath.Join(dir, "mesh.sh"), []byte(old), 0755); err != nil {
				t.Fatal(err)
			}
			watcher := exec.Command("sleep", "30")
			if err := watcher.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- watcher.Wait() }()
			defer watcher.Process.Kill()
			c := exec.Command("sh", "-c", `ubus() { echo "$WATCHER"; }
jsonfilter() { cat; }
`+strings.ReplaceAll(disarmMesh, "/etc/unifi-openwrt", dir))
			c.Env = append(os.Environ(), "WATCHER="+strconv.Itoa(watcher.Process.Pid))
			if out, err := c.CombinedOutput(); err != nil {
				t.Fatalf("disarm: %v %s", err, out)
			}
			select {
			case <-done:
				if !tc.stopped {
					t.Fatal("an unchanged script stopped the watcher")
				}
			case <-time.After(300 * time.Millisecond):
				if tc.stopped {
					t.Fatal("the old watcher is still running after the script changed")
				}
			}
		})
	}
}

// Arming writes the config from stdin, takes the marker away and leaves
// Wi-Fi alone.
func TestMeshArm(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"mesh.disabled", "mesh.sh"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("# previous\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	c := exec.Command("sh", "-c", `uci() { exit 11; }
wifi() { exit 12; }
ubus() { echo true; }
jsonfilter() { cat; }
`+strings.ReplaceAll(syncMeshScript(true), "/etc/unifi-openwrt", dir))
	c.Stdin = strings.NewReader("MESH_SSID='x'\n")
	if out, err := c.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "ok" {
		t.Fatalf("arm: %v %q", err, out)
	}
	if data, err := os.ReadFile(filepath.Join(dir, "mesh.conf")); err != nil || string(data) != "MESH_SSID='x'\n" {
		t.Fatalf("config not written: %v %q", err, data)
	}
	if _, err := os.Stat(filepath.Join(dir, "mesh.disabled")); err == nil {
		t.Fatal("arming left the marker: the watcher would stay disarmed")
	}
	if fi, err := os.Stat(filepath.Join(dir, "mesh.conf")); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("config mode: %v", fi.Mode())
	}
}
