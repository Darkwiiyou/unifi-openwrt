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
	if err := ap.SyncMesh(false, "", "", "", nil, ""); err != nil {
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

func TestMeshScript(t *testing.T) {
	c := exec.Command("sh", "-n")
	c.Stdin = strings.NewReader(meshScript)
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v %s", err, out)
	}
	// the order that prevents a loop: on cable, the link goes down first
	d := meshScript[strings.Index(meshScript, "drop() {"):]
	if down := strings.Index(d, `ip link set "$i" down`); down < 0 || down > strings.Index(d, "uci -q delete") {
		t.Fatal("drop must take the link down before cleaning up")
	}
	// a cable that is the uplink must reset the wait for an uplink that does
	// not associate
	if !strings.Contains(meshScript, "if wire; then\n\t\t\t\t\tlost=0 down=0 wait=60") ||
		!strings.Contains(meshScript, "if reach; then\n\t\t\t\tdead=0 wait=60") ||
		!strings.Contains(meshScript, "elif wire && [ $W != 2 ]; then\n\t\t\t\tdead=0 wait=60") {
		t.Fatal("a cable that reaches the gateway must reset down and wait")
	}
	// every join follows a hold, in the same condition
	for _, j := range strings.Split(meshScript, "join \"")[1:] {
		i := strings.Index(meshScript, "join \""+j)
		if h := strings.LastIndex(meshScript[:i], "if hold; then"); h < 0 || strings.Count(meshScript[h:i], "\n") > 2 {
			t.Fatalf("a join without a hold: %.60q", j)
		}
	}
	// a wireless uplink next to a cable with link needs the probe
	j := meshScript[strings.Index(meshScript, "if [ $dead -ge $gwait ]; then"):]
	if h, k := strings.Index(j, "elif hold; then"), strings.Index(j, "join "); h < 0 || k < 0 || h > k || !strings.Contains(j[:h], "if [ $W = 2 ]; then") {
		t.Fatal("joining next to a cable with link must hold the cable first, and needs the probe")
	}
	if strings.Contains(meshScript, "`") {
		t.Fatal("a backquote would end the Go string")
	}
	if meshSafe.MatchString("a'b") || meshSafe.MatchString("a\nb") {
		t.Fatal("quote/newline accepted")
	}
}

// With mesh_uplink off no watcher runs: The saved uplink, the config and the
// marker go. With no uplink saved, Wi-Fi is left alone.
func TestMeshRemove(t *testing.T) {
	if !strings.Contains(removeMesh, meshRelease) {
		t.Error("the ports a watcher has left out of the bridge are not put back")
	}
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
`+strings.NewReplacer("/etc/unifi-openwrt", dir, "/var/run/unifi-openwrt", dir).Replace(removeMesh))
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
