// SPDX-License-Identifier: GPL-2.0-or-later

//go:build unix

package openwrt

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// respawn is the time procd waits before it starts an ended watcher again.
func respawn(t *testing.T) int {
	t.Helper()
	b, err := os.ReadFile("../../packaging/files/etc/init.d/unifi-openwrt")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)procd_open_instance mesh\n.*?respawn 3600 (\d+) 0\n`).FindSubmatch(b)
	if m == nil {
		t.Fatal("no respawn time for the watcher")
	}
	n, _ := strconv.Atoi(string(m[1]))
	return n
}

// The config cannot be written, and the watcher ends (stopped, or killed and
// then "mesh.sh release"). Nothing watches after that, so the station stays
// down: Later a network reload puts the cable back.
func TestMeshStoppedConfigFull(t *testing.T) {
	t.Parallel()
	for _, killed := range []bool{false, true} {
		t.Run(fmt.Sprintf("killed=%t", killed), func(t *testing.T) {
			t.Parallel()
			a := startMeshAP(t, "cable", "parent", "noecho")
			a.until("the uplink", a.uplinkAlone)
			a.seconds(5)
			a.write("s/full", "")
			if killed {
				a.cmd.Process.Kill()
			} else {
				a.cmd.Process.Signal(syscall.SIGTERM)
			}
			a.cmd.Wait()
			if killed {
				a.start("release").Wait()
			}
			if a.has("br.mesh0") {
				t.Error("the station is up and nothing watches it")
			}
			a.reload()
			a.idle(200)
			t.Logf("both bridged for %d of 200 s", a.count("pair"))
			a.never()
		})
	}
}

// Two faults: The config cannot be written, and the cable that a network
// reload has put back does not leave the bridge. The pass that sees it sets
// the station down for good, also when a Wi-Fi reload sets it up again.
func TestMeshConfigFullPortStuck(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "cable", "parent", "noecho")
	a.until("the uplink", a.uplinkAlone)
	a.seconds(5)
	a.write("s/full", "")
	a.write("s/stuck", "")
	a.reload()
	a.seconds(3)
	first := a.count("pair")
	a.seconds(200)
	rest := a.count("pair") - first
	t.Logf("both bridged for %d s until the watcher saw it, and %d of the next 200 s", first, rest)
	if first > 2 || rest > 0 {
		t.Errorf("want at most 2, then 0:\n%s", a.read("log"))
	}
	for range 3 {
		from := a.count("pair")
		a.run("wifi reload")
		a.seconds(20)
		if n := a.count("pair") - from; n > 2 {
			t.Errorf("both bridged for %d s after a Wi-Fi reload, want at most 2", n)
		}
	}
	// the port leaves again: The uplink is the one path, and goes up
	a.remove("stuck")
	a.until("the uplink alone", a.uplinkAlone)
}

// A bridge that filters VLANs, so nothing is held, and a config that cannot be
// written: Each Wi-Fi reload sets the station up next to the cable. The next
// pass sets it down, whenever the last try to remove it was.
func TestMeshVLANFilteringConfigFull(t *testing.T) {
	t.Parallel()
	for _, off := range []bool{false, true} {
		t.Run(fmt.Sprintf("meshing off=%t", off), func(t *testing.T) {
			t.Parallel()
			a := startMeshAP(t, "parent", "cable")
			a.link("lan1", false)
			a.write("s/vlans", "1\n")
			a.until("the uplink", func() bool { return a.has("br.mesh0") })
			a.seconds(3)
			a.write("s/full", "")
			a.link("lan1", true)
			a.until("the station down", func() bool { return !a.has("br.mesh0") })
			if off {
				os.Remove(a.dir + "/mesh.conf")
			}
			a.seconds(5)
			for i := range 6 {
				from := a.count("pair")
				a.run("wifi reload")
				// at another point of the minute, and of a pass, each time
				a.seconds(23 + i)
				n := a.count("pair") - from
				t.Logf("reload %d: both bridged for %d s", i+1, n)
				if n > 2 {
					t.Errorf("want at most 2")
				}
			}
			a.remove("full")
			a.until("the cable alone", a.cableAlone)
		})
	}
}

// Killed, and a network reload puts the cable back before procd has started
// the watcher again. docs/internals.md names the result.
func TestMeshReloadAfterKill(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "cable", "parent", "noecho")
	a.until("the uplink", a.uplinkAlone)
	a.seconds(5)
	a.cmd.Process.Kill()
	a.cmd.Wait()
	from := a.count("pair")
	a.reload()
	a.idle(respawn(t))
	a.start()
	a.seconds(20)
	n := a.count("pair") - from
	t.Logf("both bridged for %d s", n)
	if n > 2 {
		t.Errorf("want at most 2 s")
	}
}

// A new mesh.sh while the AP meshes without a cable: The old watcher puts the
// ports back and ends. A cable gets link before the new one starts.
func TestMeshReplacedThenCable(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "parent", "cable")
	a.link("lan1", false)
	a.until("the uplink", a.uplinkAlone)
	a.seconds(5)
	a.cmd.Process.Signal(syscall.SIGTERM)
	a.cmd.Wait()
	from := a.count("pair")
	a.link("lan1", true)
	a.idle(respawn(t))
	a.start()
	a.until("the cable alone", a.cableAlone)
	n := a.count("pair") - from
	t.Logf("both bridged for %d s", n)
	if n > 2 {
		t.Errorf("want at most 2 s")
	}
}

// The reload of a join puts the held ports back, at once or when the station
// comes up.
func TestMeshPutBackDuringJoin(t *testing.T) {
	t.Parallel()
	for _, when := range []string{"reload", "up"} {
		for _, wifi := range []string{"", "6 2\n"} {
			t.Run(fmt.Sprintf("%s/slow=%t", when, wifi != ""), func(t *testing.T) {
				t.Parallel()
				a := startMeshAP(t, "gw", "icmp", "cable", "parent", "noecho")
				if wifi != "" {
					a.write("s/wifi", wifi)
				}
				a.write("s/readd", when+"\n")
				a.remove("gw")
				a.until("a join", func() bool { return a.has("joins") })
				a.until("the uplink alone", a.uplinkAlone)
				a.seconds(20)
				n := a.count("pair")
				t.Logf("both bridged for %d s", n)
				if n > 2 || when == "reload" && wifi != "" && n > 0 {
					t.Errorf("too long:\n%s", a.read("log"))
				}
				a.write("s/gw", "")
				a.until("the cable alone", a.cableAlone)
				a.seconds(12)
				if m := a.count("pair"); m != n {
					t.Errorf("both bridged for %d s on the way back", m-n)
				}
			})
		}
	}
}

// The config cannot be written and a port does not leave the bridge, but it has
// no link: There is no loop to prevent, and the uplink is the one path.
func TestMeshConfigFullStuckPortWithoutLink(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "parent")
	a.link("lan1", false)
	a.until("the uplink", a.uplinkAlone)
	a.seconds(5)
	a.write("s/full", "")
	a.write("s/stuck", "")
	a.reload()
	up := 0
	for range 100 {
		a.seconds(2)
		if a.has("br.mesh0") {
			up++
		}
	}
	t.Logf("the station is up in %d of 100 looks", up)
	if up < 95 {
		t.Errorf("want at least 95:\n%s", a.read("log"))
	}
	// now it gets link: One pass, and the station is down
	from := a.count("pair")
	a.link("lan1", true)
	a.seconds(100)
	n := a.count("pair") - from
	t.Logf("both bridged for %d s after the port got link", n)
	if n > 2 {
		t.Errorf("want at most 2")
	}
}

// A port with link in another bridge (br-wan) is no loop: It does not keep the
// station down when the config cannot be written. Neither one that was never in
// br-lan, nor a held one that somebody has moved and that cannot be taken back.
func TestMeshConfigFullOtherBridge(t *testing.T) {
	t.Parallel()
	for _, port := range []string{"wan", "lan1"} {
		t.Run(port, func(t *testing.T) {
			t.Parallel()
			a := startMeshAP(t, "gw", "icmp", "parent")
			a.until("the uplink", a.uplinkAlone)
			if err := os.MkdirAll(a.dir+"/net/"+port, 0o755); err != nil {
				t.Fatal(err)
			}
			a.link(port, true)
			a.write("s/stuck", "")
			a.write("s/br."+port, "elsewhere\n")
			a.failCommand("uci", `[ -f $S/full ] && case "$*" in *delete*) echo x >> $S/tries;; esac`)
			a.write("s/full", "")
			a.write("s/cable", "")
			a.until("a failed try", func() bool { return a.has("tries") })
			a.seconds(3)
			if !a.has("br.mesh0") {
				t.Errorf("the station stays down:\n%s", a.read("log"))
			}
		})
	}
}

// The station cannot be set down. "mesh.sh release" gives up after a minute,
// says so once and leaves the cable out. No script runs after that, so a network
// reload then bridges both with no limit (docs/internals.md).
func TestMeshReleaseStationStays(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "cable", "parent", "noecho")
	a.until("the uplink", a.uplinkAlone)
	a.seconds(5)
	a.cmd.Process.Kill()
	a.cmd.Wait()
	a.failCommand("ip", `[ "$*" = "link set mesh0 down" ] && exit 1`)
	a.failCommand("wifi", "exit 0")
	from := a.count("clock")
	a.start("release").Wait()
	t.Logf("gave up after %d s", a.count("clock")-from)
	a.idle(100)
	if a.has("br.lan1") || !a.heldFile() {
		t.Errorf("cable in: %t, list: %t", a.has("br.lan1"), a.heldFile())
	}
	if n := strings.Count(a.read("log"), "is not down yet"); n != 1 {
		t.Errorf("%d log lines, want 1:\n%s", n, a.read("log"))
	}
	a.never()
}

// Stopped next to a cable that leads elsewhere, with a config that cannot be
// written, the station is down. The next start sets it up at once, with the
// cable out, also when a network reload has put the cable back meanwhile.
func TestMeshStartRestoresStation(t *testing.T) {
	t.Parallel()
	for _, reload := range []bool{false, true} {
		t.Run(fmt.Sprintf("reload=%t", reload), func(t *testing.T) {
			t.Parallel()
			a := startMeshAP(t, "gw", "icmp", "parent")
			a.until("the uplink", a.uplinkAlone)
			a.seconds(5)
			a.write("s/full", "")
			a.cmd.Process.Signal(syscall.SIGTERM)
			a.cmd.Wait()
			if a.has("br.mesh0") {
				t.Fatal("the station is up")
			}
			// the stand-in names a station only while it is up, netifd any
			a.failCommand("jsonfilter", `case "$*" in *bridge-members*|*pending*) ;; *) echo mesh0; exit 0;; esac`)
			if reload {
				a.reload()
			}
			from := a.count("clock")
			a.start()
			a.until("the uplink alone", a.uplinkAlone)
			n := a.count("clock") - from
			t.Logf("up after %d s", n)
			if n > 5 {
				t.Errorf("want at most 5")
			}
			a.seconds(100)
			a.never()
		})
	}
}

// A network reload comes between the hold of a pass and a try to remove the
// uplink that fails: The station stays down for a while, and comes back.
func TestMeshReloadBeforeFailedDrop(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "parent")
	a.until("the uplink", a.uplinkAlone)
	a.seconds(5)
	a.failCommand("uci", `[ ! -f $S/hit ] && case "$*" in *delete*) echo x > $S/hit; echo in > $S/br.lan1;; esac`)
	a.write("s/full", "")
	a.write("s/cable", "")
	a.until("the reload", func() bool { return a.has("hit") })
	from := a.count("clock")
	a.until("the uplink alone", a.uplinkAlone)
	n := a.count("clock") - from
	t.Logf("the station was down for %d s", n)
	if n > 130 {
		t.Errorf("want at most 130")
	}
	a.never()
}

// A bridge that filters VLANs, and a cable gets link while the join is being
// set up. The station comes up at the end of it, and is there until the reload
// that removes it is done.
func TestMeshVLANFilteringCableDuringJoin(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "parent", "cable")
	a.link("lan1", false)
	a.write("s/vlans", "1\n")
	a.write("s/wifi", "6 4\n")
	a.until("a join", func() bool { return a.has("joins") })
	a.seconds(2)
	a.link("lan1", true)
	a.seconds(30)
	if !a.cableAlone() {
		t.Error("not the cable alone")
	}
	n := a.count("pair")
	t.Logf("both bridged for %d s, the removal takes 4 s", n)
	if n > 6 {
		t.Errorf("want at most 6")
	}
}

// A list left from before br-lan filtered VLANs, the uplink in the config with
// its station down, and the cable in the bridge: The start must not set the
// station up, as nothing is held on such a bridge.
func TestMeshStartVLANFilteringStaleList(t *testing.T) {
	t.Parallel()
	for _, full := range []bool{false, true} {
		t.Run(fmt.Sprintf("full=%t", full), func(t *testing.T) {
			t.Parallel()
			a := startMeshAP(t, "gw", "icmp", "cable", "parent")
			a.seconds(2)
			a.cmd.Process.Kill()
			a.cmd.Wait()
			a.write("s/vlans", "1\n")
			a.write("s/cfg", "")
			if full {
				a.write("s/full", "")
			}
			a.write("run/mesh.held", "lan1\n")
			a.failCommand("jsonfilter", `case "$*" in *bridge-members*|*pending*) ;; *) [ -f $S/cfg ] && echo mesh0; exit 0;; esac`)
			a.start()
			a.seconds(100)
			t.Logf("both bridged for %d s", a.count("pair"))
			a.never()
		})
	}
}

// Meshing is switched off for a while and on again: The watcher joins then.
func TestMeshSwitchedOffAndOn(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "parent")
	a.link("lan1", false)
	conf, err := os.ReadFile(a.dir + "/mesh.conf")
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(a.dir + "/mesh.conf")
	a.seconds(30)
	a.write("mesh.conf", string(conf))
	from := a.count("clock")
	a.until("a join", func() bool { return a.has("joins") })
	n := a.count("clock") - from
	t.Logf("joined after %d s", n)
	if n > 30 {
		t.Errorf("want at most 30")
	}
}
