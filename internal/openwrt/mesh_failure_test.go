// SPDX-License-Identifier: GPL-2.0-or-later

//go:build unix

package openwrt

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Install the fault before taking the gateway down. The watcher may be
// running the old command, so replace it by rename.
func (a *meshAP) failCommand(name, fault string) {
	a.t.Helper()
	path := filepath.Join(a.dir, "bin", name)
	body, err := os.ReadFile(path)
	if err != nil {
		a.t.Fatal(err)
	}
	const shell = "#!/bin/sh\n"
	a.write("bin/"+name+".new", shell+fault+"\n"+strings.TrimPrefix(string(body), shell))
	if err := os.Rename(path+".new", path); err != nil {
		a.t.Fatal(err)
	}
}

// The switch and parent stay up. The probe cannot open its socket once
// the station joins. The cable still leads to the parent's LAN.
func TestMeshProbeError(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "cable", "parent")
	a.failCommand("helper", `if [ -f "$S/cfg" ]; then touch "$S/error"; exit 2; fi`)
	a.remove("gw")
	a.until("probe error", func() bool { return a.has("error") })
	from := a.count("clock")
	a.until("the cable alone", a.cableAlone)
	if n := a.count("clock") - from; n > 12 {
		t.Errorf("the cable went back in after %d s", n)
	}
	a.never()
}

func TestMeshDetachError(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "cable", "parent")
	a.failCommand("ip", `if [ "$*" = "link set lan1 nomaster" ]; then touch "$S/error"; exit 1; fi`)
	a.remove("gw")
	a.until("failed detach", func() bool { return a.has("error") })
	a.seconds(6)
	if a.has("joins") {
		t.Errorf("joined while lan1 was still bridged")
	}
	a.never()
}

func TestMeshRestoreError(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "cable", "parent")
	a.failCommand("ip", `if [ "$*" = "link set lan1 master br-lan" ] && [ ! -f "$S/error" ]; then
	touch "$S/error"
	exit 1
fi`)
	a.remove("gw")
	a.until("first restore failed", func() bool { return a.has("error") })
	a.write("s/gw", "")
	a.seconds(20)
	if !a.has("br.lan1") && !a.has("cfg") {
		_, err := os.Stat(filepath.Join(a.dir, "run/mesh.held"))
		t.Errorf("neither uplink after one failed restore, mesh.held missing: %t", os.IsNotExist(err))
	}
}

// The daemon runs elsewhere. The cable comes back to the same LAN as
// the parent. The gateway answers ARP but filters ping.
func TestMeshCableBackNoHelper(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "parent")
	a.link("lan1", false)
	a.write("mesh.conf", "MESH_SSID=x\nMESH_PSK=x\nMESH_RADIO=radio1\nMESH_UOW=\n")
	a.until("wireless uplink", func() bool { return a.has("br.mesh0") })
	a.seconds(3)
	a.write("s/cable", "")
	a.link("lan1", true)
	a.seconds(20)
	if !a.cableAlone() {
		t.Errorf("not the cable alone\n%s", a.read("log"))
	}
	a.never()
}

func (a *meshAP) heldFile() bool {
	_, err := os.Stat(filepath.Join(a.dir, "run/mesh.held"))
	return err == nil
}

// A probe that never works, with a silent gateway: No uplink is tried, as
// it could not be kept, and the log says so once.
func TestMeshProbeNeverWorks(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "parent")
	a.failCommand("helper", "exit 2")
	a.until("the log line", func() bool { return strings.Contains(a.read("log"), "no wireless uplink") })
	a.seconds(100)
	if n := strings.Count(a.read("log"), "no wireless uplink"); a.has("joins") || n != 1 {
		t.Errorf("joined: %t, log lines: %d\n%s", a.has("joins"), n, a.read("log"))
	}
}

// One network, the gateway is down, and the network swallows the probe. The
// watcher cannot see that the two lead to one network. The cable stays out
// while the uplink is up. The uplink does not reach the gateway either, so
// each try ends after a minute.
func TestMeshProbeNeverReturns(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "cable", "parent", "noecho")
	for try := 1; try <= 2; try++ {
		a.until("the uplink", func() bool { return a.count("joins") == try && a.uplinkAlone() })
		from := a.count("clock")
		a.until("the cable alone", a.cableAlone)
		if n := a.count("clock") - from; n < 55 || n > 80 {
			t.Errorf("try %d took %d s", try, n)
		}
	}
	a.write("s/gw", "")
	a.seconds(20)
	if !a.cableAlone() {
		t.Error("not the cable alone with the gateway back")
	}
	a.never()
}

// The cable's gateway is back, but the probe never sees it (a tagged VLAN, a
// switch that drops the request). With a mesh that leads to the gateway the
// AP stays there. With one that does not, it goes back to the cable.
func TestMeshProbeSeesNothing(t *testing.T) {
	t.Parallel()
	for _, mesh := range []bool{true, false} {
		a := startMeshAP(t, "gw", "icmp", "cable", "parent", "noecho")
		if !mesh {
			a.write("s/nomesh", "")
		}
		a.failCommand("helper", "exit 1")
		a.remove("gw")
		a.until("the uplink", a.uplinkAlone)
		a.write("s/gw", "")
		if mesh {
			a.seconds(200)
			if !a.uplinkAlone() || a.count("joins") != 1 {
				t.Errorf("a working uplink was dropped:\n%s", a.read("log"))
			}
		} else {
			from := a.count("clock")
			a.until("the cable alone", a.cableAlone)
			if n := a.count("clock") - from; n > 80 {
				t.Errorf("on a mesh that leads nowhere for %d s", n)
			}
			a.seconds(100)
			if a.count("joins") != 1 {
				t.Errorf("%d joins with a gateway that answers", a.count("joins"))
			}
		}
		a.never()
	}
}

// The cable has had link for long and led nowhere. Then it leads to the
// network of the mesh.
func TestMeshCableLeadsToLANLater(t *testing.T) {
	t.Parallel()
	for _, gw := range []bool{true, false} {
		a := startMeshAP(t, "parent", "gw")
		a.until("the uplink", a.uplinkAlone)
		a.seconds(120)
		if !gw {
			a.remove("gw")
		}
		a.write("s/cable", "")
		from := a.count("clock")
		a.until("the cable alone", a.cableAlone)
		if n := a.count("clock") - from; n > 18 {
			t.Errorf("gateway up %t: noticed after %d s", gw, n)
		}
		a.never()
	}
}

// The cable gets link while the uplink is configured and does not
// associate. Then a parent comes into range.
func TestMeshCableBeforeAssociation(t *testing.T) {
	t.Parallel()
	for _, d := range []int{3, 20, 45} {
		a := startMeshAP(t, "cable", "noecho")
		a.link("lan1", false)
		a.until("the uplink configured", a.uplinkAlone)
		a.link("lan1", true)
		a.seconds(d)
		a.write("s/parent", "")
		a.seconds(30)
		a.never()
	}
}

// The watcher starts next to a station that is still there, with the cable
// left out by the one before it. The gateway is down.
func TestMeshStartNextToStation(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "held", "cfg", "br.mesh0", "cable", "parent")
	a.until("the cable alone", func() bool { return a.cableAlone() && !a.heldFile() })
	a.never()
	a = startMeshAP(t, "gw", "held", "cfg", "br.mesh0", "parent")
	a.seconds(100)
	if !a.uplinkAlone() {
		t.Errorf("not the uplink alone next to a cable that leads elsewhere:\n%s", a.read("log"))
	}
	a.never()
	a = startMeshAP(t, "gw", "held", "cable")
	a.until("the cable back", func() bool { return a.cableAlone() && !a.heldFile() })
}

// A second cable gets link while the uplink is up: It is out already.
func TestMeshSecondCable(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "parent")
	os.Mkdir(filepath.Join(a.dir, "net/lan2"), 0o755)
	a.link("lan2", false)
	a.until("the uplink", a.uplinkAlone)
	a.seconds(100)
	a.write("s/cable2", "")
	a.link("lan2", true)
	from := a.count("clock")
	a.until("the uplink gone, the cables back", func() bool { return a.cableAlone() && a.has("br.lan2") })
	if n := a.count("clock") - from; n > 7 {
		t.Errorf("the new cable was asked after %d s", n)
	}
	a.never()
}

// A network reload puts a held cable back into the bridge. The next pass
// takes it out: 2 s at most (the question in progress, and the pause). A
// port that does not leave then costs the uplink.
func TestMeshHeldPortPutBack(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "cable", "parent", "noecho")
	a.until("the uplink", a.uplinkAlone)
	a.seconds(20)
	a.write("s/br.lan1", "in\n")
	a.until("the cable out again", a.uplinkAlone)
	if n := a.count("loops"); n > 2 {
		t.Errorf("a loop for %d s, want at most 2", n)
	}
	a.failCommand("ip", `[ "$*" = "link set lan1 nomaster" ] && exit 1`)
	n := a.count("loops")
	a.write("s/br.lan1", "in\n")
	a.until("the uplink gone", a.cableAlone)
	if n = a.count("loops") - n; n > 2 || a.count("joins") != 1 {
		t.Errorf("a loop for %d s, want at most 2 (%d joins)", n, a.count("joins"))
	}
}

// The daemon removes the uplink from the config. The station stays up until
// the Wi-Fi has reloaded, whether the status still names it or not, and until
// then the cable stays out.
func TestMeshStationOutlivesConfig(t *testing.T) {
	t.Parallel()
	for _, named := range []bool{true, false} {
		a := startMeshAP(t, "cable", "parent", "noecho")
		if named {
			a.failCommand("jsonfilter", `case "$*" in *bridge-members*) ;; *) [ -f $S/br.mesh0 ] && echo mesh0; exit 0;; esac`)
		}
		a.until("the uplink", a.uplinkAlone)
		a.seconds(5)
		a.remove("cfg")
		a.seconds(8)
		if a.has("br.lan1") {
			t.Errorf("named %t: the cable went back next to a station that was still up", named)
		}
		a.remove("br.mesh0")
		a.until("the cable back", a.cableAlone)
		a.never()
	}
}

// A network reload puts the cable back while the watcher, or "mesh.sh
// release" after it was killed, waits for the station to go.
func TestMeshPutBackWhileWaiting(t *testing.T) {
	t.Parallel()
	for _, killed := range []bool{false, true} {
		a := startMeshAP(t, "cable", "parent", "noecho")
		a.until("the uplink", a.uplinkAlone)
		a.seconds(5)
		if killed {
			a.cmd.Process.Kill()
			a.cmd.Wait()
		}
		a.remove("cfg")
		if killed {
			a.start("release")
		}
		a.seconds(4)
		a.write("s/br.lan1", "in\n")
		a.seconds(4)
		if n := a.count("loops"); n > 1 || a.has("br.lan1") {
			t.Errorf("killed %t: a loop for %d s, want at most 1", killed, n)
		}
		a.remove("br.mesh0")
		a.until("the cable back", a.cableAlone)
	}
}

// The same with meshing switched off, and with the watcher stopped.
func TestMeshSwitchedOff(t *testing.T) {
	t.Parallel()
	for _, stop := range []bool{false, true} {
		a := startMeshAP(t, "cable", "parent", "noecho")
		a.until("the uplink", a.uplinkAlone)
		a.seconds(5)
		// the station goes down a little after the config
		a.failCommand("ip", `[ "$*" = "link set mesh0 down" ] && exit 0`)
		a.failCommand("wifi", `exit 0`)
		if stop {
			a.cmd.Process.Signal(syscall.SIGTERM)
		} else {
			os.Remove(filepath.Join(a.dir, "mesh.conf"))
		}
		a.until("the uplink out of the config", func() bool { return !a.has("cfg") })
		a.seconds(2)
		if a.has("br.lan1") {
			t.Errorf("stop %t: the cable went back next to a station that was still up", stop)
		}
		a.remove("br.mesh0")
		a.until("the cable back", a.cableAlone)
		a.never()
	}
}

// Stopped, and the cable does not go back in at once: It is tried again.
func TestMeshStoppedRestoreError(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "cable")
	a.until("the cable held", a.uplinkAlone)
	a.failCommand("ip", `if [ "$*" = "link set lan1 master br-lan" ] && [ ! -f "$S/error" ]; then
	touch "$S/error"
	exit 1
fi`)
	a.cmd.Process.Signal(syscall.SIGTERM)
	a.until("the cable back", func() bool { return a.has("error") && a.cableAlone() && !a.heldFile() })
}

// A held port that is gone from the AP does not stay in the list for good.
func TestMeshHeldPortGone(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t)
	a.until("the cable held", a.uplinkAlone)
	a.failCommand("ip", `case "$*" in *lan1*) exit 1;; esac`)
	os.RemoveAll(filepath.Join(a.dir, "net/lan1"))
	a.until("the list gone", func() bool { return !a.heldFile() })
}

// Nor is one that somebody else has put in another bridge. It stays there,
// also while netifd still lists it as a port of br-lan.
func TestMeshHeldPortMoved(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t)
	a.until("the cable held", a.uplinkAlone)
	a.failCommand("ip", `case "$*" in "link set lan1 "*) echo "$*" >> $S/taken;; esac`)
	a.write("s/br.lan1", "elsewhere\n")
	a.until("the list gone", func() bool { return !a.heldFile() })
	a.seconds(8)
	os.Remove(filepath.Join(a.dir, "mesh.conf"))
	a.until("the uplink gone", func() bool { return !a.has("cfg") && !a.has("br.mesh0") })
	a.seconds(8)
	if got := a.read("br.lan1"); got != "elsewhere\n" || a.has("taken") {
		t.Errorf("lan1 has state %q, touched by: %s", got, a.read("taken"))
	}
}

// One of two held ports is moved to another bridge: It stays there, and the one
// that the same network reload puts back into br-lan is taken out again.
func TestMeshOneOfTwoMoved(t *testing.T) {
	t.Parallel()
	a := newMeshAP(t, meshScript, "gw", "icmp", "parent", "noecho")
	if err := os.MkdirAll(filepath.Join(a.dir, "net/lan2"), 0o755); err != nil {
		t.Fatal(err)
	}
	a.write("net/lan2/carrier", "1\n")
	a.write("s/br.lan2", "in\n")
	a.start()
	a.until("both held", func() bool { return a.has("br.mesh0") && !a.has("br.lan1") && !a.has("br.lan2") })
	a.write("s/br.lan2", "in\n")
	a.write("s/br.lan1", "elsewhere\n")
	a.until("lan2 held again", func() bool { return !a.has("br.lan2") })
	a.seconds(5)
	if got := a.read("br.lan1"); got != "elsewhere\n" || !a.has("br.mesh0") {
		t.Errorf("lan1 has state %q, uplink up: %t", got, a.has("br.mesh0"))
	}
}

// lan and the held port move to one other bridge: The port next to the station
// is taken out, also when netifd says nothing any more, and by a new watcher
// that does not know the station yet.
func TestMeshMovedNextToStation(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"known", "silent", "new watcher"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			a := startMeshAP(t, "gw", "icmp", "parent", "noecho")
			a.write("s/br.phy0-ap0", "in\n")
			a.until("the uplink", a.uplinkAlone)
			a.seconds(5)
			if how == "new watcher" {
				syscall.Kill(-a.cmd.Process.Pid, syscall.SIGKILL)
				a.cmd.Wait()
			}
			if how == "silent" {
				a.write("s/noubus", "")
			}
			a.write("s/lan", "br-other\n")
			a.write("s/br.mesh0", "elsewhere\n")
			a.write("s/br.lan1", "elsewhere\n")
			if how == "new watcher" {
				a.start()
			}
			a.until("the port out", func() bool { return !a.has("br.lan1") })
			a.seconds(10)
			if n := a.count("pair"); n > 2 || a.has("br.lan1") || !a.has("br.mesh0") {
				t.Errorf("both bridged for %d s, port in a bridge: %t, uplink up: %t", n, a.has("br.lan1"), a.has("br.mesh0"))
			}
		})
	}
}

// The same for "mesh.sh release", while the station takes 8 s to go.
func TestMeshReleaseNextToStation(t *testing.T) {
	t.Parallel()
	a := newMeshAP(t, meshScript, "gw", "icmp", "parent", "noecho")
	a.write("s/wifi", "1 8\n")
	a.start()
	a.until("the uplink", a.uplinkAlone)
	a.seconds(5)
	syscall.Kill(-a.cmd.Process.Pid, syscall.SIGKILL)
	a.cmd.Wait()
	a.remove("cfg")
	a.write("s/setup", "8 0 0 0\n")
	a.write("s/lan", "br-other\n")
	a.write("s/br.mesh0", "elsewhere\n")
	a.write("s/br.lan1", "elsewhere\n")
	a.start("release")
	a.until("the uplink gone", func() bool { return !a.has("br.mesh0") })
	if n := a.count("pair"); n > 2 {
		t.Errorf("both bridged for %d s", n)
	}
}

// The master of a port cannot be read, of every one or only of the cable: The
// port is held and put back as one of br-lan.
// Regression guard: The script before this change passes it too.
func TestMeshMasterUnreadable(t *testing.T) {
	t.Parallel()
	for _, which := range []string{"every", "lan1"} {
		t.Run(which, func(t *testing.T) {
			t.Parallel()
			a := startMeshAP(t, "gw", "icmp", "parent", "noecho")
			if which == "every" {
				a.write("s/unread", "")
			} else {
				a.failCommand("readlink", `case "$1" in */br.lan1) exit 1;; esac`)
			}
			a.until("the uplink", a.uplinkAlone)
			a.seconds(5)
			a.reload()
			a.until("the cable out again", a.uplinkAlone)
			if n := a.count("pair"); n > 2 || !a.heldFile() {
				t.Errorf("both bridged for %d s, list: %t", n, a.heldFile())
			}
			a.write("s/cable", "")
			a.until("the cable alone", func() bool { return a.cableAlone() && !a.heldFile() })
		})
	}
}

// A bridge that filters VLANs: Its ports would lose them on the way out and
// in. Nothing is held, and a cable's link removes the uplink.
func TestMeshVLANFiltering(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "parent")
	a.write("s/vlans", "1\n")
	a.failCommand("ip", `case "$*" in *"lan1 nomaster") echo x >> $S/taken;; esac`)
	a.seconds(100)
	if a.has("joins") {
		t.Errorf("joined next to a cable:\n%s", a.read("log"))
	}
	a.link("lan1", false)
	a.until("the uplink", func() bool { return a.has("br.mesh0") })
	a.seconds(3)
	a.write("s/cable", "")
	a.link("lan1", true)
	a.until("the cable alone", a.cableAlone)
	if n := a.count("loops"); n > 1 || a.has("taken") {
		t.Errorf("a loop for %d s, want at most 1 as in 0.5.2. Port taken out: %t", n, a.has("taken"))
	}
}

// The log names the time the gateway was silent.
func TestMeshJoinLogTime(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "cable")
	a.seconds(10)
	from := a.count("clock")
	a.remove("gw")
	a.until("a try over the mesh", func() bool { return strings.Contains(a.read("log"), "joining") })
	took := a.count("clock") - from
	if !strings.Contains(a.read("log"), "6 times in a row (about 42 s)") || took < 36 || took > 48 {
		t.Errorf("silent for %d s, the log says:\n%s", took, a.read("log"))
	}
}

// The router is down for long, the cable is good. Without a parent in range
// each try takes the cable out for a minute, and the tries get rarer. With
// one, the probe comes back and ends the try.
func TestMeshRouterOutage(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		state           []string
		out600, out1200 int
	}{
		"no parent": {[]string{"cable"}, 200, 270},
		"parent":    {[]string{"cable", "parent"}, 25, 35},
		"no echo":   {[]string{"cable", "parent", "noecho"}, 240, 320},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := startMeshAP(t, c.state...)
			a.seconds(600)
			n600 := a.count("out")
			a.seconds(600)
			n1200 := a.count("out")
			t.Logf("cable out for %d of 600 s, %d of 1200 s, %d joins", n600, n1200, a.count("joins"))
			if n600 > c.out600 || n1200 > c.out1200 {
				t.Errorf("want at most %d and %d", c.out600, c.out1200)
			}
			a.never()
		})
	}
}

// No parent in range for long, so the uplink is given minutes to associate.
// A cable that gets link then is not kept out for that long.
func TestMeshCableAfterLongWait(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t)
	a.link("lan1", false)
	a.until("the fourth try", func() bool { return a.count("joins") == 4 })
	a.link("lan1", true)
	from := a.count("clock")
	a.until("the cable back", a.cableAlone)
	if n := a.count("clock") - from; n > 65 {
		t.Errorf("the cable was out for %d s", n)
	}
}

// An uplink that lasts ends the row of failed tries: The next silent gateway
// is not waited for longer and longer.
func TestMeshLastingUplinkResetsTries(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "parent")
	for try := 1; try <= 3; try++ {
		from := a.count("clock")
		a.until("the uplink", func() bool { return a.count("joins") == try && a.uplinkAlone() })
		if n := a.count("clock") - from; n > 100 {
			t.Errorf("try %d after %d s", try, n)
		}
		a.seconds(120)
		a.remove("parent")
		a.until("the uplink given up", a.cableAlone)
		a.write("s/parent", "")
	}
}

// The join is undone while its own Wi-Fi reload still runs: The status names
// no station yet, and one comes up a little later. The ports must wait.
func TestMeshJoinUndoneDuringSetup(t *testing.T) {
	t.Parallel()
	for _, stop := range []bool{false, true} {
		for _, d := range []int{0, 1, 2, 3, 5, 7} {
			t.Run(fmt.Sprintf("stop=%t/after=%d", stop, d), func(t *testing.T) {
				t.Parallel()
				a := startMeshAP(t, "gw", "icmp", "cable", "parent", "noecho")
				a.write("s/wifi", "6 2\n")
				a.remove("gw")
				a.until("a join", func() bool { return a.has("joins") })
				a.seconds(d)
				if stop {
					a.cmd.Process.Signal(syscall.SIGTERM)
				} else {
					a.write("s/gw", "")
				}
				a.until("the cable alone", a.cableAlone)
				if !stop {
					a.seconds(12)
				}
				a.never()
				if !a.cableAlone() {
					t.Errorf("not the cable alone:\n%s", a.read("log"))
				}
			})
		}
	}
}

// Between two reloads the status looks settled for a moment.
func TestMeshSettledForAMoment(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "cable", "parent", "noecho")
	a.write("s/wifi", "6 2\n")
	a.failCommand("jsonfilter", `case "$*" in *pending*) [ ! -f $S/cfg ] && [ ! -f $S/blip ] && { echo x > $S/blip; echo false; exit 0; };; esac`)
	a.remove("gw")
	a.until("a join", func() bool { return a.has("joins") })
	a.seconds(1)
	a.write("s/gw", "")
	a.until("the cable alone", a.cableAlone)
	a.seconds(12)
	if !a.has("blip") {
		t.Error("the moment was not seen")
	}
	a.never()
}

// Out of the config, but the status still names the station. It has lost its
// parent and may associate again.
func TestMeshStationNamedNotAssociated(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "cable", "parent", "noecho")
	a.until("the uplink", a.uplinkAlone)
	a.seconds(5)
	a.failCommand("jsonfilter", `case "$*" in *bridge-members*|*pending*) ;; *) [ -f $S/br.mesh0 ] && echo mesh0; exit 0;; esac`)
	a.failCommand("wifi", "exit 0")
	a.remove("parent")
	a.remove("cfg")
	a.seconds(10)
	a.write("s/parent", "")
	a.seconds(3)
	a.never()
	a.remove("br.mesh0")
	a.until("the cable alone", a.cableAlone)
}

// The other ways back to the cable, with a Wi-Fi reload that takes time.
func TestMeshSlowReload(t *testing.T) {
	t.Parallel()
	for name, state := range map[string][]string{
		"probe comes back": {"cable", "parent"},
		"no parent":        {"cable"},
		"no echo":          {"cable", "parent", "noecho"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := startMeshAP(t, state...)
			a.write("s/wifi", "6 4\n")
			for try := 1; try <= 2; try++ {
				a.until("a join", func() bool { return a.count("joins") == try })
				a.until("the cable alone", a.cableAlone)
			}
			a.seconds(12)
			a.never()
		})
	}
}

// A reload that got lost is asked for again, and the log says why the cable
// is still out.
func TestMeshReloadLost(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "cable", "parent", "noecho")
	a.until("the uplink", a.uplinkAlone)
	a.write("s/wifi", "6 2\n")
	a.failCommand("ip", `[ "$*" = "link set mesh0 down" ] && exit 0`)
	a.failCommand("wifi", `[ "$1" != done ] && [ ! -f $S/lost ] && { echo x > $S/lost; exit 0; }`)
	a.write("s/gw", "")
	a.until("the lost reload", func() bool { return a.has("lost") })
	a.until("the cable alone", a.cableAlone)
	if !strings.Contains(a.read("log"), "is not down yet") {
		t.Errorf("no word about the wait:\n%s", a.read("log"))
	}
	a.never()
}

// netifd does not answer when the watcher starts next to an uplink and a
// cable in the bridge: The bridge itself names the ports.
func TestMeshStatusSilentAtStart(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "noubus", "cfg", "br.mesh0", "cable", "parent")
	a.seconds(30)
	a.never()
	a.remove("noubus")
	a.until("the cable alone", a.cableAlone)
	a.never()
}

// Neither netifd nor the bridge names a port: No join, as nothing is held.
func TestMeshBridgeUnknown(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "parent", "noubus")
	a.failCommand("brif", "exit 0")
	a.seconds(60)
	if a.has("joins") {
		t.Error("joined without knowing the ports of the bridge")
	}
}

// Two ports, and the first does not leave the bridge.
func TestMeshDetachErrorFirstOfTwo(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "cable", "parent")
	os.Mkdir(filepath.Join(a.dir, "net/lan2"), 0o755)
	a.link("lan2", false)
	a.write("s/br.lan2", "in\n")
	a.failCommand("ip", `if [ "$*" = "link set lan1 nomaster" ]; then echo x >> $S/error; exit 1; fi`)
	a.remove("gw")
	a.until("failed detach", func() bool { return a.has("error") })
	a.seconds(10)
	if a.has("joins") || !a.has("br.lan2") {
		t.Errorf("joined: %t, the second port back: %t", a.has("joins"), a.has("br.lan2"))
	}
	a.never()
}

// Stopped while netifd does not answer: The station it had last is set down,
// and the ports wait, in the list, until it is known to be gone.
func TestMeshStoppedStatusSilent(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "cable", "parent", "noecho")
	a.until("the uplink", a.uplinkAlone)
	a.seconds(5)
	a.write("s/noubus", "")
	a.failCommand("ip", `[ "$*" = "link set mesh0 down" ] && echo x >> $S/down`)
	a.cmd.Process.Signal(syscall.SIGTERM)
	a.cmd.Wait()
	if !a.has("down") || a.has("br.lan1") || !a.heldFile() {
		t.Errorf("station set down: %t, cable in: %t, list: %t", a.has("down"), a.has("br.lan1"), a.heldFile())
	}
	a.remove("noubus")
	a.start("release")
	a.until("the cable alone", func() bool { return a.cableAlone() && !a.heldFile() })
	a.never()
}

// A new watcher finds a list and no uplink in the config, and a station that
// is still up and that the status does not name.
func TestMeshStartNextToStray(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "held", "br.mesh0", "cable", "parent")
	a.seconds(12)
	if a.has("br.lan1") {
		t.Error("the cable went back next to a station that was still up")
	}
	a.remove("br.mesh0")
	a.until("the cable alone", a.cableAlone)
	a.never()
}

// One probe that fails does not cost a mesh that works.
func TestMeshProbeFailsOnce(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "parent")
	a.failCommand("helper", `[ -f $S/glitch ] && { mv $S/glitch $S/glitched; exit 2; }`)
	a.until("the uplink", a.uplinkAlone)
	a.seconds(10)
	a.write("s/glitch", "")
	a.until("the failure", func() bool { return a.has("glitched") })
	a.seconds(60)
	if !a.uplinkAlone() || a.count("joins") != 1 {
		t.Errorf("the uplink did not stay:\n%s", a.read("log"))
	}
}

// The join takes the default route with it for a while.
func TestMeshRouteLostWhileMeshing(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "parent")
	a.until("a join", func() bool { return a.has("joins") })
	a.write("s/noroute", "")
	a.seconds(100)
	if !a.uplinkAlone() || a.count("joins") != 1 {
		t.Errorf("the uplink did not stay without a route:\n%s", a.read("log"))
	}
}

// Killed, and nothing starts the watcher again: "mesh.sh release" puts the
// cable back. Next to a watcher that runs it does nothing.
func TestMeshRelease(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "cable", "parent", "noecho", "gw", "icmp")
	a.failCommand("helper", "exit 1")
	a.remove("gw")
	a.until("the uplink", a.uplinkAlone)
	a.write("s/gw", "")
	a.start("release").Wait()
	if !a.uplinkAlone() {
		t.Error("the port of a running watcher was put back")
	}
	a.cmd.Process.Kill()
	a.cmd.Wait()
	if !a.heldFile() {
		t.Fatal("the held port is not in the list")
	}
	a.start("release").Wait()
	if !a.cableAlone() || a.heldFile() {
		t.Errorf("not the cable alone after a release:\n%s", a.read("log"))
	}
	a.never()
}

// uci cannot write: The uplink stays, the log says so once, and the Wi-Fi is
// not reloaded over and over.
func TestMeshConfigFull(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "parent")
	a.until("the uplink", a.uplinkAlone)
	a.write("s/full", "")
	n := a.count("reloads")
	a.failCommand("ip", `[ "$*" = "link set mesh0 down" ] && echo x >> $S/downs`)
	a.write("s/cable", "")
	a.seconds(200)
	if n := a.count("downs"); n < 2 || n > 5 {
		t.Errorf("the uplink was taken down %d times in 200 s, want about one a minute", n)
	}
	if got := strings.Count(a.read("log"), "could not be removed from the config"); got != 1 || strings.Contains(a.read("log"), "uplink removed") {
		t.Errorf("%d log lines, want 1 and no false one:\n%s", got, a.read("log"))
	}
	if a.count("reloads") != n || !a.uplinkAlone() {
		t.Errorf("%d more reloads, the uplink alone: %t", a.count("reloads")-n, a.uplinkAlone())
	}
	a.remove("full")
	from := a.count("clock")
	a.until("the cable alone", a.cableAlone)
	if n := a.count("clock") - from; n > 80 {
		t.Errorf("tried again after %d s", n)
	}
	a.never()
}

// The init scripts: "release" runs when the service has stopped and a list is
// there, never with a mesh.sh that does not know the word, and an uplink left
// in the config is removed at boot.
func TestMeshInitScripts(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	tools := meshTools(t, dir)
	put := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) string {
		b, _ := os.ReadFile(filepath.Join(dir, name))
		return string(b)
	}
	run := func(script string) {
		t.Helper()
		script = strings.NewReplacer("/etc/unifi-openwrt/", dir+"/", "/var/run/unifi-openwrt/", dir+"/").Replace(script)
		put("run.sh", "cd "+dir+"\n"+script+"\nwait\n")
		cmd := exec.Command("sh", filepath.Join(dir, "run.sh"))
		cmd.Env = []string{"PATH=" + tools}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	file := func(name string) string {
		b, err := os.ReadFile("../../packaging/files/etc/init.d/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if !strings.Contains(meshScript, `"$1" = release ]`) {
		t.Fatal("mesh.sh does not know release")
	}
	stopped := file("unifi-openwrt") + "\nservice_stopped\n"
	for name, script := range map[string]string{"init": stopped, "daemon": meshRelease} {
		for _, c := range []struct {
			mesh, list string
			want       bool
		}{
			{`if [ "$1" = release ]; then echo ran > ` + dir + `/ran; fi`, "lan1\n", true},
			{`echo ran > ` + dir + `/ran`, "lan1\n", false},
			{`if [ "$1" = release ]; then echo ran > ` + dir + `/ran; fi`, "", false},
		} {
			put("mesh.sh", "#!/bin/sh\n"+c.mesh+"\n")
			put("mesh.held", c.list)
			put("ran", "")
			run(script + "\ntrue")
			if got := read("ran") != ""; got != c.want {
				t.Errorf("%s with list %q and %q: ran %t, want %t", name, c.list, c.mesh, got, c.want)
			}
		}
	}
	early := file("unifi-openwrt-early")
	for section, want := range map[string]string{"wifi-iface": "-q delete wireless.unifi_mesh\ncommit wireless\n", "": ""} {
		put("calls", "")
		run(`uci() { case "$*" in *get*) echo ` + section + `;; *) echo "$*" >> calls;; esac; }` + "\n" + early + "\nboot\n")
		if got := read("calls"); got != want {
			t.Errorf("boot with %q in the config: %q", section, got)
		}
	}
	// before the network (START=20), and in every way to install
	if !strings.Contains(early, "\nSTART=19\n") {
		t.Error("the early script must run before the network")
	}
	for _, f := range []string{"install.sh", "openwrt/unifi-openwrt/Makefile", "../tools/mkapk.sh"} {
		b, err := os.ReadFile("../../packaging/" + f)
		if err != nil || !strings.Contains(string(b), "init.d/unifi-openwrt-early") {
			t.Errorf("%s does not install the early script (%v)", f, err)
		}
	}
}
