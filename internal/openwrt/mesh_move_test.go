// SPDX-License-Identifier: GPL-2.0-or-later

//go:build unix

package openwrt

import "testing"

// A network reload leaves lan1 out of every bridge. lan10 still belongs
// to br-lan.
func TestMeshPortRemovedWhileHeld(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "parent")
	a.until("the cable held", a.uplinkAlone)
	a.write("s/members", "lan10\nphy0-ap0\n")
	a.write("mesh.conf", "")
	a.until("the uplink down and the held list cleared", func() bool {
		return !a.has("br.mesh0") && !a.has("cfg") && !a.heldFile()
	})
	if got := a.read("br.lan1"); got != "" {
		t.Errorf("after mesh stopped, lan1 has state %q, want no bridge", got)
	}
}

// The init script runs "mesh.sh release" for ports left by a killed watcher.
func TestMeshReleaseMembers(t *testing.T) {
	t.Parallel()
	t.Run("empty", func(t *testing.T) {
		a := newMeshAP(t, meshScript, "held", "members")
		if err := a.start("release").Wait(); err != nil {
			t.Fatal(err)
		}
		if a.has("br.lan1") || a.heldFile() {
			t.Error("lan1 should be detached and forgotten")
		}
	})
	t.Run("empty status with a configured cable", func(t *testing.T) {
		a := newMeshAP(t, meshScript, "held", "members")
		a.write("s/conf.lan1", "br-lan\n")
		if err := a.start("release").Wait(); err != nil {
			t.Fatal(err)
		}
		if !a.cableAlone() || a.heldFile() {
			t.Error("lan1 did not go back into br-lan")
		}
	})
	t.Run("unavailable", func(t *testing.T) {
		a := newMeshAP(t, meshScript, "held", "unavailable")
		a.failCommand("ubus", `[ "$2" = network.device ] && [ -f $S/unavailable ] && exit 1`)
		if err := a.start("release").Wait(); err != nil {
			t.Fatal(err)
		}
		if a.has("br.lan1") || !a.heldFile() {
			t.Fatal("lan1 should stay out and on the held list until netifd answers")
		}
		a.remove("unavailable")
		if err := a.start("release").Wait(); err != nil {
			t.Fatal(err)
		}
		if !a.cableAlone() || a.heldFile() {
			t.Error("lan1 did not go back into br-lan")
		}
	})
}

// A network reload moves a held port to another bridge while the station
// stays up. Let nomaster detach it from whichever bridge owns it.
func TestMeshPortReassignedWhileHeld(t *testing.T) {
	a := startMeshAP(t, "parent")
	a.until("the cable held", a.uplinkAlone)
	a.failCommand("jsonfilter", `case "$*" in *bridge-members*) echo phy0-ap0; exit 0;; esac`)
	a.write("s/br.lan1", "elsewhere\n")
	a.seconds(8)
	if got := a.read("br.lan1"); got != "elsewhere\n" {
		t.Errorf("while meshing, lan1 left its new bridge (state %q)", got)
	}
	a.write("mesh.conf", "")
	a.until("the uplink down and the held list cleared", func() bool {
		return !a.has("br.mesh0") && !a.has("cfg") && !a.heldFile()
	})
	if got := a.read("br.lan1"); got != "elsewhere\n" {
		t.Errorf("after mesh stopped, lan1 has state %q, want elsewhere", got)
	}
}
