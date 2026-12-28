// SPDX-License-Identifier: GPL-2.0-or-later

//go:build unix && meshrepro

package openwrt

import "testing"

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
