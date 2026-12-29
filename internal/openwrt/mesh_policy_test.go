// SPDX-License-Identifier: GPL-2.0-or-later

//go:build unix

package openwrt

import (
	"os"
	"path/filepath"
	"testing"
)

// The controller's policy (mesh.disabled) stops new joins and nothing else.
// What a cable does to the uplink is the same with either policy, and so is a
// missing config, which only mesh_uplink off brings about: The uplink goes.
func TestMeshWatcherPolicy(t *testing.T) {
	t.Parallel()
	const (
		none      = "no cable"
		leads     = "cable to the gateway"
		elsewhere = "cable elsewhere" // it has link, and no gateway answers
	)
	for _, tc := range []struct {
		policy, cable     string
		sta, link         bool
		joins, uplink, in bool // a join, and at the end: the uplink, lan1 bridged
	}{
		{"missing", none, true, true, false, false, true},
		{"missing", none, true, false, false, false, true},
		{"disabled", none, true, true, false, true, false},
		{"disabled", none, true, false, false, true, false},
		{"disabled", none, false, true, false, false, true},
		{"disabled", leads, true, true, false, false, true},
		{"disabled", leads, false, true, false, false, true},
		{"disabled", elsewhere, true, true, false, true, false},
		{"disabled", elsewhere, true, false, false, false, true},
		{"disabled", elsewhere, false, true, false, false, true},
		{"enabled", leads, true, true, false, false, true},
		{"enabled", none, false, true, true, true, false},
		{"enabled", none, true, true, false, true, false},
		{"enabled", none, true, false, true, true, false},
		{"enabled", elsewhere, false, true, true, true, false},
	} {
		name := tc.policy + "/" + tc.cable
		if tc.sta {
			name += "/uplink"
		}
		if tc.link {
			name += "/parent"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			state := []string{"gw", "icmp"}
			if tc.link {
				state = append(state, "parent")
			}
			if tc.cable == leads {
				state = append(state, "cable")
			}
			a := newMeshAP(t, meshScript, state...)
			if tc.cable == none {
				a.link("lan1", false)
			}
			if tc.sta { // the watcher starts next to an uplink, with the ports held
				a.write("s/cfg", "")
				a.write("s/br.mesh0", "in\n")
				a.remove("br.lan1")
				if err := os.Mkdir(filepath.Join(a.dir, "run"), 0o700); err != nil {
					t.Fatal(err)
				}
				a.write("run/mesh.held", "lan1\n")
			}
			switch tc.policy {
			case "missing":
				os.Remove(filepath.Join(a.dir, "mesh.conf"))
			case "disabled":
				a.write("mesh.disabled", "")
			}
			a.start()
			a.seconds(100)
			if tc.uplink {
				a.until("the uplink", func() bool { return a.has("cfg") && a.has("br.mesh0") })
			}
			if a.has("joins") != tc.joins || a.has("cfg") != tc.uplink || a.has("br.mesh0") != tc.uplink || a.has("br.lan1") != tc.in {
				t.Errorf("joined %t, uplink %t, lan1 bridged %t:\n%s", a.has("joins"), a.has("cfg"), a.has("br.lan1"), a.read("log"))
			}
			a.never()
		})
	}
}

// The policy changes under a running watcher: Disarmed, the uplink stays while
// no cable is there and is not added again after one. Armed again, it is.
func TestMeshDisarmedAndArmed(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "cable", "parent")
	a.link("lan1", false)
	a.until("the uplink", a.uplinkAlone)
	a.write("mesh.disabled", "")
	a.seconds(100)
	if !a.uplinkAlone() || a.count("joins") != 1 {
		t.Fatalf("disarming took the uplink away:\n%s", a.read("log"))
	}
	a.link("lan1", true)
	a.until("the cable alone", a.cableAlone)
	a.link("lan1", false)
	a.seconds(100)
	if a.count("joins") != 1 || a.has("cfg") {
		t.Fatalf("joined while disarmed:\n%s", a.read("log"))
	}
	os.Remove(filepath.Join(a.dir, "mesh.disabled"))
	a.until("the uplink again", a.uplinkAlone)
	a.never()
}
