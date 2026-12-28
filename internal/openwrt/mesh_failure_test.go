// SPDX-License-Identifier: GPL-2.0-or-later

//go:build meshrepro

package openwrt

import (
	"os"
	"path/filepath"
	"strings"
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
	a := startMeshAP(t, "gw", "icmp", "cable", "parent")
	a.failCommand("helper", `if [ -f "$S/cfg" ]; then touch "$S/error"; exit 2; fi`)
	a.remove("gw")
	a.until("probe error", func() bool { return a.has("error") })
	a.seconds(18)
	if n := a.count("loops"); n != 0 {
		t.Errorf("both paths bridged for %d passes after wire-probe exited 2\n%s", n, a.read("log"))
	}
}

func TestMeshDetachError(t *testing.T) {
	a := startMeshAP(t, "gw", "icmp", "cable", "parent")
	a.failCommand("ip", `if [ "$*" = "link set lan1 nomaster" ]; then touch "$S/error"; exit 1; fi`)
	a.remove("gw")
	a.until("failed detach", func() bool { return a.has("error") })
	a.seconds(6)
	if a.has("joins") {
		t.Errorf("joined while lan1 was still bridged, passes with both paths up: %d", a.count("loops"))
	}
}

func TestMeshRestoreError(t *testing.T) {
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
	a := startMeshAP(t, "gw", "parent")
	a.write("net/lan1/carrier", "0\n")
	a.write("mesh.conf", "MESH_SSID=x\nMESH_PSK=x\nMESH_RADIO=radio1\nMESH_UOW=\n")
	a.until("wireless uplink", func() bool { return a.has("br.mesh0") })
	a.seconds(3)
	a.write("s/cable", "")
	a.write("net/lan1/carrier", "1\n")
	a.seconds(315) // include the slow ping retry
	if a.has("br.lan1") && a.has("br.mesh0") {
		t.Errorf("both paths still bridged after %d passes on the same LAN", a.count("loops"))
	}
}
