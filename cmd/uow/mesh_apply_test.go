// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
	"github.com/antoniocosta/unifi-openwrt/internal/unifiapi"
)

// A controller disable must preserve the station. A local opt-out
// removes it even on a failed plan because the watcher won't be running.
// Only the AP commands are simulated. synctest advances the apply timers.
func TestMeshAfterApply(t *testing.T) {
	oldMesh, oldACL := meshUplink, aclsSynced
	oldTC, oldLimits, oldLast, oldIfs, oldAt := shapeUseTC, shapeLimits, shapeLast, shapedIfs, shapeAt
	t.Cleanup(func() {
		meshUplink, aclsSynced = oldMesh, oldACL
		shapeUseTC, shapeLimits, shapeLast, shapedIfs, shapeAt = oldTC, oldLimits, oldLast, oldIfs, oldAt
	})
	for _, tc := range []struct {
		name, fail, want          string
		change, logOnly, localOff bool
		empty                     bool // the AP reports no radios
	}{
		{name: "no changes", want: "plan disarm"},
		{name: "log only", change: true, logOnly: true, want: "plan"},
		{name: "plan failed", fail: "plan", want: "plan"},
		{name: "apply failed", change: true, fail: "apply", want: "plan apply rollback"},
		{name: "health failed", change: true, fail: "health", want: "plan apply rollback"},
		{name: "confirmation failed", change: true, fail: "confirm", want: "plan apply confirm"},
		{name: "confirmed", change: true, want: "plan apply confirm disarm"},
		{name: "local off", localOff: true, want: "plan remove"},
		{name: "local off and plan failed", localOff: true, fail: "plan", want: "plan remove"},
		{name: "no radios", change: true, empty: true, want: "plan"},
		{name: "local off and no radios", change: true, localOff: true, empty: true, want: "plan remove"},
		{name: "local off and log only", localOff: true, logOnly: true, want: "plan"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer resetWait()
			meshUplink = !tc.localOff
			cfg := "mesh.status=disabled\n"
			if tc.localOff {
				cfg = "mesh.status=enabled\n"
			}
			if tc.change {
				cfg += "system.timezone=UTC0\n"
			}
			path := filepath.Join(t.TempDir(), "system_cfg.txt")
			if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
				t.Fatal(err)
			}
			var events []string
			var applied bool
			ap := openwrt.NewFuncClient(func(cmd string, _ []byte) ([]byte, error) {
				event := ""
				var out string
				switch {
				case cmd == openwrt.CollectScript():
					if tc.empty {
						return []byte("=== board\n{}\n=== wstatus\n{}\n"), nil
					}
					return []byte("=== board\n{}\n=== wstatus\n{\"radio0\":{\"up\":true,\"config\":{\"band\":\"2g\"},\"interfaces\":[]}}\n=== devphy\nradio0 phy0\n"), nil
				case strings.Contains(cmd, "/etc/unifi-openwrt/users"):
					return []byte("done"), nil
				case strings.HasPrefix(cmd, "uci show wireless;"):
					if len(events) > 0 { // plan again after confirmation
						return []byte("system.@system[0].timezone='UTC0'\n"), nil
					}
					event = "plan"
					out = "system.@system[0]=system\nsystem.@system[0].timezone='GMT0'\n"
				case strings.HasPrefix(cmd, "ubus call network.wireless status"):
					if applied && tc.fail == "health" {
						return nil, errors.New("radio unavailable")
					}
					return []byte(`{"radio0":{"up":true,"interfaces":[{"ifname":"phy0-ap0","config":{"mode":"ap"}}]}}`), nil
				case strings.Contains(cmd, "echo applied"):
					applied = true
					event, out = "apply", "applied"
				case strings.Contains(cmd, "touch /var/run/unifi-openwrt/ok-"):
					event = "confirm"
					if strings.Contains(cmd, ".pre-unifi-") {
						event = "rollback"
					}
				case strings.Contains(cmd, "uci delete wireless.unifi_mesh"):
					event = "remove"
				case strings.Contains(cmd, "/mesh.disabled"):
					event = "disarm"
				default:
					return nil, nil
				}
				events = append(events, event)
				if event == tc.fail {
					return nil, errors.New("simulated failure")
				}
				return []byte(out), nil
			})
			guests, _ := newGuestRuntime(t, !tc.logOnly)
			guests.ap, guests.session.StateDir = ap, filepath.Dir(path)
			synctest.Test(t, func(t *testing.T) {
				syncAP(ap, guests, path, !tc.logOnly, nil, unifiapi.Health{}, "", nil)
			})
			if got := strings.Join(events, " "); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
