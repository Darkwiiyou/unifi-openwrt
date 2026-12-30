// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
	"github.com/antoniocosta/unifi-openwrt/internal/translate"
	"github.com/antoniocosta/unifi-openwrt/internal/unifiapi"
)

func (a *fakeGuestAP) WifiState() (*openwrt.WifiState, error) {
	a.reads++
	if a.wifiErr != nil {
		return nil, a.wifiErr
	}
	wifi := a.wifi
	if wifi == nil {
		wifi = []string{"g Guests phy0-ap0"}
	}
	uci, js := wifiReading(wifi)
	return openwrt.ParseWifiState(uci + "=== status\n" + js)
}

// wifiReading builds a reading from "<section> <ssid> <interface>". An interface "-" is one that netifd
// has not named yet, "off" a disabled section, "off:<name>" one that is
// disabled in UCI while netifd still reports it.
func wifiReading(wifi []string) (uci, status string) {
	var ids string
	var ifs []string
	for _, l := range wifi {
		f := strings.Fields(l)
		ids += f[0] + "\n"
		uci += fmt.Sprintf("wireless.%[1]s=wifi-iface\nwireless.%[1]s.device='radio0'\nwireless.%[1]s.mode='ap'\nwireless.%[1]s.ssid='%[2]s'\n", f[0], f[1])
		name, off := strings.CutPrefix(f[2], "off")
		if off {
			uci += "wireless." + f[0] + ".disabled='1'\n"
		}
		if name != "" {
			ifs = append(ifs, fmt.Sprintf(`{"section":%q,"ifname":%q,"config":{"mode":"ap","ssid":%q}}`, f[0], strings.Trim(name, ":-"), f[1]))
		}
	}
	return uci + "=== ids\n" + ids, `{"radio0":{"up":true,"config":{"band":"2g"},"interfaces":[` + strings.Join(ifs, ",") + `]}}`
}

func (a *fakeGuestAP) SetGuestIfs(ifs []string, forget bool) error {
	what := "names "
	if forget {
		what = "forget, names "
	}
	a.calls = append(a.calls, what+strings.Join(ifs, " "))
	return a.setErr
}

func (a *fakeGuestAP) GuestBridge() bool { return !a.noBridge }

func (a *fakeGuestAP) GuestTable() (bool, []string, error) { return false, nil, nil }

func (a *fakeGuestAP) CloseGuest(ifs []string) error {
	a.calls = append(a.calls, "close "+strings.Join(ifs, " "))
	return nil
}

func (a *fakeGuestAP) want(t *testing.T, what string, want ...string) {
	t.Helper()
	if !slices.Equal(a.calls, want) {
		t.Errorf("%s: %q, want %q", what, a.calls, want)
	}
	a.calls = nil
}

// guestTest is a runtime without a portal, so without a socket.
func guestTest(t *testing.T, wifi ...string) (*guestRuntime, *fakeGuestAP) {
	t.Helper()
	r, ap := newGuestRuntime(t, true)
	r.portal, ap.wifi = nil, wifi
	cfg, _, _ := strings.Cut(guestConfig, "redirector.")
	if err := os.WriteFile(filepath.Join(r.session.StateDir, "system_cfg.txt"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	captureLog(t)
	var slept time.Duration
	now, sleep = func() time.Time { return time.Now().Add(slept) }, func(d time.Duration) { slept += d }
	t.Cleanup(func() { now, sleep = time.Now, time.Sleep })
	return r, ap
}

func plan1(ops ...translate.Op) *translate.Result { return &translate.Result{Ops: ops} }

func setOp(key, value string) translate.Op { return translate.Op{Key: "wireless." + key, Value: value} }

var newGuestOps = []translate.Op{setOp("unifi_radio0_1", "wifi-iface"), setOp("unifi_radio0_1.device", "radio0"),
	setOp("unifi_radio0_1.mode", "ap"), setOp("unifi_radio0_1.ssid", "Guests")}

// The rules are loaded before the apply, for the name the new WLAN gets.
// When it comes up as foreseen nothing changes any more.
func TestGuestRulesBeforeApply(t *testing.T) {
	r, ap := guestTest(t, "a Home phy0-ap0")
	r.before(plan1(newGuestOps...))
	ap.want(t, "before the apply", "load phy0-ap1")
	ap.wifi = []string{"a Home phy0-ap0", "unifi_radio0_1 Guests -"} // Apply returns with UCI changed
	r.follow(time.Second)
	ap.wifi = []string{"a Home phy0-ap0", "unifi_radio0_1 Guests phy0-ap1"}
	r.follow(time.Second)
	ap.want(t, "while the Wi-Fi starts")
	r.before(plan1(setOp("a.isolate", "1")))
	ap.want(t, "an apply that renames nothing")
}

// A guest WLAN is switched on in front of an ordinary one, which moves up.
// Both names have rules while netifd reports the old ones. After that the
// ordinary WLAN's name has none.
func TestGuestFollowsReload(t *testing.T) {
	r, ap := guestTest(t, "a Home phy0-ap0", "g Guests phy0-ap1", "b IoT phy0-ap2")
	r.sync()
	ap.want(t, "start", "load phy0-ap1")
	r.before(plan1(setOp("a.disabled", "1")))
	ap.want(t, "before", "load phy0-ap0 phy0-ap1")
	applied := r.guests
	ap.wifi = []string{"a Home off:phy0-ap0", "g Guests phy0-ap1", "b IoT phy0-ap2"}
	r.follow(time.Second)
	ap.want(t, "netifd reports the old names")
	ap.wifi = []string{"a Home off", "g Guests phy0-ap1", "b IoT phy0-ap2"}
	r.follow(time.Second)
	ap.want(t, "some of the old names are left")
	ap.wifi = []string{"a Home off", "g Guests phy0-ap0", "b IoT phy0-ap1"}
	r.follow(guestCalm)
	ap.want(t, "the kernel can still have the old names")
	r.follow(time.Second)
	ap.want(t, "the ordinary WLAN has a guest's old name", "names phy0-ap0")
	// a rollback gives the old name back
	r.restore(applied)
	ap.want(t, "before the rollback", "names phy0-ap0 phy0-ap1")
	// a name that nobody foresaw
	ap.wifi = []string{"a Home phy0-ap0", "g Guests guest0", "b IoT phy0-ap1"}
	r.follow(time.Second)
	ap.want(t, "another name", "forget, names guest0 phy0-ap0 phy0-ap1", "load guest0 phy0-ap0 phy0-ap1")
	// it is not as numbered, so only the end of the wait gives names up
	r.settleBy = now()
	r.follow(time.Second)
	ap.want(t, "the wait is over", "names guest0")
}

// Names that change without the daemon are followed from tick.
func TestGuestFollowsInTick(t *testing.T) {
	r, ap := guestTest(t, "g Guests phy0-ap0")
	r.sync()
	ap.calls = nil
	ap.wifi = []string{"a Home phy0-ap0", "g Guests phy0-ap1"}
	r.tick()
	ap.want(t, "too soon")
	r.nextLook = time.Time{}
	r.tick()
	ap.want(t, "renamed", "forget, names phy0-ap0 phy0-ap1", "load phy0-ap0 phy0-ap1", "load phy0-ap0 phy0-ap1")
	sleep(guestCalm)
	r.tick()
	ap.want(t, "the old name goes", "names phy0-ap1", "load phy0-ap1")
	r.nextLook = time.Time{}
	r.tick()
	ap.want(t, "no change")
}

// When the AP cannot be read, rules of the same settings stay. Without them
// the known guest interfaces are cut off. Both are tried again.
func TestGuestClosedWhenUnreadable(t *testing.T) {
	r, ap := guestTest(t, "a Home phy0-ap0", "g Guests phy0-ap1")
	r.sync()
	ap.calls = nil
	ap.wifiErr = errors.New("no ubus")
	r.sync()
	ap.want(t, "the rules are in force")
	r.afterReboot()
	ap.want(t, "the reboot took the rules away", "close phy0-ap1")
	ap.wifiErr = nil
	r.tick()
	ap.want(t, "too soon")
	r.nextLook = time.Time{}
	r.tick()
	ap.want(t, "readable again", "load phy0-ap1")

	// other settings that cannot be brought in force
	path := filepath.Join(r.session.StateDir, "system_cfg.txt")
	b, _ := os.ReadFile(path)
	os.WriteFile(path, append(b, "ipset.1.name=guest_restricted\nipset.1.entry.1.value=192.0.2.0/24\n"...), 0o600)
	ap.collectErr = errors.New("no ubus")
	r.sync()
	ap.want(t, "new settings", "close phy0-ap1")
}

// A retry that cannot read the AP leaves the portal open only while the rules
// are those of the controller's settings.
func TestGuestRetryOtherSettings(t *testing.T) {
	for _, other := range []bool{false, true} {
		r, ap := guestTest(t, "g Guests phy0-ap0")
		path := filepath.Join(r.session.StateDir, "system_cfg.txt")
		os.WriteFile(path, []byte(guestConfig), 0o600)
		r.session.S.SystemCfgN = 1
		r.sync()
		if other {
			os.WriteFile(path, []byte(guestConfig+"ipset.1.name=guest_restricted\nipset.1.entry.1.value=192.0.2.0/24\n"), 0o600)
		}
		ap.collectErr = errors.New("no ubus")
		r.syncGuests(true)
		if open := len(r.ifaces) > 0; open == other {
			t.Errorf("other settings %v: the portal is open: %v", other, open)
		}
	}
}

// Radios without a wifi-device are a failed reading, not an AP without guest
// WLANs. before keeps the names that are in the rules.
func TestGuestKeepsWhatItKnows(t *testing.T) {
	r, ap := guestTest(t, "g Guests phy0-ap0")
	r.sync()
	r.guests = []string{"phy0-ap0", "phy0-ap7"}
	ap.calls = nil
	r.before(plan1(setOp("a", "wifi-iface"), setOp("a.device", "radio0"), setOp("a.ssid", "Guests")))
	ap.want(t, "before", "load phy0-ap0 phy0-ap1 phy0-ap7")
	ap.noDevice = true
	r.sync()
	ap.want(t, "radios not known")
	if !r.failing || len(r.sections) == 0 {
		t.Error("taken for a reading")
	}
}

// The main loop goes on with guest WLANs that were kept off.
func TestGuestDueInMainLoop(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`\n\t\tif ap != nil && guests\.due\(\) \{\s+resyncAP\(ap, &guests, `).Match(b) {
		t.Fatal("the main loop does not ask due")
	}
}

// A guest WLAN in a section without a name is switched off before a section
// ahead of it is deleted, as that changes its number.
func TestGuestKeptOffBeforeDeletion(t *testing.T) {
	r, ap := guestTest(t, "unifi_radio0_1 Home phy0-ap0", "@wifi-iface[1] Guests phy0-ap1")
	ap.setErr = openwrt.ErrGuestOpen
	p := plan1(translate.Op{Key: "wireless.unifi_radio0_1", Del: true})
	if !r.before(p) || len(p.Ops) != 2 || p.Ops[0].Key != "wireless.@wifi-iface[1].disabled" {
		t.Errorf("%v", p.Ops)
	}
}

// Rules that fail to load are tried again: With the next reading during an
// apply, and every 30 seconds after it, also when nothing could be cut off.
func TestGuestLoadRetry(t *testing.T) {
	for _, fail := range []error{errors.New("nft: busy"), openwrt.ErrGuestOpen} {
		r, ap := guestTest(t, "g Guests phy0-ap0")
		ap.setErr = fail
		r.before(plan1())
		r.follow(time.Second)
		r.sync()
		ap.want(t, "failing", "load phy0-ap0", "load phy0-ap0", "load phy0-ap0")
		for range 3 {
			if d := r.nextLook.Sub(now()); d < guestRetry-time.Second || d > guestRetry {
				t.Errorf("%v: tried again in %v", fail, d)
			}
			r.nextLook = time.Time{}
			r.tick()
			ap.want(t, "still failing", "load phy0-ap0")
		}
		ap.setErr, r.nextLook = nil, time.Time{}
		r.tick()
		ap.want(t, "again", "load phy0-ap0")
		r.nextLook = time.Time{}
		r.tick()
		r.follow(time.Second)
		ap.want(t, "done")
		// the rules are gone: Load them all
		ap.setErr = errors.New("nft: no such table")
		ap.wifi = []string{"a Home phy0-ap0", "g Guests phy0-ap1"}
		r.follow(time.Second)
		ap.want(t, "no table", "forget, names phy0-ap0 phy0-ap1", "load phy0-ap0 phy0-ap1")
	}
}

// The guest WLAN reuses an ordinary one's section, and the apply is rolled
// back. The ordinary WLAN has no guest rules then.
func TestGuestSectionReusedRollback(t *testing.T) {
	r, ap := guestTest(t, "unifi_radio0_1 IoT phy0-ap0")
	r.sync()
	ap.calls = nil
	r.before(plan1(setOp("unifi_radio0_1.ssid", "Guests")))
	ap.want(t, "before", "load phy0-ap0")
	applied := r.guests
	ap.wifi = []string{"unifi_radio0_1 Guests phy0-ap0"}
	r.follow(time.Second)
	r.restore(applied)
	ap.wifi = []string{"unifi_radio0_1 IoT phy0-ap0"}
	r.follow(guestCalm + time.Second)
	ap.want(t, "rolled back", "names ")
	r.sync()
	for range 5 {
		r.nextLook = time.Time{}
		r.tick()
	}
	if len(r.guests) != 0 {
		t.Errorf("guest rules on %v", r.guests)
	}
}

// Without a guest WLAN the names are not read and nothing is cut off.
func TestGuestNone(t *testing.T) {
	r, ap := guestTest(t, "g Guests phy0-ap0")
	path := filepath.Join(r.session.StateDir, "system_cfg.txt")
	os.WriteFile(path, []byte("wireless.1.ssid=Guests\nwireless.1.devname=ath0\naaa.1.devname=ath0\n"), 0o600)
	r.before(plan1(newGuestOps...))
	r.sync()
	r.follow(time.Second)
	r.nextLook = time.Time{}
	r.tick()
	ap.want(t, "no guest WLAN", "load ")
	if ap.reads != 0 {
		t.Errorf("%d readings", ap.reads)
	}
}

// syncAP on a stand-in for the whole AP, which records what matters in order.
func TestGuestRulesInSyncAP(t *testing.T) {
	home, guest := "unifi_radio0_2 Home phy0-ap0", "unifi_radio0_1 Guests phy0-ap1"
	add := [][]string{{home}, {home, guest}}
	// the first WLAN goes, the others move up
	move := [][]string{{"a Old phy0-ap0", guest, "unifi_radio0_2 Home phy0-ap2"}, {"a Old off", "unifi_radio0_1 Guests phy0-ap0", "unifi_radio0_2 Home phy0-ap1"}}
	for _, tc := range []struct {
		name              string
		noRules, noBridge bool
		sick              bool
		wifi              [][]string // before and after the apply
		want              []string
	}{
		{"healthy", false, false, false, add, []string{`rules "phy0-ap1"`, "schedules", "apply"}},
		{"rolled back", false, false, true, move, []string{`rules "phy0-ap0", "phy0-ap1"`, "schedules", "apply",
			`names "phy0-ap0"`, `names "phy0-ap0" "phy0-ap1"`, "rollback", `names "phy0-ap1"`}},
		{"no rules", true, false, false, add, []string{"schedules", "apply"}},
		{"no kmod-nft-bridge", true, true, false, add, []string{"schedules", "apply"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := guestTest(t)
			path := filepath.Join(r.session.StateDir, "system_cfg.txt")
			os.WriteFile(path, []byte(strings.Replace(guestConfig[:strings.Index(guestConfig, "redirector.")], "ath0\naaa", "ath0\nwireless.1.security=none\naaa", 1)+
				"radio.1.phyname=wifi0\nradio.1.ieee_mode=11nght20\naaa.1.wpa=0\nwireless.2.ssid=Home\nwireless.2.parent=wifi0\nwireless.2.devname=ath1\naaa.2.devname=ath1\naaa.2.wpa=0\n"), 0o600)
			wifi := tc.wifi[0]
			var steps []string
			var rules string
			ap := openwrt.NewFuncClient(func(cmd string, stdin []byte) ([]byte, error) {
				uci, status := wifiReading(wifi)
				uci = "wireless.radio0=wifi-device\nwireless.radio0.band='2g'\n" + uci
				switch {
				case strings.Contains(cmd, "=== ids"):
					return []byte(uci + "=== status\n" + status), nil
				case strings.HasPrefix(cmd, "uci show wireless"):
					uci, _, _ = strings.Cut(uci, "=== ids")
					return []byte(uci), nil
				case strings.Contains(cmd, "=== devphy"):
					return []byte("=== board\n{}\n=== wstatus\n" + status + "\n=== devphy\nradio0 phy0\n"), nil
				case strings.Contains(cmd, `echo "=== hostapd"`):
					if tc.sick {
						status = strings.Replace(status, `"up":true`, `"up":false`, 1)
					}
					return []byte(status), nil
				case strings.Contains(cmd, "nft_meta_bridge"):
					return []byte(map[bool]string{false: "yes\n"}[tc.noBridge]), nil
				case strings.Contains(string(stdin), "set guest_ifs"):
					_, rules, _ = strings.Cut(string(stdin), "set guest_ifs { type ifname; elements = { ")
					rules, _, _ = strings.Cut(rules, " }")
				case cmd == "nft -f -" && strings.Contains(string(stdin), "guest_ifs"):
					var names string
					for _, l := range strings.Split(string(stdin), "\n") {
						if _, n, ok := strings.Cut(l, "guest_ifs { "); ok {
							names += " " + strings.TrimSuffix(n, " }")
						}
					}
					steps = append(steps, "names"+names)
				case strings.Contains(cmd, "nft -f /var/run"):
					if tc.noRules {
						return nil, errors.New("nft: busy")
					}
					steps = append(steps, "rules "+rules)
				case strings.Contains(cmd, "schedule.sh.new"):
					steps = append(steps, "schedules")
				case strings.Contains(cmd, "uci batch"):
					steps = append(steps, "apply")
					wifi = tc.wifi[1]
					return []byte("applied\n"), nil
				case strings.Contains(cmd, "for p in wireless system network"):
					steps = append(steps, "rollback")
					wifi = tc.wifi[0]
				}
				return nil, nil
			})
			r.ap = ap
			syncAP(ap, r, path, true, nil, unifiapi.Health{}, "", nil)
			if !slices.Equal(steps, tc.want) {
				t.Errorf("%q, want %q", steps, tc.want)
			}
		})
	}
}
