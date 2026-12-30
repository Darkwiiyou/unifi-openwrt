// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/antoniocosta/unifi-openwrt/internal/translate"
)

// wifiState builds a reading. A section is "<name> <device> <ssid>
// <interface> [<ssid on the air>]": "-" for one that netifd has not named,
// "off" for a disabled one, "off:<interface>" while netifd still has it. UCI
// does not have a section "gone:<name>".
func wifiState(t *testing.T, extra string, secs ...string) *WifiState {
	t.Helper()
	uci, ids := "wireless.radio0=wifi-device\nwireless.radio1=wifi-device\n"+extra, ""
	ifs := map[string][]string{}
	for n, s := range secs {
		f := strings.Fields(s)
		id, gone := strings.CutPrefix(f[0], "gone:")
		if strings.HasPrefix(id, "@") {
			id = fmt.Sprintf("cfg%02d3579", n) // as uci -X and netifd have it
		}
		if gone {
			ifs[f[1]] = append(ifs[f[1]], fmt.Sprintf(`{"section":%q,"ifname":%q,"config":{"mode":"ap","ssid":%q}}`, id, f[3], f[2]))
			continue
		}
		ids += id + "\n"
		uci += fmt.Sprintf("wireless.%[1]s=wifi-iface\nwireless.%[1]s.device='%[2]s'\nwireless.%[1]s.mode='ap'\nwireless.%[1]s.ssid='%[3]s'\n", f[0], f[1], strings.ReplaceAll(f[2], "'", `'\''`))
		name, off := strings.CutPrefix(f[3], "off")
		if off {
			uci += "wireless." + f[0] + ".disabled='1'\n"
		}
		if off && name == "" {
			continue
		}
		ifs[f[1]] = append(ifs[f[1]], fmt.Sprintf(`{"section":%q,"ifname":%q,"config":{"mode":"ap","ssid":%q}}`, id, strings.Trim(name, ":-"), append(f, f[2])[4]))
	}
	w, err := ParseWifiState(uci + "=== ids\n" + ids + "=== status\n" + fmt.Sprintf(`{"radio0":{"interfaces":[%s]},"radio1":{"interfaces":[%s]}}`, strings.Join(ifs["radio0"], ","), strings.Join(ifs["radio1"], ",")))
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// numbered: phy0-ap0 to phy0-ap15 without those left out.
func numbered(without ...int) []string {
	var out []string
	for i := range maxAPs {
		if !slices.Contains(without, i) {
			out = append(out, fmt.Sprint("phy0-ap", i))
		}
	}
	return uniq(out)
}

var (
	testPhys  = map[string]string{"radio0": "phy0", "radio1": "phy1"}
	testGuest = []translate.VAP{{SSID: "Guest", Device: "radio0"}}
)

func TestGuestIfnames(t *testing.T) {
	sched := []translate.VAP{{SSID: "Guest", Device: "radio0", Scheduled: true}}
	joe := []translate.VAP{{SSID: "Joe's", Device: "radio0"}}
	for _, tc := range []struct {
		name           string
		secs           []string
		guests         []translate.VAP
		live, foreseen []string
		settled        bool
	}{
		{"on the air", []string{"a radio0 Home phy0-ap0", "g radio0 Guest phy0-ap1"}, testGuest, []string{"phy0-ap1"}, nil, true},
		{"on one of two radios", []string{"g radio0 Guest phy0-ap0", "h radio1 Guest phy1-ap0"}, testGuest, []string{"phy0-ap0"}, nil, true},
		{"two sections", []string{"g radio0 Guest phy0-ap0", "h radio0 Guest phy0-ap1"}, testGuest, []string{"phy0-ap0", "phy0-ap1"}, nil, true},
		{"no name yet", []string{"a radio0 Home phy0-ap0", "g radio0 Guest -"}, testGuest, nil, []string{"phy0-ap1"}, false},
		{"its name is still an ordinary one's", []string{"g radio0 Guest -", "a radio0 Home phy0-ap0"}, testGuest, nil, numbered(0), false},
		{"switched off", []string{"a radio0 Home phy0-ap0", "g radio0 Guest off"}, testGuest, nil, nil, true},
		{"off by its schedule", []string{"a radio0 Home phy0-ap0", "g radio0 Guest off"}, sched, nil, []string{"phy0-ap1"}, true},
		{"off by its schedule, an ordinary one has its name", []string{"g radio0 Guest off", "a radio0 Home phy0-ap0"}, sched, nil, nil, true},
		{"no guest WLAN", []string{"a radio0 Home phy0-ap0"}, nil, nil, nil, true},
		// the first one has gone, the others still have the old names
		{"old names", []string{"a radio0 Home off", "g radio0 Guest phy0-ap1", "b radio0 IoT phy0-ap2"}, testGuest, []string{"phy0-ap1"}, []string{"phy0-ap0"}, false},
		{"still on the air under the old SSID", []string{"g radio0 IoT phy0-ap0 Guest"}, testGuest, []string{"phy0-ap0"}, nil, false},
		{"old name of a guest WLAN", []string{"a radio0 Home off", "g radio0 Guest phy0-ap1"}, testGuest, []string{"phy0-ap1"}, []string{"phy0-ap0"}, false},
		// UCI has lost the section, netifd has not
		{"section gone", []string{"a radio0 Home phy0-ap0", "gone:g radio0 Guest phy0-ap1"}, testGuest, []string{"phy0-ap1"}, nil, false},
		{"section gone on another radio", []string{"gone:g radio1 Guest phy1-ap0"}, testGuest, nil, nil, false},
		// the first section without a name was deleted by hand: The numbers of
		// the others are now those of other interfaces
		{"an ordinary one has a guest's number", []string{"@wifi-iface[0] radio0 Guest phy0-ap0 Home", "gone:cfg093579 radio0 Guest phy0-ap1"}, testGuest, []string{"phy0-ap1"}, nil, false},
		{"an ordinary one's section gone", []string{"gone:a radio0 Home phy0-ap0", "g radio0 Guest off"}, sched, nil, numbered(0), false},
		// Plan deleted it with its WLAN: The guest WLAN gets its name
		{"a deleted WLAN is still on the air", []string{"gone:unifi_radio0_1 radio0 Home phy0-ap0", "g radio0 Guest phy0-ap1"}, testGuest, []string{"phy0-ap1"}, []string{"phy0-ap0"}, false},
		// the section number Plan would take for the guest WLAN
		{"an ordinary one in a guest's section", []string{"unifi_radio0_2 radio0 IoT phy0-ap0"}, testGuest, nil, nil, true},
		{"an apostrophe", []string{"unifi_radio0_7 radio0 Joe's phy0-ap0"}, joe, []string{"phy0-ap0"}, nil, true},
		{"without a section name", []string{"@wifi-iface[0] radio0 Home off", "@wifi-iface[1] radio0 Guest phy0-ap0"}, testGuest, []string{"phy0-ap0"}, nil, true},
	} {
		live, foreseen, settled := wifiState(t, "", tc.secs...).GuestIfnames(tc.guests, testPhys)
		if !slices.Equal(live, tc.live) || !slices.Equal(foreseen, tc.foreseen) || settled != tc.settled {
			t.Errorf("%s: %v %v settled %v, want %v %v %v", tc.name, live, foreseen, settled, tc.live, tc.foreseen, tc.settled)
		}
	}
	// the sections of a radio that is off never get a name
	if _, _, settled := wifiState(t, "wireless.radio0.disabled='1'\n", "a radio0 Home -").GuestIfnames(nil, testPhys); !settled {
		t.Error("waits for a radio that is off")
	}
}

// The names that guest WLANs get by an apply.
func TestGuestIfnamesAfter(t *testing.T) {
	op := func(k, v string) translate.Op { return translate.Op{Key: "wireless." + k, Value: v} }
	add := []translate.Op{op("g", "wifi-iface"), op("g.device", "radio0"), op("g.mode", "ap"), op("g.ssid", "Guest")}
	for _, tc := range []struct {
		name  string
		extra string
		secs  []string
		ops   []translate.Op
		want  []string
	}{
		{"a new one", "", []string{"a radio0 Home phy0-ap0", "c radio1 Home phy1-ap0"}, add, []string{"phy0-ap1"}},
		{"the first WLAN of the radio", "", nil, add, []string{"phy0-ap0"}},
		{"in place of an ordinary one", "", []string{"a radio0 Home phy0-ap0", "b radio0 IoT phy0-ap1"}, append(slices.Clone(add), op("b.disabled", "1")), []string{"phy0-ap1"}},
		{"on before an ordinary one", "", []string{"g radio0 Guest off", "b radio0 IoT phy0-ap0"}, []translate.Op{op("g.disabled", "0")}, []string{"phy0-ap0"}},
		{"an ordinary one before it goes", "", []string{"a radio0 Home phy0-ap0", "g radio0 Guest phy0-ap1"}, []translate.Op{op("a.disabled", "1")}, []string{"phy0-ap0"}},
		{"an ordinary one before it is deleted", "", []string{"a radio0 Home phy0-ap0", "g radio0 Guest phy0-ap1"}, []translate.Op{{Key: "wireless.a", Del: true}}, []string{"phy0-ap0"}},
		{"deleted", "", []string{"g radio0 Guest phy0-ap0"}, []translate.Op{{Key: "wireless.g", Del: true}}, nil},
		{"nothing moves", "", []string{"a radio0 Home phy0-ap0", "g radio0 Guest phy0-ap1"}, []translate.Op{op("a.isolate", "1")}, []string{"phy0-ap1"}},
		{"switched off", "", []string{"g radio0 Guest phy0-ap0"}, []translate.Op{op("g.disabled", "1")}, nil},
		{"an ordinary one takes the new SSID", "", []string{"g radio0 IoT phy0-ap0"}, []translate.Op{op("g.ssid", "Guest")}, []string{"phy0-ap0"}},
		{"names given in another way", "", []string{"a radio0 Home phy0-ap5"}, add, numbered(5)},
		{"a name of its own", "", []string{"a radio0 Home phy0-ap0"}, append(slices.Clone(add), op("g.ifname", "guest0")), []string{"guest0"}},
		{"one without a section name ahead of it is switched on", "", []string{"@wifi-iface[0] radio0 Home off", "g radio0 Guest phy0-ap0"}, []translate.Op{op("@wifi-iface[0].disabled", "0")}, []string{"phy0-ap1"}},
		{"left off, its section number is an ordinary one's", "", []string{"unifi_radio0_2 radio0 IoT phy0-ap0"}, nil, nil},
		{"radio 1 of a wiphy", "wireless.radio0.radio='1'\n", nil, add, []string{"phy0.1-ap0"}},
	} {
		if got := wifiState(t, tc.extra, tc.secs...).GuestIfnamesAfter(tc.ops, testGuest, testPhys); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The guest WLANs that have to stay off when the rules cannot be loaded.
func TestUncovered(t *testing.T) {
	op := func(k, v string) translate.Op { return translate.Op{Key: "wireless." + k, Value: v} }
	guests := []translate.VAP{{SSID: "Guest", Device: "radio0"}, {SSID: "Guest2", Device: "radio0", Scheduled: true}}
	for _, tc := range []struct {
		name          string
		secs          []string
		ops           []translate.Op
		covered, want []string
	}{
		{"new", []string{"a radio0 Home phy0-ap0", "g radio0 Guest off"}, []translate.Op{op("g.disabled", "0")}, nil, []string{"g"}},
		{"its name is covered", []string{"a radio0 Home phy0-ap0", "g radio0 Guest off"}, []translate.Op{op("g.disabled", "0")}, []string{"phy0-ap1"}, nil},
		{"keeps its name", []string{"g radio0 Guest phy0-ap0"}, []translate.Op{op("g.isolate", "1")}, nil, nil},
		{"gets another name", []string{"a radio0 Home phy0-ap0", "g radio0 Guest phy0-ap1"}, []translate.Op{op("a.disabled", "1")}, []string{"phy0-ap1"}, []string{"g"}},
		{"gets the name of a deleted one", []string{"a radio0 Home phy0-ap0", "g radio0 Guest phy0-ap1"}, []translate.Op{{Key: "wireless.a", Del: true}}, []string{"phy0-ap1"}, []string{"g"}},
		{"off by its schedule", []string{"h radio0 Guest2 off"}, nil, nil, []string{"h"}},
		{"the first stays off, the second keeps its name", []string{"g radio0 Guest off", "h radio0 Guest2 phy0-ap0"}, []translate.Op{op("g.disabled", "0")}, nil, []string{"g"}},
		{"an ordinary one", []string{"a radio0 Home off"}, []translate.Op{op("a.disabled", "0")}, nil, nil},
	} {
		if got := wifiState(t, "", tc.secs...).Uncovered(tc.ops, guests, testPhys, tc.covered); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestParseWifiStateBad(t *testing.T) {
	for _, bad := range []string{"", "wireless.g=wifi-iface\n", "=== ids\n=== status\nCommand failed", "wireless.g=wifi-iface\n=== ids\n=== status\n{}"} {
		if _, err := ParseWifiState(bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}

// The names change in one transaction, and nothing but a name gets into it.
func TestSetGuestIfs(t *testing.T) {
	f := &fakeRunner{}
	if err := setGuestIfs(f, []string{"phy0-ap1", "phy1-ap0"}, false); err != nil {
		t.Fatal(err)
	}
	if f.rules != "flush set bridge unifi_guest guest_ifs\nadd element bridge unifi_guest guest_ifs { \"phy0-ap1\" }\nadd element bridge unifi_guest guest_ifs { \"phy1-ap0\" }\n" {
		t.Errorf("got\n%s", f.rules)
	}
	if err := setGuestIfs(f, nil, true); err != nil || !strings.Contains(f.rules, "guest_leases\n") || !strings.Contains(f.rules, "guest_lease_caps\n") || !strings.Contains(f.rules, "guest_servers\n") || !strings.Contains(f.rules, "vlan_hosts\n") {
		t.Errorf("the learned sets are kept:\n%s", f.rules)
	}
	if err := setGuestIfs(f, []string{"x }; flush ruleset"}, false); err == nil {
		t.Error("a bad interface name was taken")
	}
}

// unreadable fails to read the LAN and takes everything else.
type unreadable struct{ fakeRunner }

func (u *unreadable) Run(cmd string) ([]byte, error) {
	if cmd == guestLANScript {
		return nil, errors.New("no answer")
	}
	return u.fakeRunner.Run(cmd)
}

// When the AP cannot be asked for its addresses the guests are cut off.
func TestSetGuestReadFails(t *testing.T) {
	u := &unreadable{}
	_, err := setGuest(u, []string{"phy0-ap1"}, translate.Guest{})
	if err == nil || !strings.Contains(err.Error(), "guests are cut off") || !strings.Contains(u.rules, "iifname @guest_ifs drop") || !strings.Contains(u.rules, `"phy0-ap1"`) {
		t.Errorf("%v\n%s", err, u.rules)
	}
}
