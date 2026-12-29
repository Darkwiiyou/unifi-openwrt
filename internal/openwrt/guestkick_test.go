// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/antoniocosta/unifi-openwrt/internal/translate"
)

// markerAP is an AP that has the marker of the rules loaded last.
type markerAP struct{ fakeRunner }

var markerChain = regexp.MustCompile(`chain (guest_policy_\w+) `)

func (m *markerAP) Run(cmd string) ([]byte, error) {
	out, err := m.fakeRunner.Run(cmd)
	if f := markerChain.FindStringSubmatch(m.rules); cmd == guestLANScript && f != nil {
		out = append(out, "marker "+f[1]+"\n"...)
	}
	return out, err
}

// What keeps the bindings and what clears them, by a sync with the first
// settings, one with a change, and the same again.
func TestGuestClearing(t *testing.T) {
	portal := translate.Guest{Portal: true, PortalURL: "http://192.0.2.7:8880/guest/s/default/", PortalHost: "192.0.2.7",
		Restricted: []string{"10.0.0.0/8"}, PreAllow: []string{"203.0.113.5"}}
	with := func(f func(g *translate.Guest)) translate.Guest { g := portal; f(&g); return g }
	lan := func(from, to string) string {
		t.Helper()
		if !strings.Contains(nativeGuestLAN, from) {
			t.Fatalf("no %q", from)
		}
		return strings.ReplaceAll(nativeGuestLAN, from, to)
	}
	added := with(func(g *translate.Guest) { g.Restricted = []string{"10.0.0.0/8", "198.51.100.77"} })
	for _, tc := range []struct {
		name     string
		from, to translate.Guest
		lan      string // after the change
		cleared  bool
		want     string // in the rules after the change
	}{
		{"nothing", portal, portal, nativeGuestLAN, false, ""},
		{"restriction added", portal, added, nativeGuestLAN, false, "set restricted { type ipv4_addr; flags interval; elements = { 10.0.0.0/8, 198.51.100.77 }; }"},
		{"restriction removed", added, portal, nativeGuestLAN, false, "set restricted { type ipv4_addr; flags interval; elements = { 10.0.0.0/8 }; }"},
		{"pre-allow added", portal, with(func(g *translate.Guest) { g.PreAllow = []string{"203.0.113.5", "203.0.113.6"} }), nativeGuestLAN, false, "set pre_allow { type ipv4_addr; flags interval; elements = { 203.0.113.5, 203.0.113.6 }; }"},
		{"pre-allow emptied", portal, with(func(g *translate.Guest) { g.PreAllow = nil }), nativeGuestLAN, false, "set pre_allow { type ipv4_addr; flags interval; }"},
		// a guest may hold the address that is a server's now
		{"DNS server added", portal, portal, lan("dns 192.0.2.53\ndns", "dns 192.0.2.54\ndns"), true, "0xc0000236"},
		{"DNS server removed", portal, portal, lan("dns 192.0.2.53\n", ""), true, ""},
		{"portal host", portal, with(func(g *translate.Guest) { g.PortalHost = "192.0.2.8" }), nativeGuestLAN, true, "0xc0000208"},
		{"portal off", portal, with(func(g *translate.Guest) { g.Portal = false }), nativeGuestLAN, true, ""},
		{"gateway address", portal, portal, lan("gateway 192.0.2.1 ", "gateway 192.0.2.3 "), true, ""},
		{"gateway MAC", portal, portal, strings.NewReplacer("02:00:00:00:00:01", "02:00:00:00:00:09", "020000000001", "020000000009").Replace(nativeGuestLAN), true, ""},
		{"gateway unknown", portal, portal, lan("gateway", "bad"), true, ""},
		{"uplink port", portal, portal, lan("port lan1", "port lan2"), true, ""},
		{"subnet", portal, portal, lan("net 192.0.2.2/24", "net 192.0.2.2/25"), true, ""},
		{"address of the AP", portal, portal, lan("192.0.2.2", "192.0.2.4"), true, ""},
		{"another address of the AP", portal, portal, lan("net 198.51.100.2/24", "net 198.51.100.3/24"), true, ""},
		{"MAC of the bridge", portal, portal, lan("mac 02:00:00:00:00:02", "mac 02:00:00:00:00:08"), true, ""},
		{"VLAN bridges", translate.Guest{}, translate.Guest{}, lan("vlan br-uow77", "vlan br-uow78"), true, ""},
		{"uncovered", portal, portal, nativeGuestLAN + "covered phy0-ap1\nlive phy0-ap2\n", true, ""},
	} {
		ap := &markerAP{fakeRunner{lan: nativeGuestLAN}}
		set := func(g translate.Guest) bool {
			t.Helper()
			cleared, err := setGuest(ap, guestAP2, g)
			if err != nil && err != ErrGuestGateway {
				t.Fatalf("%s: %v", tc.name, err)
			}
			if kept := strings.Contains(ap.rules, "\nflush table bridge unifi_guest\n") && !strings.Contains(ap.rules, "delete table"); kept == cleared {
				t.Errorf("%s: cleared = %v is not what the rules do", tc.name, cleared)
			}
			return cleared
		}
		if !set(tc.from) {
			t.Errorf("%s: the first rules are not reported as cleared", tc.name)
		}
		if set(tc.from) {
			t.Errorf("%s: an identical sync cleared the bindings", tc.name)
		}
		ap.lan = tc.lan
		if got := set(tc.to); got != tc.cleared {
			t.Errorf("%s: cleared = %v, want %v", tc.name, got, tc.cleared)
		}
		if !strings.Contains(ap.rules, tc.want) {
			t.Errorf("%s: missing %q in\n%s", tc.name, tc.want, ap.rules)
		}
		if !tc.cleared {
			// The old ranges and grants go, what was learned stays
			for set, gone := range map[string]bool{"restricted": true, "pre_allow": true, "authorized": true, "guest_leases": false, "guest_lease_caps": false, "guest_servers": false, "vlan_hosts": false} {
				if strings.Contains(ap.rules, "\ndelete set bridge unifi_guest "+set+"\n") != gone {
					t.Errorf("%s: set %s deleted = %v, want %v", tc.name, set, !gone, gone)
				}
			}
			if !strings.Contains(chainOf(t, ap.rules, "guest_in"), "ip daddr @restricted drop") {
				t.Errorf("%s: the restrictions are not in force", tc.name)
			}
		}
		// the table has the rules of the change now, and covers the interface
		ap.lan = strings.ReplaceAll(tc.lan, "covered phy0-ap1", "covered phy0-ap2")
		if set(tc.to) {
			t.Errorf("%s: cleared twice", tc.name)
		}
	}
}

// After a failure the rules are the closed ones. The next load that works
// clears, once.
func TestGuestClearingAfterClose(t *testing.T) {
	ap := &markerAP{fakeRunner{lan: nativeGuestLAN}}
	setGuest(ap, guestAP2, translate.Guest{})
	if cleared, err := setGuest(ap, guestAP2, translate.Guest{Restricted: []string{"bad"}}); cleared || err == nil {
		t.Fatal(cleared, err)
	}
	if cleared, err := setGuest(ap, guestAP2, translate.Guest{}); !cleared || err != nil {
		t.Fatal(cleared, err)
	}
	if cleared, _ := setGuest(ap, nil, translate.Guest{}); cleared {
		t.Error("without guest interfaces there is nobody to disconnect")
	}
}

// failingAP refuses all rules but the closed ones.
type failingAP struct{ fakeRunner }

func (f *failingAP) Run(cmd string) ([]byte, error) {
	if cmd != guestLANScript && strings.Contains(f.rules, "guest_policy_") {
		return nil, errors.New("nft: no")
	}
	return f.fakeRunner.Run(cmd)
}

// Frames from the gateway's MAC are dropped from guests, also when the gateway
// is on a guest port already, and in the closed rules.
func TestGuestGatewayMAC(t *testing.T) {
	const drop = "\n\t\tiifname @guest_ifs meta ibrname \"br-lan\" ether saddr 02:00:00:00:00:01 drop"
	moved := strings.Replace(nativeGuestLAN, "020000000001 3 0", "020000000001 4 0", 1)
	check := func(what, rules string, want bool) {
		t.Helper()
		for _, chain := range []string{"guest_arp_pre", "input_hook"} {
			body := chainOf(t, rules, chain)
			i, a := strings.Index(body, drop), strings.Index(body, "accept\n")
			if j := strings.Index(body, "jump guest_in"); chain == "input_hook" && j >= 0 && (a < 0 || j < a) {
				a = j
			}
			if !want && strings.Contains(body, "ether saddr") {
				t.Errorf("%s: %s: a rule without the MAC:\n%s", what, chain, body)
			}
			if (i >= 0) != want || want && a >= 0 && a < i {
				t.Errorf("%s: %s: the drop is there and first = %v, want %v:\n%s", what, chain, i >= 0, want, body)
			}
		}
	}
	for what, lan := range map[string]string{"gateway on the uplink": nativeGuestLAN, "gateway on a guest port": moved} {
		f := &fakeRunner{lan: lan}
		setGuest(f, guestAP2, translate.Guest{})
		check(what, f.rules, true)
		c := &failingAP{fakeRunner{lan: lan}}
		if _, err := setGuest(c, guestAP2, translate.Guest{}); err == nil || strings.Contains(c.rules, "guest_policy_") {
			t.Fatalf("not closed: %v", err)
		}
		check(what+", closed", c.rules, true)
	}
	f := &fakeRunner{lan: strings.ReplaceAll(nativeGuestLAN, "gateway", "bad")}
	setGuest(f, guestAP2, translate.Guest{})
	check("gateway not known", f.rules, false)
	closeGuest(f, guestAP2, "")
	check("gateway not known, closed", f.rules, false)
}

// With the portal on, a guest VLAN is cut off. The guests on br-lan still have
// to rejoin.
func TestGuestClearingPortalVLAN(t *testing.T) {
	ap := &markerAP{fakeRunner{lan: nativeGuestLAN}}
	g := translate.Guest{Portal: true, PortalURL: "http://192.0.2.7:8880/guest/s/default/", PortalHost: "192.0.2.7"}
	for _, want := range []bool{true, false} {
		if cleared, err := setGuest(ap, []string{"phy0-ap2", "phy0-ap3"}, g); cleared != want || !errors.Is(err, ErrGuestPortalVLAN) {
			t.Errorf("cleared = %v, want %v (%v)", cleared, want, err)
		}
	}
}

// kickAP answers for hostapd, by interface.
type kickAP struct {
	list  map[string]string
	fail  string // the interface whose del_client fails
	kicks []string
}

func (k *kickAP) Run(cmd string) ([]byte, error) {
	iface := regexp.MustCompile(`hostapd\.(\S+) `).FindStringSubmatch(cmd)[1]
	if strings.Contains(cmd, "del_client") {
		k.kicks = append(k.kicks, cmd)
		if iface == k.fail {
			return nil, errors.New("exit status 1")
		}
		return nil, nil
	}
	out, ok := k.list[iface]
	if !ok {
		return nil, errors.New("Not found")
	}
	return []byte(out), nil
}

func (k *kickAP) RunStdin(string, []byte) ([]byte, error) { return nil, errors.New("not used") }

func hostapdList(ssid string, macs ...string) string {
	c := ""
	for _, m := range macs {
		c += `,"` + m + `":{"assoc":true}`
	}
	return `{"status":"ENABLED","ssid":"` + ssid + `"}` + "\n=== clients\n" + `{"freq":2412,"clients":{` + strings.TrimPrefix(c, ",") + "}}\n"
}

func TestKickGuests(t *testing.T) {
	const a, b = "02:00:00:00:00:0a", "02:00:00:00:00:0b"
	kick := func(iface, macs string) string {
		return `r=0; for m in ` + macs + `; do ubus call hostapd.` + iface + ` del_client "{\"addr\":\"$m\",\"reason\":3,\"deauth\":true,\"ban_time\":0}" >/dev/null 2>&1 || r=1; done; exit $r`
	}
	for _, tc := range []struct {
		name string
		bss  map[string]string
		ap   kickAP
		n    int
		want []string
		err  string
	}{
		{"two interfaces", map[string]string{"phy0-ap1": "Guests", "phy1-ap1": "Guests"},
			kickAP{list: map[string]string{"phy0-ap1": hostapdList("Guests", "02:00:00:00:00:0B", a), "phy1-ap1": hostapdList("Guests", a), "phy0-ap0": hostapdList("Home", a)}},
			3, []string{kick("phy0-ap1", a+" "+b), kick("phy1-ap1", a)}, ""},
		{"an ordinary WLAN has the name", map[string]string{"phy0-ap1": "Guests"}, kickAP{list: map[string]string{"phy0-ap1": hostapdList("Home", a)}}, 0, nil, ""},
		{"no stations", map[string]string{"phy0-ap1": "Guests"}, kickAP{list: map[string]string{"phy0-ap1": hostapdList("Guests")}}, 0, nil, ""},
		{"a VLAN bridge", map[string]string{"phy0-ap1": "Guests"}, kickAP{list: map[string]string{"phy0-ap1": ""}}, 0, nil, ""},
		{"no list", map[string]string{"phy0-ap1": "Guests", "phy1-ap1": "Guests", "phy2-ap1": "Guests"},
			kickAP{list: map[string]string{"phy1-ap1": "{}", "phy2-ap1": hostapdList("Guests", a)}},
			1, []string{kick("phy2-ap1", a)}, "phy0-ap1: Not found, phy1-ap1: no station list from hostapd"},
		{"no clients in the list", map[string]string{"phy0-ap1": "Guests"}, kickAP{list: map[string]string{"phy0-ap1": `{"ssid":"Guests"}` + "\n=== clients\n{}\n"}}, 0, nil, "phy0-ap1: no station list from hostapd"},
		{"no kick", map[string]string{"phy0-ap1": "Guests", "phy1-ap1": "Guests"},
			kickAP{fail: "phy0-ap1", list: map[string]string{"phy0-ap1": hostapdList("Guests", a), "phy1-ap1": hostapdList("Guests", b)}},
			1, []string{kick("phy0-ap1", a), kick("phy1-ap1", b)}, "phy0-ap1: exit status 1"},
		{"hostile names", map[string]string{"x;reboot": "Guests", "phy0-ap1": "Guests"}, kickAP{list: map[string]string{"phy0-ap1": hostapdList("Guests", "$(reboot)", a)}},
			1, []string{kick("phy0-ap1", a)}, `bad interface name "x;reboot"`},
	} {
		n, err := kickGuests(&tc.ap, tc.bss)
		got := ""
		if err != nil {
			got = err.Error()
		}
		if n != tc.n || got != tc.err || !slices.Equal(tc.ap.kicks, tc.want) {
			t.Errorf("%s: %d %q %q, want %d %q %q", tc.name, n, got, tc.ap.kicks, tc.n, tc.err, tc.want)
		}
	}
}

// Only what is on the air as a guest WLAN counts: Not a name that is
// foreseen, nor a section that gets the guest SSID with the next reload.
func TestGuestBSS(t *testing.T) {
	st := wifiState(t, "", "a radio0 Home phy0-ap0", "g radio0 Guest phy0-ap1", "h radio0 Guest -", "i radio1 Guest phy1-ap0")
	st.uci["wireless.a.ssid"] = "Guest"
	if live, _, _ := st.GuestIfnames(testGuest, testPhys); !slices.Contains(live, "phy0-ap0") {
		t.Fatalf("the test needs a name under the rules that is still an ordinary WLAN's: %v", live)
	}
	v := testGuest[0]
	if got, starting := st.GuestBSS(testGuest); !maps.Equal(got, map[string]translate.VAP{"phy0-ap1": v}) || !slices.Equal(starting, []translate.VAP{v}) {
		t.Errorf("%v %v", got, starting)
	}
	// off, or an ordinary WLAN without a name
	if got, starting := wifiState(t, "", "a radio0 Home -", "g radio0 Guest off").GuestBSS(testGuest); len(got)+len(starting) != 0 {
		t.Errorf("%v %v", got, starting)
	}
}

// shellAP runs the scripts with a stand-in for ubus.
type shellAP struct{ dir string }

func (s shellAP) Run(cmd string) ([]byte, error) {
	pre := `ubus() { case "$1" in list) [ -e ` + s.dir + `/down ] && return 1; echo hostapd.phy0-ap1; echo hostapd.phy0-ap2; return;; esac; case "$3" in get_status) echo '{"ssid":"Guests"}';; get_clients) echo '{"clients":{"02:00:00:00:00:0a":{},"02:00:00:00:00:0b":{}}}';; *) echo "$*" >> ` + s.dir + `/calls; case "$4" in *0a*) return 1;; esac;; esac; }
`
	return exec.Command("sh", "-c", pre+strings.ReplaceAll(cmd, "/sys/class/net", s.dir)).Output()
}

func (s shellAP) RunStdin(string, []byte) ([]byte, error) { return nil, errors.New("not used") }

// The scripts as a shell runs them. Guests on a VLAN bridge stay, and one that
// cannot be disconnected does not keep the next one.
func TestKickGuestsScript(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	ap := shellAP{t.TempDir()}
	for iface, br := range map[string]string{"phy0-ap1": "br-lan", "phy0-ap2": "br-uow77"} {
		if err := os.MkdirAll(filepath.Join(ap.dir, iface), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../"+br, filepath.Join(ap.dir, iface, "master")); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := kickGuests(ap, map[string]string{"phy0-ap1": "Guests", "phy0-ap2": "Guests"}); n != 0 || err == nil {
		t.Errorf("%d, %v", n, err)
	}
	// not served by hostapd: Nobody to disconnect, and no failure
	if n, err := kickGuests(ap, map[string]string{"phy0-ap": "Guests"}); n != 0 || err != nil {
		t.Errorf("not on the air: %d, %v", n, err)
	}
	calls, _ := os.ReadFile(filepath.Join(ap.dir, "calls"))
	const want = `call hostapd.phy0-ap1 del_client {"addr":"02:00:00:00:00:0a","reason":3,"deauth":true,"ban_time":0}
call hostapd.phy0-ap1 del_client {"addr":"02:00:00:00:00:0b","reason":3,"deauth":true,"ban_time":0}
`
	if string(calls) != want {
		t.Errorf("got\n%s", calls)
	}
	os.WriteFile(filepath.Join(ap.dir, "down"), nil, 0o644)
	if _, err := kickGuests(ap, map[string]string{"phy0-ap1": "Guests"}); err == nil {
		t.Error("ubus that does not answer is no failure")
	}
}
