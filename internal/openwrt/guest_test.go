// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/antoniocosta/unifi-openwrt/internal/translate"
)

func TestGuestRuleset(t *testing.T) {
	g := translate.Guest{Restricted: []string{"192.168.0.0/16", "10.0.0.0/8"}}
	rs, err := guestRuleset([]string{"phy0-ap2", "phy1-ap2"}, g, []string{"192.0.2.53", "192.0.2.1"}, guestLAN{mac: "02:00:00:00:00:01"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"phy0-ap2", "phy1-ap2"`, "10.0.0.0/8, 192.168.0.0/16", "192.0.2.53, 192.0.2.1", "ip daddr @restricted drop", "ether daddr set 02:00:00:00:00:01"} {
		if !strings.Contains(rs, want) {
			t.Errorf("missing %q in\n%s", want, rs)
		}
	}
	if _, err := guestRuleset([]string{"x; flush ruleset"}, g, nil, guestLAN{}); err == nil {
		t.Fatal("bad ifname accepted")
	}
	if _, err := guestRuleset([]string{"a"}, translate.Guest{Restricted: []string{"1.2.3.0/24 }"}}, nil, guestLAN{}); err == nil {
		t.Fatal("bad prefix accepted")
	}
}

func TestGuestPortalRuleset(t *testing.T) {
	g := translate.Guest{Restricted: []string{"192.168.0.0/16"}, Portal: true, PortalURL: "http://192.0.2.1:8880/guest/s/default/", PortalHost: "192.0.2.1"}
	rs, err := guestRuleset([]string{"phy0-ap2"}, g, []string{"192.0.2.53"}, guestLAN{mac: "02:00:00:00:00:01"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`iifname @guest_ifs meta ibrname "br-lan" ether type ip tcp dport 8882 meta mark set 0x10000001 meta pkttype set host`, "ip daddr 192.0.2.1 tcp dport { 8880, 8843, 8881, 8882 } accept", "iifname . ether saddr . ip saddr @authorized accept\n\t\tdrop", `iifname @guest_ifs meta ibrname "br-lan" iifname . ether saddr . ip saddr != @authorized ip daddr != 192.0.2.1 tcp dport 80 meta mark set 0x10000000`} {
		if !strings.Contains(rs, want) {
			t.Errorf("missing %q in\n%s", want, rs)
		}
	}
	if strings.Contains(rs, "%!") {
		t.Errorf("format error:\n%s", rs)
	}
}

func TestGuestCallbackMark(t *testing.T) {
	rules := guestNAT()
	if !strings.Contains(rules, "meta mark 0x10000001 tcp dport 8882 redirect to :8882") || strings.Contains(rules, "%!") {
		t.Fatal(rules)
	}
}

// GUEST_NFT_OUT=file go test -run TestGuestDump: write first install and
// an identical resync for `nft -c -f` on a real AP.
func TestGuestDump(t *testing.T) {
	out := os.Getenv("GUEST_NFT_OUT")
	if out == "" {
		t.Skip("GUEST_NFT_OUT not set")
	}
	g := translate.Guest{Restricted: []string{"192.168.0.0/16", "10.0.0.0/8"}, Portal: true, PortalURL: "http://192.0.2.1:8880/guest/s/default/", PortalHost: "192.0.2.1"}
	lan := guestLAN{
		ip: "192.0.2.2", local: "192.0.2.2", addrs: []string{"192.0.2.2"}, mac: "02:00:00:00:00:02",
		gateway: "192.0.2.1", gatewayMAC: "02:00:00:00:00:01",
		uplink: "lan1", subnet: netip.MustParsePrefix("192.0.2.0/24"), vlans: []string{"br-uow77"},
	}
	var rules string
	for range 2 {
		rs, err := guestRuleset([]string{"nosuch-ap9"}, g, []string{"192.0.2.53"}, lan)
		if err != nil {
			t.Fatal(err)
		}
		rules += guestNAT() + "\n" + rs
		_, after, ok := strings.Cut(rs, "chain guest_policy_")
		if !ok {
			t.Fatal("missing policy marker")
		}
		lan.marker = "guest_policy_" + strings.Fields(after)[0]
	}
	if err := os.WriteFile(out, []byte(strings.ReplaceAll(rules, "unifi_guest", "unifi_guest_check")), 0o644); err != nil {
		t.Fatal(err)
	}
}

// What the controller's guest settings may carry into the ruleset and into
// the redirect script.
func TestGuestHostileSettings(t *testing.T) {
	ok := translate.Guest{Portal: true, PortalHost: "192.0.2.1", PortalURL: "http://192.0.2.1:8880/guest/s/default/"}
	if _, err := guestRuleset([]string{"a"}, ok, nil, guestLAN{}); err != nil {
		t.Fatalf("an ordinary portal was refused: %v", err)
	}
	for _, u := range []string{
		"http://192.0.2.1:8880/guest/$(reboot)/", "http://192.0.2.1:8880/guest/`reboot`/", `http://192.0.2.1:8880/guest/"; reboot; "`,
		"http://192.0.2.1:8880/guest/\\", "http://192.0.2.1:8880/gu est/", "http://192.0.2.1:8880/guest/\nreboot", "ftp://192.0.2.1/", "",
	} {
		g := ok
		g.PortalURL = u
		if _, err := guestRuleset([]string{"a"}, g, nil, guestLAN{}); err == nil {
			t.Errorf("portal URL %q was taken", u)
		}
	}
	zone := "fe80::1% }; } table ip evil { chain c { type filter hook input priority 0; } }"
	for name, g := range map[string]translate.Guest{
		"portal host": {Portal: true, PortalHost: zone, PortalURL: ok.PortalURL},
		"restricted":  {Restricted: []string{zone}},
		"pre-allow":   {PreAllow: []string{zone}},
		"IPv6":        {Restricted: []string{"2001:db8::/32"}},
	} {
		if _, err := guestRuleset([]string{"a"}, g, nil, guestLAN{}); err == nil {
			t.Errorf("%s: an address that is not IPv4 was taken", name)
		}
	}
}

// When the guest settings cannot be applied the guests are cut off.
func TestGuestClosed(t *testing.T) {
	rs, err := guestClosed([]string{"phy0-ap2", "phy1-ap2"}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`elements = { "phy0-ap2", "phy1-ap2" }`, "iifname @guest_ifs drop", "oifname @guest_ifs drop", "set authorized", "delete table bridge unifi_guest"} {
		if !strings.Contains(rs, want) {
			t.Errorf("missing %q in\n%s", want, rs)
		}
	}
	// both directions of forwarding and the way to the AP itself
	if strings.Count(rs, "iifname @guest_ifs drop") != 2 || strings.Contains(rs, "jump") || strings.Count(rs, "accept;") != 3 {
		t.Errorf("the closed ruleset lets something through:\n%s", rs)
	}
	if _, err := guestClosed([]string{"x; flush ruleset"}, ""); err == nil {
		t.Error("a bad interface name was taken")
	}
}

// The portal scripts run under set -e, as SetGuest runs them. The pid file
// may name a process that is gone, or another program by now: Neither may
// stop the script, and the other program is not ours to stop.
func TestPortalScriptPid(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	run := func(script, pid, cmdline string) (string, error) {
		os.RemoveAll(filepath.Join(dir, "proc"))
		os.WriteFile(filepath.Join(dir, "pid"), []byte(pid), 0o644)
		if cmdline != "" {
			os.MkdirAll(filepath.Join(dir, "proc", pid), 0o755)
			os.WriteFile(filepath.Join(dir, "proc", pid, "cmdline"), []byte(cmdline), 0o644)
		}
		s := strings.NewReplacer("/var/run/unifi-portal.pid", dir+"/pid", "/var/run/unifi-openwrt", dir+"/run", "/proc/", dir+"/proc/").Replace(script)
		pre := "set -e\nkill() { echo \"kill $*\" >> " + dir + "/calls; return 1; }\nuhttpd() { echo stdout; echo stderr >&2; echo started >> " + dir + "/calls; }\nchmod() { :; }\n"
		os.Remove(filepath.Join(dir, "calls"))
		out, err := exec.Command(sh, "-c", pre+s+"\nwait\necho end").CombinedOutput()
		// A real redirector stays up. An inherited pipe keeps Run waiting
		// for EOF and the inform loop never gets to open the listener.
		if strings.Contains(string(out), "stdout") || strings.Contains(string(out), "stderr") {
			t.Errorf("redirector inherited the provisioning pipes: %s", out)
		}
		calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
		return string(out) + string(calls), err
	}
	start := portalStart("http://192.0.2.1:8880/guest/s/default/")
	if !strings.HasPrefix(start, runDirScript+"\n") {
		t.Error("the portal script does not make the runtime directory first")
	}
	ours := "uhttpd\x00-f\x00-h\x00/var/run/unifi-openwrt/portal\x00-x\x00/cgi-bin\x00"
	old := "uhttpd\x00-f\x00-h\x00/tmp/unifi-portal\x00-x\x00/cgi-bin\x00"
	other := "dnsmasq\x00--conf-file=/dev/null\x00"
	for _, tc := range []struct {
		name, script, cmdline string
		kill, started         bool
	}{
		{"start, our redirector runs", start, ours, false, false},
		{"start, an older redirector runs", start, old, true, true},
		{"start, the pid is another program", start, other, false, true},
		{"start, the pid is gone", start, "", false, true},
		{"stop, our redirector runs", portalStop, ours, true, false},
		{"stop, an older redirector runs", portalStop, old, true, false},
		{"stop, the pid is another program", portalStop, other, false, false},
		{"stop, the pid is gone", portalStop, "", false, false},
	} {
		got, err := run(tc.script, "4242", tc.cmdline)
		if err != nil || !strings.Contains(got, "end") || strings.Contains(got, "kill 4242\n") != tc.kill || strings.Contains(got, "started") != tc.started {
			t.Errorf("%s: %v, want kill=%v started=%v\n%s", tc.name, err, tc.kill, tc.started, got)
		}
	}
}

// Scripts that write into the runtime directory make it first, root-only.
func TestRuntimeDirectory(t *testing.T) {
	if !strings.Contains(runDirScript, "chmod 700 /var/run/unifi-openwrt") {
		t.Errorf("the runtime directory is not made root-only: %s", runDirScript)
	}
	if !strings.HasPrefix(rollbackNowScript("ID1", false), runDirScript+"\n") {
		t.Error("the rollback script does not make the runtime directory first")
	}
}

// A value from the controller with a control character never reaches uci:
// A newline ends the batch line, a NUL the string that uci reads.
func TestUCIBatchControlCharacters(t *testing.T) {
	for _, v := range []string{"a\nb", "a\rb", "a\x00b", "a\tb", "a\x1bb", "a\x7fb"} {
		if _, err := UCIBatch([]translate.Op{{Key: "wireless.ap0.ssid", Value: v}}); err == nil {
			t.Errorf("%q was taken as a value", v)
		}
		if _, err := UCIBatch([]translate.Op{{Key: "wireless.ap0.list", List: []string{"ok", v}}}); err == nil {
			t.Errorf("%q was taken as a list entry", v)
		}
	}
	if _, err := UCIBatch([]translate.Op{{Key: "wireless.ap0.ssid", Value: "Caf\u00e9 d'Or \"5G\" $x `y`"}}); err != nil {
		t.Errorf("an ordinary value was refused: %v", err)
	}
}

// The device logins' hashes are written with nobody else able to read.
func TestUsersScriptUmask(t *testing.T) {
	if !strings.HasPrefix(usersScript, "set -e\numask 077\n") {
		t.Error("the users script does not start with umask 077")
	}
}

func TestWLANs(t *testing.T) {
	st, err := ParseWifiState(`wireless.a=wifi-iface
=== ids
a
=== status
{"radio0":{"interfaces":[{"section":"a","ifname":"phy0-ap0","config":{"mode":"ap","ssid":"one"}},{"section":"b","ifname":"phy0-ap1","config":{"mode":"ap","ssid":"two"}}]}}`)
	if err != nil {
		t.Fatal(err)
	}
	if got := st.WLANs([]string{"phy0-ap1", "phy1-ap0"}); !slices.Equal(got, []translate.VAP{{SSID: "two", Device: "radio0", Guest: true}}) {
		t.Errorf("%v", got)
	}
}

// The script runs in a shell with a stand-in for nft.
func TestGuestTable(t *testing.T) {
	const other, ours = "table bridge other", "table bridge other\ntable bridge unifi_guest"
	for name, tc := range map[string]struct {
		nft   string
		table bool
		names []string
		fails bool
	}{
		"no table":      {nft: "echo '" + other + "'"},
		"nft fails":     {nft: "exit 1", fails: true},
		"no interfaces": {nft: "case $2 in tables) echo '" + ours + "';; set) echo 'set guest_ifs { type ifname }';; esac", table: true},
		"interfaces":    {nft: "case $2 in tables) echo '" + ours + "';; set) echo 'elements = { \"phy0-ap1\",'; echo ' \"phy1-ap0\" }';; esac", table: true, names: []string{"phy0-ap1", "phy1-ap0"}},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "nft"), []byte("#!/bin/sh\n"+tc.nft+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		cl := NewFuncClient(func(cmd string, _ []byte) ([]byte, error) {
			c := exec.Command("sh", "-c", cmd)
			c.Env = []string{"PATH=" + dir + ":" + os.Getenv("PATH")}
			return c.Output()
		})
		table, names, err := cl.GuestTable()
		if table != tc.table || !slices.Equal(names, tc.names) || (err != nil) != tc.fails {
			t.Errorf("%s: %v, %v, %v", name, table, names, err)
		}
	}
}
