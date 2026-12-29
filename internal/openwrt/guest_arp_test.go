// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/antoniocosta/unifi-openwrt/internal/translate"
)

const nativeGuestLAN = `ip 192.0.2.2
net 192.0.2.2/24
net 198.51.100.2/24
mac 02:00:00:00:00:02
dns 192.0.2.53
dns 192.0.2.53
gateway 192.0.2.1 02:00:00:00:00:01
port lan1 0x0003
port phy0-ap2 0x0004
020000000001 3 0 12 0
vlan br-uow77 lan1.77 phy0-ap3
`

var guestAP2 = []string{"phy0-ap2"}

func TestGuestARPIsolation(t *testing.T) {
	lan, dns := parseGuestLAN(nativeGuestLAN, guestAP2)
	if lan.uplink != "lan1" || !reflect.DeepEqual(dns, []string{"192.0.2.53", "192.0.2.1"}) {
		t.Fatal(lan, dns)
	}
	rs, err := guestRuleset([]string{"phy0-ap2"}, translate.Guest{PreAllow: []string{"192.0.2.9"}}, dns, lan)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`iifname @guest_ifs ether type ip jump guest_source`,
		`@th,64,24 0x010106 @th,1952,32 0x63825363 update @dhcp_requests { iifname . @ll,48,48 . @th,96,32 }`,
		`@ll,48,48 . @nh,96,32 @guest_leases @ll,48,48 . @nh,96,32 @guest_lease_caps update @guest_leases { @ll,48,48 . @nh,96,32 } return`,
		`@ll,0,48 . @nh,128,32 @guest_leases @ll,0,48 . @nh,128,32 @guest_lease_caps return`,
		`arp operation request arp daddr ip 192.0.2.1 ether daddr ff:ff:ff:ff:ff:ff ether daddr set 02:00:00:00:00:01`,
		`ether type arp oifname != "lan1" drop`,
		`ether type arp ether daddr != 02:00:00:00:00:01 drop`,
		`ether daddr 02:00:00:00:00:02 arp daddr ip 192.0.2.2 @ll,48,48 . @nh,112,32 @guest_leases @ll,48,48 . @nh,112,32 @guest_lease_caps @nh,64,48 . @nh,112,32 @guest_leases @nh,64,48 . @nh,112,32 @guest_lease_caps`,
		`arp operation reply iifname . ether daddr . arp daddr ip . arp saddr ip @arp_requests`,
		`arp operation reply oifname . ether daddr . arp daddr ip . arp saddr ip @arp_requests`,
		`iifname @guest_ifs oifname @guest_ifs drop`,
		"ether type ip ct state established,related accept\n\t\tdrop",
	} {
		if !strings.Contains(rs, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, denied := range []string{"ether type arp accept", "0x888e, arp", "arp daddr ip 192.0.2.9", "arp daddr ip 192.0.2.53", "%!"} {
		if strings.Contains(rs, denied) {
			t.Errorf("unexpected %q", denied)
		}
	}
}

func TestGuestMissingGateway(t *testing.T) {
	for _, broken := range []string{"gateway", "port", "020000000001", "02:00:00:00:00:01", "net", "192.0.2.2/24"} {
		lan, _ := parseGuestLAN(strings.ReplaceAll(nativeGuestLAN, broken, "bad")+
			"vlan br-uow1\nvlan br-uow4095\nvlan br-uow77*\n", guestAP2)
		rs := lan.arpRules([]string{"192.0.2.53"})
		if lan.pending() != ErrGuestGateway {
			t.Errorf("bad %q: the missing gateway is not reported", broken)
		}
		if strings.Contains(rs, "update @guest_leases") || strings.Contains(rs, "arp daddr ip 192.0.2.") || strings.Contains(rs, "@nh,192,32 @guest_servers") || strings.Contains(rs, "@guest_lease") ||
			!strings.Contains(rs, "chain guest_dhcp {\n\t}") ||
			!strings.Contains(rs, "meta ibrname \"br-uow77\" goto arp_from_guest\n\t\tdrop") ||
			strings.Count(rs, "br-uow") != 5 {
			t.Errorf("bad %q left unsafe rules\n%s", broken, rs)
		}
	}
}

func TestGuestLeaseSync(t *testing.T) {
	lan, dns := parseGuestLAN(nativeGuestLAN, guestAP2)
	name := "phy0-ap2"
	rules := func() string {
		t.Helper()
		rs, err := guestRuleset([]string{name}, translate.Guest{}, dns, lan)
		if err != nil {
			t.Fatal(err)
		}
		return rs
	}
	_, after, ok := strings.Cut(rules(), "chain guest_policy_")
	if !ok {
		t.Fatal("missing policy marker")
	}
	lan.marker = "guest_policy_" + strings.Fields(after)[0]
	if rs := rules(); strings.Contains(rs, "delete table") || strings.Contains(rs, "delete set bridge unifi_guest guest_lease") ||
		strings.Contains(rs, "delete set bridge unifi_guest guest_servers") ||
		strings.Contains(rs, "delete set bridge unifi_guest vlan_hosts") ||
		!strings.Contains(rs, "flush table bridge unifi_guest") || !strings.Contains(rs, "delete set bridge unifi_guest authorized") {
		t.Fatal("identical sync must keep only the DHCP leases, the servers and the VLAN hosts")
	}
	name = "phy0-ap1"
	if rs := rules(); strings.Contains(rs, "delete table") || !strings.Contains(rs, `guest_ifs { type ifname; elements = { "phy0-ap1" }; }`) {
		t.Fatal("a renamed interface lost the DHCP bindings, or its new name is missing")
	}
	// a guest interface was there without rules: Its guests may have seeded the sets
	const seen = nativeGuestLAN + "covered phy0-ap2\nlive phy0-ap2\nlive phy0-ap1\n"
	for ifname, want := range map[string]bool{"phy0-ap2": false, "phy0-ap1": true, "phy0-ap9": false} {
		l, _ := parseGuestLAN(seen, []string{ifname})
		l.marker = lan.marker
		name = ifname
		rs, _ := guestRuleset([]string{ifname}, translate.Guest{}, dns, l)
		if strings.Contains(rs, "delete table") != want {
			t.Errorf("%s: learned sets emptied = %v, want %v", ifname, !want, want)
		}
	}
	lan.gateway = "192.0.2.3"
	if !strings.Contains(rules(), "delete table bridge unifi_guest") {
		t.Fatal("new gateway retained stale DHCP bindings")
	}
}

// The body of one chain.
func chainOf(t *testing.T, rs, name string) string {
	t.Helper()
	_, body, ok := strings.Cut(rs, "chain "+name+" {")
	if !ok {
		t.Fatalf("no chain %s", name)
	}
	body, _, _ = strings.Cut(body, "\n\t}\n")
	return body
}

// A binding counts only while it is in both sets. Its own packets renew the
// idle time, only an ACK renews the cap.
func TestGuestLeaseCap(t *testing.T) {
	lan, dns := parseGuestLAN(nativeGuestLAN, guestAP2)
	g := translate.Guest{Portal: true, PortalURL: "http://192.0.2.7:8880/guest/s/default/", PortalHost: "192.0.2.7"}
	rs, err := guestRuleset(guestAP2, g, dns, lan)
	if err != nil {
		t.Fatal(err)
	}
	const set = " { typeof @th,288,48 . @th,192,32; flags dynamic,timeout; timeout "
	for _, want := range []string{"\tset guest_leases" + set + "24h; size 4096; }\n", "\tset guest_lease_caps" + set + "4d; size 4096; }\n"} {
		if strings.Count(rs, want) != 1 {
			t.Errorf("missing %q", want)
		}
	}
	const (
		ack     = "{ @th,288,48 . @th,192,32 }"
		sender  = "@ll,48,48 . @nh,96,32 "
		refresh = sender + "@guest_leases " + sender + "@guest_lease_caps update @guest_leases { " + sender + "} return"
	)
	if src := chainOf(t, rs, "guest_source"); !strings.HasSuffix(src, "\n\t\tmeta ibrname \"br-lan\" "+refresh+"\n\t\tdrop") {
		t.Errorf("the refresh is not the last rule before the drop, behind both sets:\n%s", src)
	}
	if !strings.Contains(chainOf(t, rs, "guest_dhcp"), "update @guest_lease_caps "+ack+" update @guest_leases "+ack+" ") {
		t.Error("an ACK does not renew both sets")
	}
	// Those two rules are the only ones that write
	for text, n := range map[string]int{
		"update @guest_lease_caps ": 1, "update @guest_leases ": 2,
		"add @guest_lease": 0, "delete @guest_lease": 0, "add element": 0,
	} {
		if strings.Count(rs, text) != n {
			t.Errorf("%q is there %d times, want %d", text, strings.Count(rs, text), n)
		}
	}
	// Each lookup in the one set has the same lookup in the other next to it
	lookup := regexp.MustCompile(`(@\w+,\d+,\d+ \. @\w+,\d+,\d+) @guest_leases`)
	reads := 0
	for _, line := range strings.Split(rs, "\n") {
		all := strings.Count(line, "@guest_leases") - strings.Count(line, "update @guest_leases")
		found := lookup.FindAllStringSubmatch(line, -1)
		if len(found) != all {
			t.Errorf("a lookup with another form:\n%s", line)
		}
		for _, m := range found {
			reads++
			if !strings.Contains(line, m[0]+" "+m[1]+" @guest_lease_caps ") {
				t.Errorf("%q does not require the cap:\n%s", m[0], line)
			}
		}
	}
	if reads != 8 { // source, destination, and two in each of three ARP rules
		t.Errorf("%d lookups, want 8", reads)
	}
}

// A guest can ask for its server's MAC address as long as its binding lasts.
func TestGuestServerLifetime(t *testing.T) {
	lan, _ := parseGuestLAN(nativeGuestLAN, guestAP2)
	rs := lan.arpRules(nil)
	server := regexp.MustCompile(`update @guest_servers \{ @nh,96,32 timeout (\w+) \}`).FindAllStringSubmatch(rs, -1)
	bound := regexp.MustCompile(`set guest_lease_caps \{.* timeout (\w+);`).FindStringSubmatch(rs)
	if len(server) != 1 || bound == nil || server[0][1] != bound[1] {
		t.Errorf("a learned server lives for %v, the cap is %v", server, bound)
	}
}

// A renewal is a unicast REQUEST, and its ACK may be unicast too. Neither
// rule asks for a broadcast, and the ACK renews both sets.
func TestGuestLeaseRenewal(t *testing.T) {
	lan, _ := parseGuestLAN(nativeGuestLAN, guestAP2)
	rs := lan.arpRules(nil)
	ruleOf := func(chain, part string) string {
		t.Helper()
		var found []string
		for _, line := range strings.Split(chainOf(t, rs, chain), "\n") {
			if strings.Contains(line, part) {
				found = append(found, strings.TrimSpace(line))
			}
		}
		if len(found) != 1 {
			t.Fatalf("%d rules with %q in %s", len(found), part, chain)
		}
		return found[0]
	}
	// The one rule before it that looks at the destination lets the subnet pass
	if got := ruleOf("guest_source", "ip daddr"); got != `meta ibrname "br-lan" udp sport 68 udp dport 67 ip daddr != { 255.255.255.255, 192.0.2.0/24 } drop` {
		t.Errorf("a request to a server in the subnet: %s", got)
	}
	if got := ruleOf("guest_source", "@dhcp_requests"); got != `meta ibrname "br-lan" udp sport 68 udp dport 67 @th,64,24 0x010106 @th,1952,32 0x63825363 update @dhcp_requests { iifname . @ll,48,48 . @th,96,32 } return` {
		t.Errorf("the request rule: %s", got)
	}
	ack := ruleOf("guest_dhcp", "update ")
	for _, set := range []string{"guest_lease_caps", "guest_leases"} {
		if !strings.Contains(ack, "update @"+set+" { @th,288,48 . @th,192,32 }") {
			t.Errorf("the ACK does not renew %s: %s", set, ack)
		}
	}
	dhcp := chainOf(t, rs, "guest_dhcp")
	for _, cond := range []string{"daddr", "pkttype", "broadcast", "255.255.255.255", "ff:ff", "@ll,0,", "@nh,128,"} {
		if strings.Contains(dhcp, cond) {
			t.Errorf("a DHCP reply depends on its destination (%s):\n%s", cond, dhcp)
		}
	}
}

// Writes the ruleset with short lease timers to the file that
// UOW_GUEST_RULESET names, for a check with nft in a VM. The file with the
// suffix .again is what an identical sync loads after it.
func TestWriteGuestRuleset(t *testing.T) {
	file := os.Getenv("UOW_GUEST_RULESET")
	if file == "" {
		t.Skip("UOW_GUEST_RULESET is not set")
	}
	lan, dns := parseGuestLAN(nativeGuestLAN, guestAP2)
	for _, name := range []string{file, file + ".again"} {
		rs, err := guestRuleset(guestAP2, translate.Guest{}, dns, lan)
		if err != nil {
			t.Fatal(err)
		}
		_, after, _ := strings.Cut(rs, "chain guest_policy_")
		lan.marker = "guest_policy_" + strings.Fields(after)[0]
		for long, short := range map[string]string{guestLeaseIdle: "5s", guestLeaseCap: "15s"} {
			long = "timeout " + long + ";"
			if strings.Count(rs, long) != 1 {
				t.Fatalf("%q is not there once", long)
			}
			rs = strings.Replace(rs, long, "timeout "+short+";", 1)
		}
		if err := os.WriteFile(name, []byte(rs), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// Any host of the LAN may serve DHCP, for a client that asked. A guest may
// not, on this AP or towards another one.
func TestGuestDHCPServer(t *testing.T) {
	lan, dns := parseGuestLAN(nativeGuestLAN, guestAP2)
	rs, err := guestRuleset(guestAP2, translate.Guest{}, dns, lan)
	if err != nil {
		t.Fatal(err)
	}
	dst := chainOf(t, rs, "guest_destination")
	if !strings.Contains(dst, "iifname != @guest_ifs udp sport 67 udp dport 68 jump guest_dhcp\n\t\tudp sport 67 udp dport 68 drop\n") {
		t.Errorf("DHCP replies are not taken from every port but the guests':\n%s", dst)
	}
	dhcp := chainOf(t, rs, "guest_dhcp")
	for _, bound := range []string{"lan1", "192.0.2.1 ", "02:00:00:00:00:01"} {
		if strings.Contains(dhcp, bound) {
			t.Errorf("DHCP is bound to the gateway's %s:\n%s", bound, dhcp)
		}
	}
	for _, want := range []string{"\n\t\tip saddr != 192.0.2.0/24 drop\n", "\n\t\t@th,192,32 { 0xc0000201, 0xc0000202, 0xc6336402 } drop\n", "\n\t\t@th,192,32 @guest_servers drop\n"} {
		if i := strings.Index(dhcp, want); i < 0 || i > strings.Index(dhcp, "update @guest_lease_caps") {
			t.Errorf("%q does not come before a lease is learned:\n%s", want, dhcp)
		}
	}
	const asked = "oifname . @th,288,48 . @th,96,32 @dhcp_requests "
	if !strings.Contains(dhcp, "@th,64,24 0x020106 @th,1952,56 0x63825363350105 @th,192,32 != 0 "+asked+"update @guest_lease_caps { @th,288,48 . @th,192,32 } update @guest_leases { @th,288,48 . @th,192,32 } update @guest_servers { @nh,96,32 timeout 4d }") ||
		strings.Count(dhcp, asked) != 2 || strings.Count(dhcp, "accept") != 1 || !strings.Contains(dhcp, asked+"accept") {
		t.Errorf("a DHCP reply is not tied to a request:\n%s", dhcp)
	}
	if src := chainOf(t, rs, "guest_source"); !strings.HasPrefix(src, "\n\t\tudp sport 67 udp dport 68 drop\n\t\tmeta ibrname \"br-lan\" udp sport 68 udp dport 67 ip daddr != { 255.255.255.255, 192.0.2.0/24 } drop\n") {
		t.Errorf("a guest may serve DHCP, or ask a server outside the subnet:\n%s", src)
	}
	// DHCP from the AP itself does not pass the forward hook
	if out := chainOf(t, rs, "guest_arp_output"); !strings.Contains(out, "udp sport 67 udp dport 68 jump guest_dhcp\n") {
		t.Errorf("no lease is learned from the AP's own DHCP server:\n%s", out)
	}
}

// The guests can ask for the address of the LAN's DNS and portal hosts. The
// gateway and the AP keep the rules that name their MAC.
func TestGuestServerARP(t *testing.T) {
	lan, dns := parseGuestLAN(nativeGuestLAN, guestAP2)
	g := translate.Guest{Portal: true, PortalURL: "http://192.0.2.7:8880/guest/s/default/", PortalHost: "192.0.2.7"}
	rs, err := guestRuleset(guestAP2, g, dns, lan)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rs, "set guest_servers { typeof @nh,96,32; flags dynamic,timeout; size 256; elements = { 0xc0000235, 0xc0000201, 0xc0000207 }; }") {
		t.Error("the DNS and portal hosts are not among the servers")
	}
	const others = "ip != { 192.0.2.1, 192.0.2.2, 198.51.100.2 } "
	for chain, want := range map[string]string{
		"guest_arp_forward": "arp daddr " + others + "@nh,192,32 @guest_servers accept",
		"guest_arp":         "arp daddr " + others + "@nh,192,32 @guest_servers @ll,48,48 . @nh,112,32 @guest_leases @ll,48,48 . @nh,112,32 @guest_lease_caps @nh,64,48 . @nh,112,32 @guest_leases @nh,64,48 . @nh,112,32 @guest_lease_caps goto arp_from_guest",
		"guest_arp_out":     "arp saddr " + others + "@nh,112,32 @guest_servers goto arp_to_guest",
	} {
		if body := chainOf(t, rs, chain); !strings.Contains(body, want) || strings.Count(body, "@guest_servers") != 1 {
			t.Errorf("%s: missing %q in\n%s", chain, want, body)
		}
	}
}

// A guest that sends from the gateway's MAC does not become the uplink.
func TestGuestUplinkIsNoGuest(t *testing.T) {
	spoofed := strings.Replace(nativeGuestLAN, "020000000001 3 0", "020000000001 4 0", 1)
	if lan, _ := parseGuestLAN(spoofed, guestAP2); lan.uplink != "" || lan.gatewayKnown() {
		t.Fatalf("guest interface %q taken as the uplink", lan.uplink)
	}
	// With VLAN filtering the same MAC may have a second, real entry
	if lan, _ := parseGuestLAN(spoofed+"020000000001 3 0 12 0\n", guestAP2); lan.uplink != "lan1" {
		t.Fatalf("uplink %q", lan.uplink)
	}
}

// Only guests on br-lan need its gateway.
func TestGuestSharedLAN(t *testing.T) {
	for _, tc := range []struct {
		ifs  []string
		want bool
	}{
		{[]string{"phy0-ap2"}, true}, {[]string{"phy0-ap3"}, false}, {[]string{"phy0-ap3", "phy0-ap2"}, true},
		{[]string{"phy9-ap9"}, true}, // on no bridge yet
	} {
		if lan, _ := parseGuestLAN(nativeGuestLAN, tc.ifs); lan.shared != tc.want {
			t.Errorf("%v: shared = %v", tc.ifs, lan.shared)
		} else if lan.pending() != nil {
			t.Errorf("%v: known gateway reported as missing", tc.ifs)
		}
		lan, _ := parseGuestLAN(strings.ReplaceAll(nativeGuestLAN, "gateway", "bad"), tc.ifs)
		if (lan.pending() != nil) != tc.want {
			t.Errorf("%v without a gateway: %v", tc.ifs, lan.pending())
		}
	}
}

// The script asks for the gateway before it reads the neighbour table and
// the bridge ports, and goes on when the ping is not answered.
func TestGuestLANScriptResolves(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	for _, d := range []string{"net/br-lan/brif/lan1", "net/br-uow77/bridge", "net/br-uow77/brif/lan1.77", "net/br-uow77/brif/phy0-ap3"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(dir, "net/br-lan/address"), []byte("02:00:00:00:00:02\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "net/br-lan/brif/lan1/port_no"), []byte("0x3\n"), 0o644)
	script := strings.NewReplacer("/sys/class/net", dir+"/net", "/proc/net/arp", dir+"/arp", "/tmp/resolv.conf.d", dir).Replace(guestLANScript)
	pre := `ip() { case "$*" in *route*) echo "default via 192.0.2.1 dev br-lan proto static";; "neigh flush to 192.0.2.1 dev br-lan") : > ` + dir + `/arp; : > ` + dir + `/flushed;; *"show br-lan") echo " inet 198.51.100.2/24"; echo " inet 192.0.2.2/24";; esac; }
ping() { for a; do :; done; [ -s ` + dir + `/arp ] && return 1; echo "$a 0x1 0x2 02:00:00:00:00:01 * br-lan" > ` + dir + `/arp; echo "020000000001 3 0 12 0" > ` + dir + `/fdb; return 1; }
hexdump() { cat ` + dir + `/fdb; }
nft() { case "$*" in "list set"*) printf 'elements = { "phy0-ap3",\n "phy0-ap4" }\n';; *) return 1;; esac; }
`
	var out []byte
	// Nothing known. Then a neighbour entry that is still valid while the
	// bridge has forgotten the port: Only an ARP question brings a frame from
	// a gateway that drops pings.
	// When the port is known the entry stays: The AP needs it for its own
	// connection.
	const neigh, own, port = "192.0.2.1 0x1 0x2 02:00:00:00:00:01 * br-lan\n", "020000000002 3 1 0 0\n", "020000000001 3 0 12 0\n"
	for _, tc := range []struct {
		arp, fdb string
		flushed  bool
	}{{"", own, false}, {neigh, own, true}, {neigh, own + port, false}} {
		os.WriteFile(filepath.Join(dir, "arp"), []byte(tc.arp), 0o644)
		os.WriteFile(filepath.Join(dir, "fdb"), []byte(tc.fdb), 0o644)
		os.Remove(filepath.Join(dir, "flushed"))
		if out, err = exec.Command(sh, "-c", pre+script).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		lan, _ := parseGuestLAN(string(out), guestAP2)
		if !lan.gatewayKnown() || lan.gateway != "192.0.2.1" || lan.uplink != "lan1" || lan.subnet.String() != "192.0.2.0/24" || lan.ip != "198.51.100.2" || lan.local != "192.0.2.2" || !reflect.DeepEqual(lan.vlans, []string{"br-uow77"}) {
			t.Fatalf("gateway not resolved: %+v\n%s", lan, out)
		}
		if _, err := os.Stat(filepath.Join(dir, "flushed")); (err == nil) != tc.flushed {
			t.Fatalf("neighbour entry flushed = %v, want %v", err == nil, tc.flushed)
		}
	}
	if s := string(out); !strings.Contains(s, "covered phy0-ap3\ncovered phy0-ap4\n") || !strings.Contains(s, "live br-uow77\n") {
		t.Fatalf("interfaces not listed:\n%s", s)
	}
	if lan, _ := parseGuestLAN(string(out), []string{"phy0-ap3"}); lan.shared {
		t.Fatalf("a guest interface on a VLAN bridge taken as shared:\n%s", out)
	}
}

// Guest frames of other types are dropped on arrival. A VLAN 0 tag would hide
// ARP and IPv4 from the checks.
func TestGuestFrameTypes(t *testing.T) {
	lan, dns := parseGuestLAN(nativeGuestLAN, guestAP2)
	for _, lan := range []guestLAN{lan, {}} {
		rs, err := guestRuleset(guestAP2, translate.Guest{}, dns, lan)
		if err != nil {
			t.Fatal(err)
		}
		pre := chainOf(t, rs, "guest_arp_pre")
		if !strings.HasPrefix(pre, " type filter hook prerouting priority -310; policy accept;\n\t\tiifname @guest_ifs ether type != { ip, arp, 0x888e } drop\n") {
			t.Errorf("tagged guest frames get past the checks:\n%s", pre)
		}
	}
}

// fakeRunner answers the LAN script and keeps the scripts and the ruleset it is given.
type fakeRunner struct{ lan, rules, scripts string }

func (f *fakeRunner) Run(cmd string) ([]byte, error) {
	if cmd == guestLANScript {
		return []byte(f.lan), nil
	}
	f.scripts += cmd
	return nil, nil
}

func (f *fakeRunner) RunStdin(_ string, in []byte) ([]byte, error) {
	f.rules = string(in)
	return nil, nil
}

// SetGuest reports a missing gateway and does not take a guest interface for
// the way to it.
func TestSetGuestGateway(t *testing.T) {
	for name, tc := range map[string]struct {
		lan  string
		want error
	}{
		"known":   {nativeGuestLAN, nil},
		"missing": {strings.ReplaceAll(nativeGuestLAN, "gateway", "bad"), ErrGuestGateway},
		"spoofed": {strings.Replace(nativeGuestLAN, "020000000001 3 0", "020000000001 4 0", 1), ErrGuestGateway},
	} {
		f := &fakeRunner{lan: tc.lan}
		if _, err := setGuest(f, guestAP2, translate.Guest{}); err != tc.want {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		if open := strings.Contains(f.rules, "@guest_leases "); open != (tc.want == nil) || f.rules == "" {
			t.Errorf("%s: open for guests = %v\n%s", name, open, f.rules)
		}
	}
}

// A portal host that is a DNS server too is listed once.
func TestGuestServersOnce(t *testing.T) {
	lan, dns := parseGuestLAN(nativeGuestLAN, guestAP2)
	rs, err := guestRuleset(guestAP2, translate.Guest{Portal: true, PortalURL: "http://192.0.2.53:8880/guest/", PortalHost: "192.0.2.53"}, dns, lan)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rs, "size 256; elements = { 0xc0000235, 0xc0000201 }; }") {
		t.Error("the portal host is listed twice")
	}
}

// The gateway is in the second subnet of br-lan. The AP's ARP uses its
// address there, the DNS forwarder the first one, and no guest gets either.
func TestGuestTwoSubnets(t *testing.T) {
	out := strings.Replace(nativeGuestLAN, "ip 192.0.2.2\nnet 192.0.2.2/24\nnet 198.51.100.2/24\n", "ip 198.51.100.2\nnet 198.51.100.2/24\nnet 192.0.2.2/24\n", 1)
	f := &fakeRunner{lan: out}
	if _, err := setGuest(f, guestAP2, translate.Guest{}); err != nil {
		t.Fatal(err)
	}
	for chain, want := range map[string]string{
		"guest_arp_out": `ether saddr 02:00:00:00:00:02 arp saddr ether 02:00:00:00:00:02 arp saddr ip 192.0.2.2 goto arp_to_guest`,
		"guest_arp":     `ether daddr 02:00:00:00:00:02 arp daddr ip 192.0.2.2 `,
		"guest_arp_pre": `arp daddr ip 192.0.2.2 ether daddr ff:ff:ff:ff:ff:ff ether daddr set 02:00:00:00:00:02`,
		"guest_dhcp":    `@th,192,32 { 0xc0000201, 0xc6336402, 0xc0000202 } drop`,
	} {
		if body := chainOf(t, f.rules, chain); !strings.Contains(body, want) {
			t.Errorf("%s: missing %q in\n%s", chain, want, body)
		}
	}
	if !strings.Contains(f.scripts, "--listen-address=198.51.100.2 ") {
		t.Error("the DNS forwarder does not listen where redirect sends the queries")
	}
}

// Of two subnets that hold the gateway the smaller one is used, as the kernel
// does. An almost open prefix is none.
func TestGuestSubnetChoice(t *testing.T) {
	for nets, want := range map[string]string{
		"net 192.0.0.2/16\nnet 192.0.2.2/24\n": "192.0.2.0/24",
		"net 192.0.2.2/24\nnet 192.0.0.2/16\n": "192.0.2.0/24",
		"net 192.0.2.2/8\n":                    "192.0.0.0/8",
		"net 192.0.2.2/7\n":                    "",
		"net 0.0.0.0/0\n":                      "",
	} {
		lan, _ := parseGuestLAN(strings.Replace(nativeGuestLAN, "net 192.0.2.2/24\n", nets, 1), guestAP2)
		if got := lan.subnet.String(); lan.gatewayKnown() != (want != "") || (want != "" && got != want) {
			t.Errorf("%q gave %s, want %q", nets, got, want)
		}
	}
}

// The AP answers DNS and the portal on br-lan only. On a VLAN bridge guests
// use the DNS server of their own network and nothing else that is private.
func TestGuestVLANDNS(t *testing.T) {
	f := &fakeRunner{lan: nativeGuestLAN}
	g := translate.Guest{Restricted: []string{"192.168.0.0/16"}}
	if _, err := setGuest(f, []string{"phy0-ap2", "phy0-ap3"}, g); err != nil {
		t.Fatal(err)
	}
	if pre := chainOf(t, f.rules, "prerouting_hook"); strings.Count(pre, "\n") != 1 || !strings.Contains(pre, `iifname @guest_ifs meta ibrname "br-lan" meta l4proto { tcp, udp } th dport 53 meta mark set 0x40000000`) {
		t.Errorf("DNS is not intercepted on br-lan alone:\n%s", pre)
	}
	if !strings.Contains(f.rules, "\tset vlan_hosts { type ifname . ether_addr . ipv4_addr; flags dynamic,timeout; timeout 1h; size 4096; }\n") {
		t.Error("the set of the guest VLAN's hosts is missing or another one")
	}
	const learn = `meta obrname "br-uow77" iifname != @guest_ifs arp htype 1 arp ptype 0x0800 arp hlen 6 arp plen 4 arp saddr ip != 0.0.0.0 update @vlan_hosts { meta obrname . ether saddr . arp saddr ip }`
	out := chainOf(t, f.rules, "guest_arp_out")
	if i := strings.Index(out, learn); i < 0 || i > strings.Index(out, `meta obrname "br-uow77" goto arp_to_guest`) || strings.Count(f.rules, "update @vlan_hosts") != 2 {
		t.Errorf("hosts of the guest VLAN are not learned from their ARP:\n%s", out)
	}
	const use = `meta ibrname . ether daddr . ip daddr @vlan_hosts meta l4proto { tcp, udp } th dport 53 update @vlan_hosts { meta ibrname . ether daddr . ip daddr } accept`
	in := chainOf(t, f.rules, "guest_in")
	if i := strings.Index(in, use); i < 0 || i > strings.Index(in, "ip daddr @restricted drop") || strings.Count(in, "@vlan_hosts") != 2 {
		t.Errorf("DNS on the guest VLAN:\n%s", in)
	}
}

// With the portal on, guests on a VLAN bridge are cut off and SetGuest says
// so. Guests on br-lan keep the portal, there only.
func TestGuestPortalVLAN(t *testing.T) {
	g := translate.Guest{Portal: true, PortalURL: "http://192.0.2.7:8880/guest/s/default/", PortalHost: "192.0.2.7"}
	noGateway := strings.ReplaceAll(nativeGuestLAN, "gateway", "bad")
	for _, tc := range []struct {
		lan             string
		ifs             []string
		gateway, portal bool
	}{
		{nativeGuestLAN, []string{"phy0-ap2"}, false, false},
		{nativeGuestLAN, []string{"phy0-ap3"}, false, true},
		{nativeGuestLAN, []string{"phy0-ap2", "phy0-ap3"}, false, true},
		{noGateway, []string{"phy0-ap2", "phy0-ap3"}, true, true},
	} {
		f := &fakeRunner{lan: tc.lan}
		_, err := setGuest(f, tc.ifs, g)
		if errors.Is(err, ErrGuestGateway) != tc.gateway || errors.Is(err, ErrGuestPortalVLAN) != tc.portal || (err != nil) != (tc.gateway || tc.portal) {
			t.Errorf("%v: %v", tc.ifs, err)
		}
		// Every chain that a VLAN bridge has to pass ends in a drop
		if strings.Contains(f.rules, "br-uow77") {
			t.Errorf("%v: rules for the VLAN bridge\n%s", tc.ifs, f.rules)
		}
		pre := chainOf(t, f.rules, "prerouting_hook")
		if strings.Count(pre, "iifname @guest_ifs") != 3 || strings.Count(pre, `iifname @guest_ifs meta ibrname "br-lan" `) != 3 {
			t.Errorf("the portal is not intercepted on br-lan alone:\n%s", pre)
		}
		if in := chainOf(t, f.rules, "input_hook"); !strings.Contains(in, `iifname @guest_ifs meta ibrname "br-lan" ether type ip tcp dport 8882 accept`) {
			t.Errorf("the callback is not limited to br-lan:\n%s", in)
		}
	}
	// Without the portal the VLAN bridge is open again
	f := &fakeRunner{lan: nativeGuestLAN}
	if _, err := setGuest(f, []string{"phy0-ap3"}, translate.Guest{}); err != nil || !strings.Contains(chainOf(t, f.rules, "guest_source"), `meta ibrname "br-uow77" return`) {
		t.Errorf("guest VLAN without a portal: %v\n%s", err, f.rules)
	}
}
