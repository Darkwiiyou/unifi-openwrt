// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"reflect"
	"strings"
	"testing"

	"github.com/antoniocosta/unifi-openwrt/internal/translate"
)

const nativeGuestLAN = `ip 192.0.2.2
mac 02:00:00:00:00:02
dns 192.0.2.53
dns 192.0.2.53
gateway 192.0.2.1 02:00:00:00:00:01
port lan1 0x0003
020000000001 3 0 12 0
vlan br-uow77
`

func TestGuestARPIsolation(t *testing.T) {
	lan, dns := parseGuestLAN(nativeGuestLAN)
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
		`iifname "lan1" ether saddr 02:00:00:00:00:01 ip saddr 192.0.2.1 udp sport 67 udp dport 68 @th,64,24 0x020106 @th,1952,56 0x63825363350105 oifname . @th,288,48 . @th,96,32 @dhcp_requests update @guest_leases { @th,288,48 . @th,192,32 }`,
		`@ll,48,48 . @nh,96,32 @guest_leases return`,
		`@ll,0,48 . @nh,128,32 @guest_leases return`,
		`arp operation request arp daddr ip 192.0.2.1 ether daddr ff:ff:ff:ff:ff:ff ether daddr set 02:00:00:00:00:01`,
		`ether type arp oifname != "lan1" drop`,
		`ether type arp ether daddr != 02:00:00:00:00:01 drop`,
		`ether daddr 02:00:00:00:00:02 arp daddr ip 192.0.2.2 @ll,48,48 . @nh,112,32 @guest_leases @nh,64,48 . @nh,112,32 @guest_leases`,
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
	for _, broken := range []string{"gateway", "port", "020000000001", "02:00:00:00:00:01"} {
		lan, _ := parseGuestLAN(strings.ReplaceAll(nativeGuestLAN, broken, "bad") +
			"vlan br-uow1\nvlan br-uow4095\nvlan br-uow77*\n")
		rs := lan.arpRules()
		if strings.Contains(rs, "update @guest_leases") || strings.Contains(rs, "arp daddr ip 192.0.2.") ||
			!strings.Contains(rs, "meta ibrname \"br-uow77\" goto arp_from_guest\n\t\tdrop") ||
			strings.Count(rs, "br-uow") != 4 {
			t.Errorf("bad %q left unsafe rules\n%s", broken, rs)
		}
	}
}

func TestGuestLeaseSync(t *testing.T) {
	lan, dns := parseGuestLAN(nativeGuestLAN)
	rules := func() string {
		t.Helper()
		rs, err := guestRuleset([]string{"phy0-ap2"}, translate.Guest{}, dns, lan)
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
	if rs := rules(); strings.Contains(rs, "delete table") || strings.Contains(rs, "delete set bridge unifi_guest guest_leases") ||
		!strings.Contains(rs, "flush table bridge unifi_guest") || !strings.Contains(rs, "delete set bridge unifi_guest authorized") {
		t.Fatal("identical sync must keep only DHCP leases")
	}
	lan.gateway = "192.0.2.3"
	if !strings.Contains(rules(), "delete table bridge unifi_guest") {
		t.Fatal("new gateway retained stale DHCP bindings")
	}
}
