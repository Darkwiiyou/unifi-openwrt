// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"crypto/sha256"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Only the native LAN shares the management gateway. Under bridge VLAN
// filtering the L3 device is br-lan.1 but nft still sees the br-lan bridge.
const guestLANScript = `sed -n 's/^nameserver \([0-9.]*\)$/dns \1/p' /tmp/resolv.conf.d/resolv.conf.auto 2>/dev/null
echo "mac $(cat /sys/class/net/br-lan/address)"
echo "ip $({ ip -4 addr show br-lan.1 2>/dev/null; ip -4 addr show br-lan; } | sed -n 's/.*inet \([0-9.]*\).*/\1/p' | head -1)"
ip -4 route show default | awk '$1=="default" && $2=="via" && $4=="dev" && ($5=="br-lan" || $5=="br-lan.1") {print $3, $5; exit}' |
while read -r gw dev; do
  awk -v gw="$gw" -v dev="$dev" '$1==gw && $3 ~ /^0x[26]$/ && $6==dev {print "gateway", gw, $4; exit}' /proc/net/arp
done
for port in /sys/class/net/br-lan/brif/*; do
  [ -e "$port/port_no" ] || continue
  echo "port ${port##*/} $(cat "$port/port_no")"
done
hexdump -v -e '6/1 "%02x" 1/1 " %u" 1/1 " %u" 1/4 " %u" 1/1 " %u" 3/1 "" "\n"' /sys/class/net/br-lan/brforward 2>/dev/null
nft list table bridge unifi_guest 2>/dev/null | awk '$1 == "chain" && $2 ~ /^guest_policy_/ { print "marker", $2 }'
for br in /sys/class/net/br-uow[0-9]*; do
  [ -d "$br/bridge" ] || continue
  echo "vlan ${br##*/}"
done`

type guestLAN struct {
	ip, mac, gateway, gatewayMAC string
	uplink, marker               string
	vlans                        []string
}

func parseGuestLAN(out string) (guestLAN, []string) {
	var lan guestLAN
	var dns []string
	seen := map[string]bool{}
	ports := map[int]string{}
	validMAC := func(s string) bool {
		m, err := net.ParseMAC(s)
		return err == nil && macOK.MatchString(s) && m[0]&1 == 0 && s != "00:00:00:00:00:00"
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		addr, err := netip.ParseAddr(f[1])
		ip := err == nil && addr.Is4() && addr.IsGlobalUnicast()
		switch {
		case f[0] == "port" && len(f) == 3 && ifnameOK.MatchString(f[1]):
			if n, err := strconv.ParseInt(f[2], 0, 32); err == nil && n > 0 {
				ports[int(n)] = f[1]
			}
		case f[0] == "marker":
			lan.marker = f[1]
		case f[0] == "mac" && validMAC(f[1]):
			lan.mac = f[1]
		case f[0] == "ip" && ip:
			lan.ip = f[1]
		case f[0] == "gateway" && ip && len(f) == 3 && validMAC(f[2]):
			lan.gateway, lan.gatewayMAC = f[1], f[2]
		case f[0] == "dns" && ip && !seen[f[1]]:
			seen[f[1]] = true
			dns = append(dns, f[1])
		case f[0] == "vlan":
			id, err := strconv.Atoi(strings.TrimPrefix(f[1], "br-uow"))
			if err == nil && id > 1 && id <= 4094 && f[1] == "br-uow"+strconv.Itoa(id) {
				lan.vlans = append(lan.vlans, f[1])
			}
		}
	}
	for _, e := range parseFDB([]byte(out)) {
		if e.MAC == lan.gatewayMAC && !e.Local {
			lan.uplink = ports[e.Port]
			break
		}
	}
	if lan.gateway != "" && !seen[lan.gateway] {
		dns = append(dns, lan.gateway)
	}
	return lan, dns
}

// Keep DHCP bindings across an identical sync. A changed gateway, bridge,
// policy or interface list replaces the entire table, as on first install.
func (lan guestLAN) retainLeases(rules string) string {
	marker := fmt.Sprintf("guest_policy_%x", sha256.Sum256([]byte(rules)))
	if marker == lan.marker {
		var reset strings.Builder
		reset.WriteString("flush table bridge unifi_guest\n")
		for _, set := range []string{"guest_ifs", "restricted", "pre_allow", "dns", "authorized", "arp_requests", "dhcp_requests"} {
			fmt.Fprintf(&reset, "delete set bridge unifi_guest %s\n", set)
		}
		rules = strings.Replace(rules, "delete table bridge unifi_guest\n", reset.String(), 1)
	}
	return strings.Replace(rules, "table bridge unifi_guest {\n", "table bridge unifi_guest {\n\tchain "+marker+" { }\n", 1)
}

// Only deliver ARP replies for a recent question on that guest port, in
// either direction. Keep VLANs on their own bridge, where the AP has no
// IPv4 address or default route.
func (lan guestLAN) arpRules() string {
	var in, out, pre, fwd, src, dst strings.Builder
	for _, br := range lan.vlans {
		fmt.Fprintf(&in, "\t\tmeta ibrname %q goto arp_from_guest\n", br)
		fmt.Fprintf(&out, "\t\tmeta obrname %q goto arp_to_guest\n", br)
		fmt.Fprintf(&src, "\t\tmeta ibrname %q return\n", br)
		fmt.Fprintf(&dst, "\t\tmeta obrname %q return\n", br)
	}
	if lan.gatewayMAC != "" && lan.gateway != "" && lan.uplink != "" {
		// A DHCPACK from the gateway establishes a guest's MAC/IP binding.
		// Offsets in bits from the UDP header: BOOTP op/htype/hlen (64),
		// xid (96), yiaddr (192), chaddr (288), cookie and message type
		// (1952). The 24h binding timeout is fixed, not DHCP option 51.
		fmt.Fprintf(&dst, `		meta obrname "br-lan" iifname %[3]q ether saddr %[2]s ip saddr %[1]s udp sport 67 udp dport 68 @th,64,24 0x020106 @th,1952,56 0x63825363350105 oifname . @th,288,48 . @th,96,32 @dhcp_requests update @guest_leases { @th,288,48 . @th,192,32 }
		meta obrname "br-lan" iifname %[3]q ether saddr %[2]s ip saddr %[1]s udp sport 67 udp dport 68 accept
		udp sport 67 udp dport 68 drop
		meta obrname "br-lan" @ll,0,48 . @nh,128,32 @guest_leases return
`, lan.gateway, lan.gatewayMAC, lan.uplink)
		// Limit forwarding to the learned gateway port even if the bridge
		// later floods an unknown unicast. AP-directed ARP stays local.
		fmt.Fprintf(&fwd, `		iifname @guest_ifs meta ibrname "br-lan" ether type arp oifname != %q drop
		iifname @guest_ifs meta ibrname "br-lan" ether type arp ether daddr != %s drop
`, lan.uplink, lan.gatewayMAC)
		src.WriteString(`		meta ibrname "br-lan" @ll,48,48 . @nh,96,32 @guest_leases return
`)
		for _, peer := range [][2]string{{lan.gateway, lan.gatewayMAC}, {lan.ip, lan.mac}} {
			ip, mac := peer[0], peer[1]
			if ip == "" || mac == "" {
				continue
			}
			// Turn broadcasts into unicast before the bridge selects ports.
			fmt.Fprintf(&pre, `		iifname @guest_ifs meta ibrname "br-lan" arp operation request arp daddr ip %s ether daddr ff:ff:ff:ff:ff:ff ether daddr set %s
`, ip, mac)
			fmt.Fprintf(&in, `		meta ibrname "br-lan" ether daddr %s arp daddr ip %s @ll,48,48 . @nh,112,32 @guest_leases @nh,64,48 . @nh,112,32 @guest_leases goto arp_from_guest
`, mac, ip)
			fmt.Fprintf(&out, `		meta obrname "br-lan" ether saddr %[1]s arp saddr ether %[1]s arp saddr ip %[2]s goto arp_to_guest
`, mac, ip)
		}
	}
	return fmt.Sprintf(`	set guest_leases { typeof @th,288,48 . @th,192,32; flags dynamic,timeout; timeout 24h; size 4096; }
	set dhcp_requests { typeof iifname . @ll,48,48 . @th,96,32; flags dynamic,timeout; timeout 1m; size 4096; }
	set arp_requests { type ifname . ether_addr . ipv4_addr . ipv4_addr; flags dynamic,timeout; timeout 10s; size 4096; }
	chain guest_source {
		meta ibrname "br-lan" udp sport 68 udp dport 67 @th,64,24 0x010106 @th,1952,32 0x63825363 update @dhcp_requests { iifname . @ll,48,48 . @th,96,32 } return
%s		drop
	}
	chain guest_destination {
%s		drop
	}
	chain guest_arp_pre { type filter hook prerouting priority -310; policy accept;
		iifname @guest_ifs ether type ip jump guest_source
%s	}
	chain guest_arp_forward { type filter hook forward priority -10; policy accept;
%s	}
	chain guest_arp {
%s		drop
	}
	chain guest_arp_out {
%s		drop
	}
	chain arp_from_guest {
		arp htype 1 arp ptype 0x0800 arp hlen 6 arp plen 4 arp operation request update @arp_requests { iifname . ether saddr . arp saddr ip . arp daddr ip } accept
		arp htype 1 arp ptype 0x0800 arp hlen 6 arp plen 4 arp operation reply iifname . ether daddr . arp daddr ip . arp saddr ip @arp_requests iifname . arp daddr ether . arp daddr ip . arp saddr ip @arp_requests accept
		drop
	}
	chain arp_to_guest {
		arp htype 1 arp ptype 0x0800 arp hlen 6 arp plen 4 arp operation request update @arp_requests { oifname . ether saddr . arp saddr ip . arp daddr ip } accept
		arp htype 1 arp ptype 0x0800 arp hlen 6 arp plen 4 arp operation reply oifname . ether daddr . arp daddr ip . arp saddr ip @arp_requests oifname . arp daddr ether . arp daddr ip . arp saddr ip @arp_requests accept
		drop
	}
	chain guest_arp_output { type filter hook output priority 0; policy accept;
		oifname @guest_ifs ether type arp jump guest_arp_out
	}
`, src.String(), dst.String(), pre.String(), fwd.String(), in.String(), out.String())
}
