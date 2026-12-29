// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// ErrGuestGateway: The rules are loaded, but guests on the shared LAN stay
// cut off because its gateway is not known yet. Call SetGuest again later.
var ErrGuestGateway = errors.New("The gateway of br-lan is not known (no default route through it, no address of the AP in its subnet, or no neighbour entry or bridge port for it)")

// ErrGuestPortalVLAN: The rules are loaded, but guests on VLAN bridges are
// cut off. The portal needs an address of the AP in their network.
var ErrGuestPortalVLAN = errors.New("The guest portal is not supported on a guest VLAN yet")

// The lifetime of a guest's MAC/IP binding, as nft timeouts. It ends after
// guestLeaseIdle without an IPv4 packet from the guest, and at the latest
// guestLeaseCap after the last DHCP ACK.
const (
	guestLeaseIdle = "24h"
	guestLeaseCap  = "4d"
)

// Only the native LAN shares the management gateway. Under bridge VLAN
// filtering the L3 device is br-lan.1 but nft still sees the br-lan bridge.
// The bridge knows the gateway's port only while it has seen a frame from it
// in the last minutes. A gateway may drop pings, so when the first ping did
// not bring one the neighbour entry is flushed: The next ping then has to ask
// by ARP, and the gateway's ARP reply teaches the bridge the port.
const guestLANScript = `fdb() { hexdump -v -e '6/1 "%02x" 1/1 " %u" 1/1 " %u" 1/4 " %u" 1/1 " %u" 3/1 "" "\n"' /sys/class/net/br-lan/brforward 2>/dev/null; }
sed -n 's/^nameserver \([0-9.]*\)$/dns \1/p' /tmp/resolv.conf.d/resolv.conf.auto 2>/dev/null
echo "mac $(cat /sys/class/net/br-lan/address)"
echo "ip $({ ip -4 addr show br-lan.1 2>/dev/null; ip -4 addr show br-lan; } | sed -n 's/.*inet \([0-9.]*\).*/\1/p' | head -1)"
{ ip -4 addr show br-lan.1 2>/dev/null; ip -4 addr show br-lan; } | sed -n 's/.*inet \([0-9./]*\).*/net \1/p'
ip -4 route show default | awk '$1=="default" && $2=="via" && $4=="dev" && ($5=="br-lan" || $5=="br-lan.1") {print $3, $5; exit}' |
while read -r gw dev; do
  neigh() { awk -v gw="$gw" -v dev="$dev" '$1==gw && $3 ~ /^0x[26]$/ && $6==dev {print "gateway", gw, $4; exit}' /proc/net/arp; }
  ping -c 1 -W 1 "$gw" >/dev/null 2>&1 </dev/null
  mac=$(neigh)
  if ! fdb | grep -q "^$(echo "${mac##* }" | tr -d :) "; then
    ip neigh flush to "$gw" dev "$dev" >/dev/null 2>&1
    ping -c 2 -W 1 "$gw" >/dev/null 2>&1 </dev/null
  fi
  neigh
done
for port in /sys/class/net/br-lan/brif/*; do
  [ -e "$port/port_no" ] || continue
  echo "port ${port##*/} $(cat "$port/port_no")"
done
fdb
nft list table bridge unifi_guest 2>/dev/null | awk '$1 == "chain" && $2 ~ /^guest_policy_/ { print "marker", $2 }'
nft list set bridge unifi_guest guest_ifs 2>/dev/null | grep -o '"[^"]*"' | tr -d '"' | sed 's/^/covered /'
for i in /sys/class/net/*; do echo "live ${i##*/}"; done
for br in /sys/class/net/br-uow[0-9]*; do
  [ -d "$br/bridge" ] || continue
  echo vlan "${br##*/}" $(ls "$br/brif" 2>/dev/null)
done`

type guestLAN struct {
	// ip is the first address of br-lan, the one nft redirect sends to. The
	// kernel asks for a guest's MAC from the address in the guest's subnet,
	// local. They differ when br-lan has more than one subnet.
	ip, local                string
	addrs                    []string // all addresses of the AP on br-lan
	mac, gateway, gatewayMAC string
	uplink, marker           string
	subnet                   netip.Prefix // of br-lan, the one that holds the gateway
	vlans                    []string
	shared                   bool // a guest interface is on br-lan, not on a VLAN bridge
	tagged                   bool // a guest interface is on a VLAN bridge
	uncovered                bool // a guest interface exists that the present rules do not name
}

func parseGuestLAN(out string, ifnames []string) (guestLAN, []string) {
	var lan guestLAN
	var dns []string
	seen := map[string]bool{}
	ports := map[int]string{}
	tagged := map[string]bool{}
	live, covered := map[string]bool{}, map[string]bool{}
	var nets []netip.Prefix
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
		case f[0] == "live":
			live[f[1]] = true
		case f[0] == "covered":
			covered[f[1]] = true
		case f[0] == "marker":
			lan.marker = f[1]
		case f[0] == "mac" && validMAC(f[1]):
			lan.mac = f[1]
		case f[0] == "ip" && ip:
			lan.ip = f[1]
		case f[0] == "net":
			p, err := netip.ParsePrefix(f[1])
			if err != nil || !p.Addr().Is4() {
				continue
			}
			if a := p.Addr().String(); !slices.Contains(lan.addrs, a) {
				lan.addrs = append(lan.addrs, a)
			}
			if p.Bits() >= 8 {
				nets = append(nets, p)
			}
		case f[0] == "gateway" && ip && len(f) == 3 && validMAC(f[2]):
			lan.gateway, lan.gatewayMAC = f[1], f[2]
		case f[0] == "dns" && ip && !seen[f[1]]:
			seen[f[1]] = true
			dns = append(dns, f[1])
		case f[0] == "vlan":
			id, err := strconv.Atoi(strings.TrimPrefix(f[1], "br-uow"))
			if err == nil && id > 1 && id <= 4094 && f[1] == "br-uow"+strconv.Itoa(id) {
				lan.vlans = append(lan.vlans, f[1])
				for _, port := range f[2:] {
					tagged[port] = true
				}
			}
		}
	}
	for _, e := range parseFDB([]byte(out)) {
		// A guest that sends from the gateway's MAC moves the entry to its
		// own port. That port is never the way to the gateway.
		if p := ports[e.Port]; e.MAC == lan.gatewayMAC && !e.Local && !slices.Contains(ifnames, p) {
			lan.uplink = p
			break
		}
	}
	if gw, err := netip.ParseAddr(lan.gateway); err == nil {
		for _, p := range nets {
			if p.Contains(gw) && p.Bits() > lan.subnet.Bits() {
				lan.subnet, lan.local = p.Masked(), p.Addr().String()
			}
		}
	}
	lan.tagged = slices.ContainsFunc(ifnames, func(i string) bool { return tagged[i] })
	lan.uncovered = slices.ContainsFunc(ifnames, func(i string) bool { return live[i] && !covered[i] })
	lan.shared = slices.ContainsFunc(ifnames, func(i string) bool { return !tagged[i] })
	if lan.gateway != "" && !seen[lan.gateway] {
		dns = append(dns, lan.gateway)
	}
	return lan, dns
}

func (lan guestLAN) gatewayKnown() bool {
	return lan.gatewayMAC != "" && lan.gateway != "" && lan.uplink != "" && lan.subnet.IsValid()
}

// gatewayDrop is a rule against guests that send from the gateway's MAC. The
// bridge learns the port of an ordinary frame after prerouting, so there it
// cannot move the gateway to a guest port, which hides the uplink and makes
// the next sync clear all bindings. It does not depend on the uplink, as it is
// needed most when the gateway is on a guest port already. A frame to
// 01:80:c2:00:00:0e is learned before any hook and can still move it.
func gatewayDrop(mac string) string {
	if mac == "" {
		return ""
	}
	return fmt.Sprintf("\t\tiifname @guest_ifs meta ibrname \"br-lan\" ether saddr %s drop\n", mac)
}

// ipHex writes an IPv4 address as the number that a raw nft match takes.
func ipHex(s string) string {
	a, _ := netip.ParseAddr(s)
	return fmt.Sprintf("%#x", a.AsSlice())
}

// pending tells the caller of SetGuest that guests on br-lan are still cut
// off. Guests on VLAN bridges do not need the gateway of br-lan.
func (lan guestLAN) pending() error {
	if lan.shared && !lan.gatewayKnown() {
		return ErrGuestGateway
	}
	return nil
}

// Keep what was learned while the rules it depends on stay the same. A changed
// gateway, bridge, server or rule replaces the entire table, as on first
// install. base is rules without the parts that do not count: The interfaces,
// as a binding names none and a Wi-Fi reload can rename them, and the
// restricted and pre-allowed ranges, as no rule that learns or checks a binding
// reads them. The servers count: No guest may hold the address of one. When a
// guest interface was there without rules, its guests could have put something
// in the learned sets.
func (lan guestLAN) retainLeases(rules, base string) string {
	marker := fmt.Sprintf("guest_policy_%x", sha256.Sum256([]byte(base)))
	if marker == lan.marker && !lan.uncovered {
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
// IPv4 address or default route. The servers are the hosts of the LAN that
// guests may use (DNS, portal). A DHCP server joins them with its first ACK.
// Their set holds plain numbers, as nft compares yiaddr with nothing else.
// Guest frames of any other type are dropped on arrival: A frame tagged with
// VLAN 0 would pass the checks on ARP and IPv4 unseen, and a bridge that
// filters VLANs then removes the tag.
func (lan guestLAN) arpRules(servers []string) string {
	hex := make([]string, len(servers))
	for i, s := range servers {
		hex[i] = ipHex(s)
	}
	var in, out, pre, fwd, src, dst, dhcp, req strings.Builder
	for _, br := range lan.vlans {
		fmt.Fprintf(&in, "\t\tmeta ibrname %q goto arp_from_guest\n", br)
		// A host whose ARP arrives from outside the guest ports is in the
		// guests' own network. guest_in lets them use it for DNS. An ARP
		// probe has no sender address and teaches nothing.
		fmt.Fprintf(&out, "\t\tmeta obrname %q iifname != @guest_ifs arp htype 1 arp ptype 0x0800 arp hlen 6 arp plen 4 arp saddr ip != 0.0.0.0 update @vlan_hosts { meta obrname . ether saddr . arp saddr ip }\n", br)
		fmt.Fprintf(&out, "\t\tmeta obrname %q goto arp_to_guest\n", br)
		fmt.Fprintf(&src, "\t\tmeta ibrname %q return\n", br)
		fmt.Fprintf(&dst, "\t\tmeta obrname %q return\n", br)
	}
	pre.WriteString(gatewayDrop(lan.gatewayMAC))
	if lan.gatewayKnown() {
		// The gateway and the AP are never servers in the rules below. They
		// have rules of their own, bound to their MAC.
		own, ownHex := lan.gateway, ipHex(lan.gateway)
		for _, a := range lan.addrs {
			own += ", " + a
			ownHex += ", " + ipHex(a)
		}
		// Any host of the subnet that is not a guest may serve DHCP, the AP
		// included. Its ACK to a recent request establishes the guest's
		// MAC/IP binding. A reply that was routed here teaches nothing: The
		// guest may have asked a server of its own on the internet. No reply
		// can hand a guest the address of the gateway, the AP or a server.
		// An ACK without an address (DHCPINFORM) passes and binds nothing.
		// Offsets in bits from the UDP header: BOOTP op/htype/hlen (64),
		// xid (96), yiaddr (192), chaddr (288), cookie and message type
		// (1952). The lifetime of a binding is fixed, as nft cannot use DHCP
		// option 51 as a timeout. Only an ACK writes guest_lease_caps, and a
		// binding counts only while it is in both sets. The server stays known
		// as long, so that the guest can ask for its MAC at a renewal.
		dst.WriteString(`		iifname != @guest_ifs udp sport 67 udp dport 68 jump guest_dhcp
		udp sport 67 udp dport 68 drop
		meta obrname "br-lan" @ll,0,48 . @nh,128,32 @guest_leases @ll,0,48 . @nh,128,32 @guest_lease_caps return
`)
		fmt.Fprintf(&dhcp, `		ip saddr != %s drop
		@th,192,32 { %s } drop
		@th,192,32 @guest_servers drop
		meta obrname "br-lan" @th,64,24 0x020106 @th,1952,56 0x63825363350105 @th,192,32 != 0 oifname . @th,288,48 . @th,96,32 @dhcp_requests update @guest_lease_caps { @th,288,48 . @th,192,32 } update @guest_leases { @th,288,48 . @th,192,32 } update @guest_servers { @nh,96,32 timeout %s }
		meta obrname "br-lan" @th,64,24 0x020106 oifname . @th,288,48 . @th,96,32 @dhcp_requests accept
`, lan.subnet, ownHex, guestLeaseCap)
		// A renewal sent to a server behind a relay would get its answer from
		// outside the subnet. Without one the client asks by broadcast.
		fmt.Fprintf(&req, `		meta ibrname "br-lan" udp sport 68 udp dport 67 ip daddr != { 255.255.255.255, %s } drop
`, lan.subnet)
		// Limit forwarding to the learned gateway port even if the bridge
		// later floods an unknown unicast. AP-directed ARP stays local.
		// A server may be on any port.
		fmt.Fprintf(&fwd, `		iifname @guest_ifs meta ibrname "br-lan" ether type arp arp daddr ip != { %[3]s } @nh,192,32 @guest_servers accept
		iifname @guest_ifs meta ibrname "br-lan" ether type arp oifname != %[1]q drop
		iifname @guest_ifs meta ibrname "br-lan" ether type arp ether daddr != %[2]s drop
`, lan.uplink, lan.gatewayMAC, own)
		// The guest's own packets keep its binding from going idle. An update
		// adds a missing element, so both sets have to match before it.
		src.WriteString(`		meta ibrname "br-lan" @ll,48,48 . @nh,96,32 @guest_leases @ll,48,48 . @nh,96,32 @guest_lease_caps update @guest_leases { @ll,48,48 . @nh,96,32 } return
`)
		for _, peer := range [][2]string{{lan.gateway, lan.gatewayMAC}, {lan.local, lan.mac}} {
			ip, mac := peer[0], peer[1]
			if ip == "" || mac == "" {
				continue
			}
			// Turn broadcasts into unicast before the bridge selects ports.
			fmt.Fprintf(&pre, `		iifname @guest_ifs meta ibrname "br-lan" arp operation request arp daddr ip %s ether daddr ff:ff:ff:ff:ff:ff ether daddr set %s
`, ip, mac)
			fmt.Fprintf(&in, `		meta ibrname "br-lan" ether daddr %s arp daddr ip %s @ll,48,48 . @nh,112,32 @guest_leases @ll,48,48 . @nh,112,32 @guest_lease_caps @nh,64,48 . @nh,112,32 @guest_leases @nh,64,48 . @nh,112,32 @guest_lease_caps goto arp_from_guest
`, mac, ip)
			fmt.Fprintf(&out, `		meta obrname "br-lan" ether saddr %[1]s arp saddr ether %[1]s arp saddr ip %[2]s goto arp_to_guest
`, mac, ip)
		}
		fmt.Fprintf(&in, `		meta ibrname "br-lan" arp daddr ip != { %s } @nh,192,32 @guest_servers @ll,48,48 . @nh,112,32 @guest_leases @ll,48,48 . @nh,112,32 @guest_lease_caps @nh,64,48 . @nh,112,32 @guest_leases @nh,64,48 . @nh,112,32 @guest_lease_caps goto arp_from_guest
`, own)
		fmt.Fprintf(&out, `		meta obrname "br-lan" arp saddr ip != { %s } @nh,112,32 @guest_servers goto arp_to_guest
`, own)
	}
	return fmt.Sprintf(`	set guest_leases { typeof @th,288,48 . @th,192,32; flags dynamic,timeout; timeout %s; size 4096; }
	set guest_lease_caps { typeof @th,288,48 . @th,192,32; flags dynamic,timeout; timeout %s; size 4096; }
	set dhcp_requests { typeof iifname . @ll,48,48 . @th,96,32; flags dynamic,timeout; timeout 1m; size 4096; }
	set guest_servers { typeof @nh,96,32; flags dynamic,timeout; size 256;%s }
	set vlan_hosts { type ifname . ether_addr . ipv4_addr; flags dynamic,timeout; timeout 1h; size 4096; }
	set arp_requests { type ifname . ether_addr . ipv4_addr . ipv4_addr; flags dynamic,timeout; timeout 10s; size 4096; }
	chain guest_source {
		udp sport 67 udp dport 68 drop
%s		meta ibrname "br-lan" udp sport 68 udp dport 67 @th,64,24 0x010106 @th,1952,32 0x63825363 update @dhcp_requests { iifname . @ll,48,48 . @th,96,32 } return
%s		drop
	}
	chain guest_dhcp {
%s	}
	chain guest_destination {
%s		drop
	}
	chain guest_arp_pre { type filter hook prerouting priority -310; policy accept;
		iifname @guest_ifs ether type != { ip, arp, 0x888e } drop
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
		oifname @guest_ifs meta obrname "br-lan" ether type ip udp sport 67 udp dport 68 jump guest_dhcp
		oifname @guest_ifs meta obrname "br-lan" ether type ip udp sport 67 udp dport 68 drop
	}
`, guestLeaseIdle, guestLeaseCap, nftElements(strings.Join(hex, ", ")), req.String(), src.String(), dhcp.String(), dst.String(), pre.String(), fwd.String(), in.String(), out.String())
}
