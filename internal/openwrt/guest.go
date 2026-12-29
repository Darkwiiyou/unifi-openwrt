// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/antoniocosta/unifi-openwrt/internal/translate"
)

// IfnamesByDevname maps the controller's VAP devnames (wifi0ap5) to the AP's
// interfaces (phy0-ap2), through system_cfg's ssid|radio -> devname.
func (s *Snapshot) IfnamesByDevname(info CfgInfo) map[string]string {
	m := map[string]string{}
	for i, r := range s.Radios {
		radio := fmt.Sprintf("wifi%d", i)
		for _, v := range r.VAPs {
			if d := info.DevName[v.SSID+"|"+radio]; d != "" {
				m[d] = v.Iface
			}
		}
	}
	return m
}

var ifnameOK = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,15}$`)

func nftElements(s string) string {
	if s == "" {
		return ""
	}
	return " elements = { " + s + " };"
}

// parseRanges reads IPv4 addresses and prefixes. An address becomes a /32.
func parseRanges(vs []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, v := range vs {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			var a netip.Addr
			if a, err = netip.ParseAddr(v); err == nil {
				p = netip.PrefixFrom(a, a.BitLen())
			}
		}
		// IPv4 only: An IPv6 address may carry a zone of any text, which
		// would go into the ruleset as it is
		if err != nil || !p.Addr().Is4() {
			return nil, fmt.Errorf("bad address %q", v)
		}
		out = append(out, p)
	}
	return out, nil
}

// disjointRanges sorts ps and leaves out each range that lies inside another
// one, as nft refuses a set with overlapping ranges and the whole ruleset with it.
func disjointRanges(ps []netip.Prefix) []netip.Prefix {
	ps = slices.Clone(ps)
	for i, p := range ps {
		ps[i] = p.Masked()
	}
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})
	// Prefixes nest or are apart, and one that holds others comes before them
	var out []netip.Prefix
	for _, p := range ps {
		if len(out) == 0 || !out[len(out)-1].Contains(p.Addr()) {
			out = append(out, p)
		}
	}
	return out
}

// nftRanges writes ps as set elements, a /32 as a plain address.
func nftRanges(ps []netip.Prefix) string {
	out := make([]string, len(ps))
	for i, p := range ps {
		if out[i] = p.String(); p.IsSingleIP() {
			out[i] = p.Addr().String()
		}
	}
	return strings.Join(out, ", ")
}

// guestRuleset renders the nftables bridge table for guest interfaces.
func guestRuleset(ifnames []string, g translate.Guest, dns []string, lan guestLAN) (string, error) {
	brMAC := lan.mac
	for _, i := range ifnames {
		if !ifnameOK.MatchString(i) {
			return "", fmt.Errorf("bad interface name %q", i)
		}
	}
	nets := func(vs []string) (string, error) {
		ps, err := parseRanges(vs)
		return nftRanges(disjointRanges(ps)), err
	}
	restricted, err := nets(g.Restricted)
	if err != nil {
		return "", err
	}
	pre, err := nets(g.PreAllow)
	if err != nil {
		return "", err
	}
	// The servers are single addresses, each listed once (parseGuestLAN). Their
	// order stays: It is part of the marker (retainLeases).
	if _, err := parseRanges(dns); err != nil {
		return "", err
	}
	dnsl := strings.Join(dns, ", ")
	// guest DNS -> the AP's own forwarder (UniFi GUEST_DNS/REDIRECT_DNS): hand
	// the frame to the AP's IP stack, marked; ip nat redirects it to :5300.
	// Only on br-lan: On a VLAN bridge the AP has no address, and nft
	// redirect drops what arrives on an interface without one.
	redirect := ""
	if brMAC != "" {
		if _, err := net.ParseMAC(brMAC); err != nil {
			return "", fmt.Errorf("bad bridge MAC %q", brMAC)
		}
		redirect = fmt.Sprintf(`	chain prerouting_hook { type filter hook prerouting priority -300; policy accept;
		iifname @guest_ifs meta ibrname "br-lan" meta l4proto { tcp, udp } th dport 53 meta mark set 0x40000000 meta pkttype set host ether daddr set %s
	}
`, brMAC)
	}
	// captive portal: the portal ports on the console pass; authorized stations
	// pass; everyone else's web traffic was redirected in prerouting, and
	// the rest is dropped (the controller's GUESTIN policy DROP)
	portalAllow, portalTail := "", ""
	if g.Portal {
		// Without rules of its own a VLAN bridge is closed
		lan.vlans = nil
		if a, err := netip.ParseAddr(g.PortalHost); err != nil || !a.Is4() {
			return "", fmt.Errorf("portal host %q is not an IPv4 address", g.PortalHost)
		}
		if !portalURLOK.MatchString(g.PortalURL) {
			return "", fmt.Errorf("portal URL %q has characters that are not taken", g.PortalURL)
		}
		portalAllow = fmt.Sprintf("\t\tip daddr %s tcp dport { 8880, 8843, 8881, 8882 } accept\n", g.PortalHost)
		portalTail = "\t\tiifname . ether saddr . ip saddr @authorized accept\n\t\tdrop\n"
		if brMAC != "" {
			redirect = strings.Replace(redirect, "\t}\n", fmt.Sprintf("\t\tiifname @guest_ifs meta ibrname \"br-lan\" iifname . ether saddr . ip saddr != @authorized ip daddr != %s tcp dport 80 meta mark set 0x10000000 meta pkttype set host ether daddr set %s\n\t}\n", g.PortalHost, brMAC), 1)
			// after a portal login the controller sends the browser to
			// <some host>:8882/redirect?ec=...: the AP takes it, whatever the host
			redirect = strings.Replace(redirect, "\t}\n", fmt.Sprintf("\t\tiifname @guest_ifs meta ibrname \"br-lan\" ether type ip tcp dport 8882 meta mark set %#x meta pkttype set host ether daddr set %s\n\t}\n", PortalMark, brMAC), 1)
		}
	}
	q := make([]string, len(ifnames))
	for i, n := range ifnames {
		q[i] = `"` + n + `"`
	}
	servers := slices.Clone(dns)
	if g.Portal && !slices.Contains(dns, g.PortalHost) {
		servers = append(servers, g.PortalHost)
	}
	render := func(ifs, restricted, pre string) string {
		return fmt.Sprintf(`table bridge unifi_guest
delete table bridge unifi_guest
table bridge unifi_guest {
	set guest_ifs { type ifname;%[1]s }
	set restricted { type ipv4_addr; flags interval;%[2]s }
	set pre_allow { type ipv4_addr; flags interval;%[3]s }
	set dns { type ipv4_addr; flags interval;%[4]s }
	set authorized { type ifname . ether_addr . ipv4_addr; flags timeout; }
%[6]s	chain guest_in {
		ether type arp jump guest_arp
		ether type 0x888e accept
		ether type != ip drop
		meta mark & 0xc0000000 == 0x40000000 accept
		meta mark & 0x30000000 == 0x10000000 accept
		udp sport 68 udp dport 67 accept
		ip daddr @dns meta l4proto { tcp, udp } th dport 53 accept
		meta ibrname . ether daddr . ip daddr @vlan_hosts meta l4proto { tcp, udp } th dport 53 update @vlan_hosts { meta ibrname . ether daddr . ip daddr } accept
		ip daddr @pre_allow accept
%[7]s		ip daddr @restricted drop
%[8]s	}
	chain guest_out {
		ether type arp jump guest_arp_out
		ether type 0x888e accept
		ether type ip jump guest_destination
		ether type ip udp sport 67 udp dport 68 accept
		ether type ip ct state established,related accept
		drop
	}
%[5]s	chain forward_hook { type filter hook forward priority 0; policy accept;
		iifname @guest_ifs oifname @guest_ifs drop
		iifname @guest_ifs jump guest_in
		oifname @guest_ifs jump guest_out
	}
	chain input_hook { type filter hook input priority 0; policy accept;
%[9]s		iifname @guest_ifs meta ibrname "br-lan" ether type ip tcp dport 8882 accept
		iifname @guest_ifs jump guest_in
	}
}
`, nftElements(ifs), nftElements(restricted), nftElements(pre), nftElements(dnsl), redirect, lan.arpRules(servers), portalAllow, portalTail, gatewayDrop(lan.gatewayMAC))
	}
	return lan.retainLeases(render(strings.Join(q, ", "), restricted, pre), render("", "", "")), nil
}

// GuestDNSPort is where the AP's guest DNS forwarder listens. It is not
// port 53, so the AP is no DNS server for the LAN; only redirected guest DNS
// reaches it.
const GuestDNSPort = 5300

const guestDNSStop = `[ -f /var/run/unifi-guest-dns.pid ] && kill $(cat /var/run/unifi-guest-dns.pid) 2>/dev/null; rm -f /var/run/unifi-guest-dns.pid
nft list table ip unifi_guest_nat >/dev/null 2>&1 && nft delete table ip unifi_guest_nat; true`

// SetGuest installs (or, with no interfaces, removes) the guest rules and
// the guest DNS forwarder. Runtime only: call again after an AP reboot.
// ErrGuestGateway means that the rules are in place and still closed for
// guests on br-lan, ErrGuestPortalVLAN the same for guests on VLAN bridges.
// cleared: The rules start without the bindings there were, or are the first
// ones. Guests that are associated then need KickGuests.
func (cl *Client) SetGuest(ifnames []string, g translate.Guest) (cleared bool, err error) {
	return setGuest(cl, ifnames, g)
}

// GuestTable reports whether the guest rules are there, and the interfaces that
// they name. On an error nothing is known.
func (cl *Client) GuestTable() (table bool, ifnames []string, err error) {
	out, err := cl.Run(`t=$(nft list tables bridge) || exit 1
case "$t" in *"table bridge unifi_guest"*) echo table; nft list set bridge unifi_guest guest_ifs | grep -o '"[^"]*"' | tr -d '"';; esac; true`)
	if err != nil {
		return false, nil, err
	}
	f := strings.Fields(string(out))
	if len(f) == 0 {
		return false, nil, nil
	}
	return true, f[1:], nil
}

// GuestGateway looks for the gateway again and changes no rules. The error
// is ErrGuestGateway while guests on br-lan have to stay cut off.
func (cl *Client) GuestGateway(ifnames []string) error {
	lan, _, err := readGuestLAN(cl, ifnames)
	if err != nil {
		return err
	}
	return lan.pending()
}

type guestRunner interface {
	Run(cmd string) ([]byte, error)
	RunStdin(cmd string, stdin []byte) ([]byte, error)
}

func readGuestLAN(cl guestRunner, ifnames []string) (guestLAN, []string, error) {
	out, err := cl.Run(guestLANScript)
	if err != nil {
		return guestLAN{}, nil, err
	}
	lan, dns := parseGuestLAN(string(out), ifnames)
	return lan, dns, nil
}

func setGuest(cl guestRunner, ifnames []string, g translate.Guest) (cleared bool, err error) {
	if len(ifnames) == 0 {
		_, err := cl.Run(`nft list table bridge unifi_guest >/dev/null 2>&1 && nft delete table bridge unifi_guest; ` + guestDNSStop + "\n" + portalStop)
		return false, err
	}
	// the LAN's DNS servers and gateway as the AP learnt them; the bridge
	// MAC and address (for the DNS redirect)
	lan, dns, err := readGuestLAN(cl, ifnames)
	if err != nil {
		return false, closeAfter(cl, ifnames, "", err)
	}
	// forwarder: DNS only (no dhcp-range = no DHCP), on the AP's address,
	// side port, upstream = the LAN's DNS
	fwd := ""
	portal := portalStop
	if g.Portal {
		portal = portalStart(g.PortalURL)
	}
	if lan.ip != "" && lan.mac != "" {
		fwd = fmt.Sprintf(`if ! { [ -f /var/run/unifi-guest-dns.pid ] && kill -0 $(cat /var/run/unifi-guest-dns.pid) 2>/dev/null; }; then
  dnsmasq --conf-file=/dev/null --port=%[1]d --listen-address=%[2]s --bind-interfaces --no-hosts --resolv-file=/tmp/resolv.conf.d/resolv.conf.auto --pid-file=/var/run/unifi-guest-dns.pid --user=dnsmasq --group=dnsmasq --cache-size=150 || exit 3
fi
nft -f - <<'NAT'
%[3]s
NAT
%[4]s`, GuestDNSPort, lan.ip, guestNAT(), portal)
	} else {
		lan.mac = "" // no forwarder: guests use the LAN's DNS directly
	}
	rs, err := guestRuleset(ifnames, g, dns, lan)
	if err == nil {
		err = loadGuestRules(cl, "set -e\n"+fwd, rs)
	}
	if err == nil {
		cleared = strings.Contains(rs, "\ndelete table bridge unifi_guest\n")
		if g.Portal && lan.tagged {
			return cleared, errors.Join(lan.pending(), ErrGuestPortalVLAN)
		}
		return cleared, lan.pending()
	}
	return false, closeAfter(cl, ifnames, lan.gatewayMAC, err)
}

// ErrGuestOpen: Neither the guest rules nor the closed ones could be loaded.
var ErrGuestOpen = errors.New("cutting the guests off failed too")

// GuestBridge reports whether the AP has kmod-nft-bridge, or could not be
// asked. Without the package the guest rules can never be loaded.
func (cl *Client) GuestBridge() bool {
	out, err := cl.Run(`if [ -d /sys/module/nft_meta_bridge ] || ls /lib/modules/*/nft_meta_bridge.ko >/dev/null 2>&1; then echo yes; fi`)
	return err != nil || strings.TrimSpace(string(out)) == "yes"
}

// closeAfter cuts the guests off because err kept their settings from being
// applied. The guest WLAN is on the air all the same: Without rules its
// clients would be ordinary clients of the LAN. gatewayMAC is empty when it is
// not known.
func closeAfter(cl guestRunner, ifnames []string, gatewayMAC string, err error) error {
	if cerr := closeGuest(cl, ifnames, gatewayMAC); cerr != nil {
		return fmt.Errorf("%v; %w: %v", err, ErrGuestOpen, cerr)
	}
	return fmt.Errorf("%v: guests are cut off until the guest settings can be applied", err)
}

// CloseGuest cuts the guest interfaces off (guestClosed).
func (cl *Client) CloseGuest(ifnames []string) error { return closeGuest(cl, ifnames, "") }

func closeGuest(cl guestRunner, ifnames []string, gatewayMAC string) error {
	rs, err := guestClosed(ifnames, gatewayMAC)
	if err != nil {
		return err
	}
	return loadGuestRules(cl, "set -e\n", rs)
}

// loadGuestRules runs pre and loads ruleset rs.
func loadGuestRules(cl guestRunner, pre, rs string) error {
	script := pre + "nft -f /var/run/unifi-openwrt/guest.nft\nrm -f /var/run/unifi-openwrt/guest.nft\n"
	if _, err := cl.RunStdin(runDirScript+` && cat > /var/run/unifi-openwrt/guest.nft`, []byte(rs)); err != nil {
		return fmt.Errorf("guest rules: %v", err)
	}
	if out, err := cl.Run("sh -c " + shQuote(script)); err != nil {
		return fmt.Errorf("guest rules: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// guestClosed is the ruleset for guest interfaces whose settings could not
// be applied: Nothing of theirs is forwarded or reaches the AP. The sets the
// rest of the daemon adds to are kept, empty.
func guestClosed(ifnames []string, gatewayMAC string) (string, error) {
	q := make([]string, len(ifnames))
	for i, n := range ifnames {
		if !ifnameOK.MatchString(n) {
			return "", fmt.Errorf("bad interface name %q", n)
		}
		q[i] = `"` + n + `"`
	}
	return fmt.Sprintf(`table bridge unifi_guest
delete table bridge unifi_guest
table bridge unifi_guest {
	set guest_ifs { type ifname; elements = { %[1]s }; }
	set authorized { type ifname . ether_addr . ipv4_addr; flags timeout; }
	chain guest_arp_pre { type filter hook prerouting priority -310; policy accept;
%[2]s	}
	chain forward_hook { type filter hook forward priority 0; policy accept;
		iifname @guest_ifs drop
		oifname @guest_ifs drop
	}
	chain input_hook { type filter hook input priority 0; policy accept;
%[2]s		iifname @guest_ifs ether type 0x888e accept
		iifname @guest_ifs drop
	}
}
`, strings.Join(q, ", "), gatewayDrop(gatewayMAC)), nil
}

func guestNAT() string {
	return fmt.Sprintf(`table ip unifi_guest_nat
delete table ip unifi_guest_nat
table ip unifi_guest_nat {
	chain prerouting { type nat hook prerouting priority dstnat; policy accept;
		meta mark & 0xc0000000 == 0x40000000 meta l4proto { tcp, udp } th dport 53 redirect to :%[1]d
		meta mark & 0x30000000 == 0x10000000 tcp dport 80 redirect to :%[2]d
		meta mark %#[3]x tcp dport 8882 redirect to :8882
	}
}`, GuestDNSPort, PortalPort, PortalMark)
}

// PortalMark identifies the IPv4 guest callback path on the AP. The portal
// socket checks the full mark, including the callback-specific low bit.
const PortalMark = 0x10000001

// PortalPort is the AP-side redirector for unauthorized guests' HTTP (a
// separate uhttpd instance; LuCI's stays on 80/443).
const PortalPort = 8085

// portalOurs: the pid file names a running redirector of ours. The pid may be
// stale and belong to another program by now, which must not be stopped.
const portalOurs = `[ -f /var/run/unifi-portal.pid ] && [ -r /proc/$(cat /var/run/unifi-portal.pid)/cmdline ] && tr '\0' ' ' < /proc/$(cat /var/run/unifi-portal.pid)/cmdline | grep -q "unifi-openwrt/portal \|/tmp/unifi-portal "`

const portalStop = `if ` + portalOurs + `; then kill $(cat /var/run/unifi-portal.pid) 2>/dev/null || true; fi; rm -f /var/run/unifi-portal.pid
`

// portalURLOK: the characters of a portal URL. It becomes part of a shell
// script (the redirect CGI), inside double quotes, so nothing that the shell
// expands there may be in it.
var portalURLOK = regexp.MustCompile(`^https?://[A-Za-z0-9.:-]+(/[A-Za-z0-9._~/%:@?&=+,-]*)?$`)

// portalStart writes the redirect CGI and starts the redirector. The CGI
// answers every request with a 302 to the controller's portal, with the
// parameters a UniFi AP adds: id (client MAC), ap (AP MAC), t, url, ssid.
func portalStart(portalURL string) string {
	cgi := `#!/bin/sh
ip="$REMOTE_ADDR"
mac=$(awk -v ip="$ip" '$1==ip {print $4}' /proc/net/arp | head -1)
ap=$(cat /sys/class/net/br-lan/address)
ssid=""
for o in $(ubus list 'hostapd.*'); do
  ubus call $o get_clients 2>/dev/null | grep -qi "\"$mac\"" && { ssid=$(ubus call $o get_status | jsonfilter -e @.ssid); break; }
done
enc() { printf '%s' "$1" | sed -e 's/%/%25/g' -e 's/ /%20/g' -e 's/&/%26/g' -e 's/?/%3F/g' -e 's/=/%3D/g' -e 's/#/%23/g' -e 's/+/%2B/g' -e 's/"/%22/g'; }
orig="http://$HTTP_HOST$REQUEST_URI"
loc="` + portalURL + `?id=$mac&ap=$ap&t=$(date +%s)&url=$(enc "$orig")&ssid=$(enc "$ssid")"
printf 'Status: 302 Found\r\nLocation: %s\r\nCache-Control: no-cache\r\nContent-Type: text/html\r\n\r\n<a href="%s">Login</a>\n' "$loc" "$loc"
`
	return fmt.Sprintf(runDirScript+`
P=/var/run/unifi-openwrt/portal
mkdir -p $P/cgi-bin
cat > $P/cgi-bin/r <<'CGI'
%sCGI
chmod 755 $P/cgi-bin/r
# a redirector of an older version serves a directory under /tmp: replace it
# (only a process that names that directory is stopped: the pid may be stale)
if [ -f /var/run/unifi-portal.pid ] && [ -r /proc/$(cat /var/run/unifi-portal.pid)/cmdline ] && tr '\0' ' ' < /proc/$(cat /var/run/unifi-portal.pid)/cmdline | grep -q " /tmp/unifi-portal "; then
  kill $(cat /var/run/unifi-portal.pid) 2>/dev/null || true
  rm -f /var/run/unifi-portal.pid; rm -rf /tmp/unifi-portal
fi
if ! { `+portalOurs+`; }; then
  uhttpd -f -p 0.0.0.0:%d -h $P -x /cgi-bin -E /cgi-bin/r -D -t 10 -T 5 -A 0 -N 50 </dev/null >/dev/null 2>&1 &
  echo $! > /var/run/unifi-portal.pid
fi
`, cgi, PortalPort)
}
