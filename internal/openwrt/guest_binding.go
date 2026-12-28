// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The boot ID scopes the kernel's association time to a single AP boot.
type GuestStation struct {
	Iface, Boot, Since string
	IP                 netip.Addr
}

func (s GuestStation) ID() string {
	return strings.Join([]string{s.Iface, s.Boot, s.Since, s.IP.String()}, "/")
}

type GuestGrant struct {
	Station GuestStation
	End     time.Time
}

// Include non-guest BSSes when detecting duplicate associations.
const guestStationScript = `set -e
cat /proc/sys/kernel/random/boot_id
cat /proc/net/arp
for obj in $(ubus list 'hostapd.*'); do
  dev="${obj#hostapd.}"
  printf '\nBSS %s\n' "$dev"
  ubus call "$obj" get_clients
  printf '\nIW\n'
  iw dev "$dev" station dump
done
`

// GuestStations returns the associated stations by MAC and the interfaces
// that hostapd serves now. A missing interface says nothing about its guests.
func (cl *Client) GuestStations() (map[string]GuestStation, []string, error) {
	out, err := cl.Run(guestStationScript)
	if err != nil {
		return nil, nil, err
	}
	return parseGuestStations(string(out))
}

var stationSince = regexp.MustCompile(`^[0-9]+\.[0-9]+s$`)

func parseGuestStations(data string) (map[string]GuestStation, []string, error) {
	boot, first, ok := strings.Cut(data, "\n")
	if !ok || len(boot) != 36 {
		return nil, nil, errors.New("missing AP boot ID")
	}
	sections := strings.Split(first, "\nBSS ")
	if len(sections) == 1 {
		return nil, nil, errors.New("No BSS in the hostapd station dump")
	}
	ips := make(map[string]netip.Addr)
	owners := make(map[netip.Addr]string)
	ambiguous := make(map[string]bool)
	for line := range strings.SplitSeq(sections[0], "\n") {
		f := strings.Fields(line)
		if len(f) != 6 || f[2] != "0x2" {
			continue
		}
		mac := strings.ToLower(f[3])
		ip, err := netip.ParseAddr(f[0])
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || !macOK.MatchString(mac) {
			continue
		}
		if prev := owners[ip]; prev != "" && prev != mac {
			ambiguous[prev], ambiguous[mac] = true, true
		}
		if old, exists := ips[mac]; exists && old != ip {
			ambiguous[mac] = true
		}
		ips[mac], owners[ip] = ip, mac
	}
	stations := make(map[string]GuestStation)
	seen := make(map[string]bool)
	var up []string
	for _, sec := range sections[1:] {
		iface, rest, _ := strings.Cut(sec, "\n")
		body, dump, ok := strings.Cut(rest, "\nIW\n")
		var h struct {
			Clients map[string]struct{ Assoc, Authorized bool }
		}
		if !ok || !ifnameOK.MatchString(iface) || json.Unmarshal([]byte(body), &h) != nil || h.Clients == nil {
			return nil, nil, errors.New("invalid hostapd station dump")
		}
		up = append(up, iface)
		since := make(map[string]string)
		var current string
		for line := range strings.SplitSeq(dump, "\n") {
			if f := strings.Fields(line); len(f) >= 2 && f[0] == "Station" {
				current = strings.ToLower(f[1])
			}
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "associated at [boottime]:"); ok {
				since[current] = strings.TrimSpace(v)
			}
		}
		for addr, c := range h.Clients {
			mac := strings.ToLower(addr)
			if !c.Assoc {
				continue
			}
			if seen[mac] {
				delete(stations, mac)
				continue
			}
			seen[mac] = true
			if c.Authorized && !ambiguous[mac] && ips[mac].IsValid() && stationSince.MatchString(since[mac]) {
				stations[mac] = GuestStation{iface, boot, since[mac], ips[mac]}
			}
		}
	}
	return stations, up, nil
}

// Replace only the timed set in one transaction. A stalled daemon
// cannot leave a long-lived grant on the AP. A guest in its last second is
// left out, the others keep their access.
func guestGrantRules(grants map[string]GuestGrant, now time.Time) (string, error) {
	var b strings.Builder
	b.WriteString("flush set bridge unifi_guest authorized\n")
	for mac, g := range grants {
		s := g.Station
		if !macOK.MatchString(mac) || !ifnameOK.MatchString(s.Iface) || !s.IP.Is4() || !s.IP.IsGlobalUnicast() {
			return "", errors.New("invalid guest binding")
		}
		seconds, err := guestSeconds(min(6*time.Second, g.End.Sub(now)))
		if err != nil {
			continue
		}
		fmt.Fprintf(&b, "add element bridge unifi_guest authorized { %q . %s . %s timeout %ds }\n", s.Iface, mac, s.IP, seconds)
	}
	return b.String(), nil
}

func (cl *Client) SetGuestGrants(grants map[string]GuestGrant) error {
	rules, err := guestGrantRules(grants, time.Now())
	if err != nil {
		return err
	}
	_, err = cl.RunStdin("nft -f -", []byte(rules))
	return err
}

// arpFile is the kernel's IPv4 neighbour table (a variable for the tests).
var arpFile = "/proc/net/arp"

// NeighborMACs returns the MACs that this host's neighbour table has for an
// IPv4 address, none when it has no complete entry. An address can have an
// entry on several interfaces.
func NeighborMACs(ip netip.Addr) []string {
	b, err := os.ReadFile(arpFile)
	if err != nil {
		return nil
	}
	var macs []string
	for line := range strings.SplitSeq(string(b), "\n") {
		f := strings.Fields(line) // IP, HW type, flags, HW address, mask, device
		if len(f) != 6 {
			continue
		}
		a, err := netip.ParseAddr(f[0])
		flags, ferr := strconv.ParseUint(f[2], 0, 32)
		mac := strings.ToLower(f[3])
		if err == nil && ferr == nil && a == ip.Unmap() && flags&2 != 0 && // 2 = complete
			macOK.MatchString(mac) && mac != "00:00:00:00:00:00" {
			macs = append(macs, mac)
		}
	}
	return macs
}
