// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// setupScript reads what "uow -doctor" and "uow -plan" need beside the
// ordinary reading of the AP. It only reads: No ping, no neighbour flush (as
// guestLANScript does) and no test interface (as ftrelay.Probe makes).
const setupScript = `[ -e /sys/class/net/br-lan ] && echo bridge
for c in hostapd hostapd_cli apk nft; do command -v $c >/dev/null 2>&1 && echo "have $c"; done
for f in /etc/rc.d/S[0-9]*unifi-openwrt; do
  [ -e "$f" ] && { echo boot; break; }
done
grep -qs '/veth[.]ko' /lib/modules/*/modules.builtin && echo "have veth"
for f in /sys/module/veth /sys/class/net/uowft[0-9]* /lib/modules/*/veth.ko /lib/apk/packages/kmod-veth.list /usr/lib/opkg/info/kmod-veth.list; do
  [ -e "$f" ] && { echo "have veth"; break; }
done
hostapd -v 2>&1 | grep -q 'hostapd v' && echo "have hostapd_runs"
for f in /lib/apk/packages/wpad*.list /lib/apk/packages/hostapd*.list /usr/lib/opkg/info/wpad*.list /usr/lib/opkg/info/hostapd*.list; do
  case $f in *hostapd-common.list|*hostapd-utils.list) continue;; esac
  [ -e "$f" ] && { f=${f##*/}; echo "wpad ${f%.list}"; break; }
done
{ df -k /overlay 2>/dev/null || df -k /; } | awk '/%/ { f = $(NF-2) } END { print "free", f+0 }'
ip -4 route show default 2>/dev/null | awk '$1=="default" { for (i=2; i<NF; i++) { if ($i=="via") gw=$(i+1); if ($i=="dev") dev=$(i+1) } print "route", dev, gw; exit }'
{ ip -4 addr show br-lan.1 2>/dev/null; ip -4 addr show br-lan 2>/dev/null; } | sed -n 's/.*inet \([0-9./]*\).*/net \1/p'
echo wireless
ubus call network.wireless status 2>/dev/null
true`

// SetupScript returns the script, for tests with a stand-in AP.
func SetupScript() string { return setupScript }

// Setup is what the AP has installed and how its LAN is set up.
type Setup struct {
	Bridge      bool   // br-lan exists
	Hostapd     bool   // hostapd or wpad
	HostapdCLI  bool   // package hostapd-utils
	NFT         bool   // package nftables
	APK         bool   // the package manager is apk, not opkg
	Boot        bool   // the service is enabled at boot
	Veth        bool   // the veth driver is built in, loaded or in use, or its module or package is installed
	HostapdRuns bool   // hostapd -v prints its version
	Wpad        string // the installed wpad or hostapd package
	BasicWpad   string // the same, if it is a basic one
	FreeKB      int    // free flash space (/overlay, or / without one)
	RouteDev    string // interface of the IPv4 default route
	Gateway     string // its gateway, "" without one
	// FailedRadios: wifi-devices that netifd has given up setting up
	FailedRadios []string
	Nets         []netip.Prefix // IPv4 addresses of br-lan.1 and br-lan
}

// Setup reads the AP's setup once.
func (cl *Client) Setup() (Setup, error) {
	out, err := cl.Run(setupScript)
	if err != nil {
		return Setup{}, err
	}
	return parseSetup(string(out)), nil
}

func parseSetup(out string) Setup {
	var s Setup
	out, status, _ := strings.Cut("\n"+out, "\nwireless\n")
	s.FailedRadios = failedRadios([]byte(status))
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 1 && f[0] == "bridge" {
			s.Bridge = true
		}
		if len(f) == 1 && f[0] == "boot" {
			s.Boot = true
		}
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "have":
			switch f[1] {
			case "hostapd":
				s.Hostapd = true
			case "hostapd_runs":
				s.HostapdRuns = true
			case "hostapd_cli":
				s.HostapdCLI = true
			case "nft":
				s.NFT = true
			case "apk":
				s.APK = true
			case "veth":
				s.Veth = true
			}
		case "free":
			s.FreeKB = atoi32(f[1])
		case "wpad":
			s.Wpad = f[1]
			if strings.Contains(s.Wpad, "-basic") {
				s.BasicWpad = s.Wpad
			}
		case "route":
			s.RouteDev = f[1]
			if len(f) > 2 {
				s.Gateway = f[2]
			}
		case "net":
			if p, err := netip.ParsePrefix(f[1]); err == nil {
				s.Nets = append(s.Nets, p)
			}
		}
	}
	return s
}

// failedRadios lists the wifi-devices that netifd has given up setting up.
// "up": false alone says little: A radio is down for some seconds each time it
// starts.
func failedRadios(status []byte) []string {
	var st map[string]struct {
		Disabled bool `json:"disabled"`
		Failed   bool `json:"retry_setup_failed"`
	}
	if json.Unmarshal(status, &st) != nil {
		return nil
	}
	var out []string
	for sec, r := range st {
		if r.Failed && !r.Disabled {
			out = append(out, sec)
		}
	}
	slices.Sort(out)
	return out
}

// GuestLAN reports whether guests on the shared LAN can be let in, as far as
// this can be read without asking the gateway: The IPv4 default route goes
// through br-lan or br-lan.1, and br-lan has an address in the gateway's
// subnet. why says what is missing. The daemon also needs the gateway's
// neighbour entry and bridge port (guestLANScript).
func (s Setup) GuestLAN() (ok bool, why string) {
	gw, err := netip.ParseAddr(s.Gateway)
	switch {
	case s.RouteDev == "":
		return false, "There is no IPv4 default route"
	case s.RouteDev != "br-lan" && s.RouteDev != "br-lan.1":
		return false, "The IPv4 default route goes through " + s.RouteDev + ", not through br-lan"
	case err != nil:
		return false, "The IPv4 default route has no gateway address"
	}
	for _, n := range s.Nets {
		if n.Bits() >= 8 && n.Contains(gw) {
			return true, ""
		}
	}
	return false, "br-lan has no IPv4 address in the subnet of the gateway " + s.Gateway
}

// TextScrubber returns a function that replaces the MAC and IPv4 addresses in
// a text as Dump does, the same address by the same one in every call. Names
// and IPv6 addresses stay.
func TextScrubber() func(string) string {
	s := &scrubber{mac: map[string]string{}, ip: map[string]string{}, ssid: map[string]string{}}
	return s.text
}

// localRunWithin is localRun with an end: A tool that hangs must not hang the
// command the user is waiting for.
func localRunWithin(d time.Duration, cmd string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	c := exec.CommandContext(ctx, "/bin/sh", "-c", cmd)
	c.WaitDelay = time.Second // a child of the shell may keep the output open
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	if ctx.Err() != nil {
		return out.Bytes(), fmt.Errorf("no end after %s", d)
	}
	if err != nil {
		return out.Bytes(), fmt.Errorf("%v: %s", err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}
