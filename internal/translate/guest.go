// SPDX-License-Identifier: GPL-2.0-or-later

package translate

import (
	"net/url"
	"slices"
	"sort"
)

// Guest is what the controller wants for guest WLANs: the VAP devnames
// (aaa.N.is_guest) and the address ranges guests may not reach (ipset
// guest_restricted) except PreAllow (ipset guest_pre_allow).
type Guest struct {
	Devnames   []string
	Restricted []string
	PreAllow   []string
	// captive portal (redirector section): unauthorized guests' web traffic
	// goes to PortalURL; only DHCP, DNS and PortalHost's portal ports pass.
	Portal     bool
	PortalURL  string
	PortalHost string
}

// VAP is a WLAN of the controller on one radio of the AP.
type VAP struct {
	SSID, Device string // Device: the wifi-device
	Guest        bool
	Scheduled    bool // the AP's schedule switches it on and off
}

// VAPs lists the WLANs, also those that are switched off, without those on a
// radio that the AP does not report. sections maps the reported radio names
// (wifi0) to their wifi-device, as in Features. Of several with one SSID on a
// radio only one counts: One that is on before one that is off, then a guest
// WLAN before an ordinary one.
func VAPs(cfg Cfg, sections map[string]string) []VAP {
	guest := map[string]bool{}
	for _, n := range indices(cfg, "aaa") {
		if cfg["aaa."+n+".is_guest"] == "true" {
			guest[cfg["aaa."+n+".devname"]] = true
		}
	}
	var out []VAP
	var ranks []int
	for _, n := range indices(cfg, "wireless") {
		w, a := "wireless."+n+".", "aaa."+n+"."
		on := cfg[w+"status"] != "disabled" && cfg[a+"status"] != "disabled"
		v := VAP{SSID: cfg[w+"ssid"], Device: sections[cfg[w+"parent"]], Guest: cfg[w+"devname"] != "" && guest[cfg[w+"devname"]],
			Scheduled: cfg[w+"schedule_enabled"] == "enabled" && on}
		if v.SSID == "" {
			v.SSID = cfg[a+"ssid"]
		}
		if v.SSID == "" || v.Device == "" {
			continue
		}
		rank := 0
		if on {
			rank = 2
		}
		if v.Guest {
			rank++
		}
		i := slices.IndexFunc(out, func(o VAP) bool { return o.SSID == v.SSID && o.Device == v.Device })
		if i < 0 {
			out, ranks = append(out, v), append(ranks, rank)
		} else if rank > ranks[i] {
			out[i], ranks[i] = v, rank
		}
	}
	return out
}

// GuestPolicy reads the guest VAPs and ipsets from system_cfg.
func GuestPolicy(cfg Cfg) Guest {
	var g Guest
	seen := map[string]bool{}
	for _, n := range indices(cfg, "aaa") {
		p := "aaa." + n + "."
		if cfg[p+"is_guest"] == "true" && cfg[p+"status"] != "disabled" && cfg[p+"devname"] != "" && !seen[cfg[p+"devname"]] {
			seen[cfg[p+"devname"]] = true
			g.Devnames = append(g.Devnames, cfg[p+"devname"])
		}
	}
	sort.Strings(g.Devnames)
	for _, n := range indices(cfg, "ipset") {
		p := "ipset." + n + "."
		var vals []string
		for _, e := range indices(cfg, "ipset."+n+".entry") {
			if v := cfg[p+"entry."+e+".value"]; v != "" {
				vals = append(vals, v)
			}
		}
		switch cfg[p+"name"] {
		case "guest_restricted":
			g.Restricted = vals
		case "guest_pre_allow":
			g.PreAllow = vals
		}
	}
	if cfg["redirector.status"] == "enabled" && cfg["redirector.url"] != "" {
		if u, err := url.Parse(cfg["redirector.url"]); err == nil && u.Hostname() != "" {
			g.Portal, g.PortalURL, g.PortalHost = true, cfg["redirector.url"], u.Hostname()
		}
	}
	if len(g.Devnames) > 0 && len(g.Restricted) == 0 {
		// the controller's default (RFC1918 + multicast)
		g.Restricted = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4"}
	}
	return g
}
