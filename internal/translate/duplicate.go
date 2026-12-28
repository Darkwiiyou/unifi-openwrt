// SPDX-License-Identifier: GPL-2.0-or-later

package translate

import "strconv"

// WLANIndex maps "<ssid>|<radio name>" (wireless.N.ssid, wireless.N.parent)
// to the wireless.N index of the WLAN that Plan sets up there.
func WLANIndex(cfg Cfg) map[string]string {
	out := map[string]string{}
	var vlanNet map[string]string
	for _, n := range indices(cfg, "wireless") {
		w := "wireless." + n + "."
		if cfg[w+"ssid"] == "" || cfg[w+"parent"] == "" {
			continue
		}
		k := cfg[w+"ssid"] + "|" + cfg[w+"parent"]
		if old, dup := out[k]; dup {
			if vlanNet == nil {
				vlanNet, _ = vlanNetworks(cfg, Features{})
			}
			n = preferWLAN(cfg, vlanNet, old, n)
		}
		out[k] = n
	}
	return out
}

// preferWLAN picks one of two WLANs with the same SSID on the same radio: An
// enabled one, then one with supported security, then one with a password,
// then the lower index. Only the config counts, not what the AP can do, so
// that everything that asks gets the same answer.
func preferWLAN(cfg Cfg, vlanNet map[string]string, a, b string) string {
	rank := func(n string) int {
		w, aaa := "wireless."+n+".", "aaa."+n+"."
		if meshVAP(cfg, w) {
			return -1
		}
		r := 0
		if cfg[w+"status"] != "disabled" && cfg[aaa+"status"] != "disabled" {
			r += 4
		}
		enc, _ := encryption(cfg, aaa)
		if _, problem := privateKeys(cfg, n, enc, vlanNet[cfg[w+"devname"]], Features{}); enc != "" && problem == "" {
			r += 2
			if enc != "none" {
				r++
			}
		}
		return r
	}
	ra, rb := rank(a), rank(b)
	na, _ := strconv.Atoi(a)
	nb, _ := strconv.Atoi(b)
	if rb > ra || rb == ra && nb < na {
		return b
	}
	return a
}

// meshVAP: a mesh or uplink VAP, which Plan does not translate.
func meshVAP(cfg Cfg, w string) bool {
	return cfg[w+"usage"] == "uplink" || cfg[w+"vwire"] == "enabled" || cfg[w+"vport"] == "enabled"
}
