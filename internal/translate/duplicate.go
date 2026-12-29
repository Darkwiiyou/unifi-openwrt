// SPDX-License-Identifier: GPL-2.0-or-later

package translate

import "strconv"

// WLANKey is what the daemon tells WLANs apart by: The SSID and the radio as
// the controller names it (wireless.N.parent, "wifi0").
type WLANKey struct{ SSID, Radio string }

// Winners maps the index N of each wireless.N entry that counts to its SSID
// and radio. Of entries with the same SSID on the same radio only the one that
// Plan sets up is in the map. Mesh VAPs, which Plan leaves out, lose to any
// other entry and are in the map when they are alone. Entries without an SSID
// are left out.
func Winners(cfg Cfg) map[string]WLANKey {
	best := map[WLANKey]string{}
	var vlanNet map[string]string
	for _, n := range indices(cfg, "wireless") {
		k := WLANKey{wlanSSID(cfg, n), cfg["wireless."+n+".parent"]}
		if k.SSID == "" {
			continue
		}
		if old, dup := best[k]; dup {
			if vlanNet == nil {
				vlanNet, _ = vlanNetworks(cfg, Features{})
			}
			n = preferWLAN(cfg, vlanNet, old, n)
		}
		best[k] = n
	}
	out := map[string]WLANKey{}
	for k, n := range best {
		out[n] = k
	}
	return out
}

// wlanSSID is the SSID of entry N: wireless.N.ssid, else aaa.N.ssid.
func wlanSSID(cfg Cfg, n string) string {
	if s := cfg["wireless."+n+".ssid"]; s != "" {
		return s
	}
	return cfg["aaa."+n+".ssid"]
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
		if radio := cfg[w+"parent"]; enterpriseRequested(cfg, aaa) {
			enc, _, _ = enterprise(cfg, n, "", vlanNet[cfg[w+"devname"]], []string{"1"},
				Features{RADIUS: true, EAPSHA256: true, DynamicVLAN: true, APVLAN: map[string]bool{radio: true}})
		}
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
