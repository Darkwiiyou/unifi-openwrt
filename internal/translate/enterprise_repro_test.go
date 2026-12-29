// SPDX-License-Identifier: GPL-2.0-or-later

package translate

import (
	"strings"
	"testing"
)

// Regression cases from Darkwiiyou (PR #51).
func TestEnterpriseRepro(t *testing.T) {
	radios := map[string]bool{"wifi0": true}
	f := Features{RADIUS: true, EAPSHA256: true, DynamicVLAN: true, APVLAN: radios, CCMP: radios, CMAC: radios}

	// Apply the plan to the fixture so the next plan sees the last changes.
	apply := func(c Cfg, u UCI) {
		for _, op := range Plan(c, u, f).Ops {
			switch {
			case op.Del:
				for k := range u {
					if k == op.Key || strings.HasPrefix(k, op.Key+".") {
						delete(u, k)
					}
				}
			case op.List != nil:
				u[op.Key] = strings.Join(op.List, " ")
			default:
				u[op.Key] = op.Value
			}
		}
	}

	t.Run("personal-accounting", func(t *testing.T) {
		c, u := ParseCfg(cfg), ParseUCI(cur)
		apply(c, u)
		// The Personal WLAN has its own accounting server and never used EAP.
		u["wireless.ap0.acct_server"] = "192.0.2.2"
		u["wireless.ap0.acct_port"] = "1813"
		u["wireless.ap0.acct_secret"] = "example-local"
		for _, op := range Plan(c, u, f).Ops {
			if strings.HasPrefix(op.Key, "wireless.ap0.acct_") {
				t.Errorf("unchanged Personal WLAN would change %s", op.Key)
			}
		}
	})

	t.Run("remove-wlan-on-ap0", func(t *testing.T) {
		u := ParseUCI(cur)
		apply(ParseCfg(enterpriseCfg), u)
		if u["wireless.ap0.auth_secret"] == "" || u["wireless.ap0.acct_secret"] == "" {
			t.Fatal("Enterprise settings were not applied to ap0")
		}
		apply(ParseCfg("radio.1.phyname=wifi0\nradio.1.ieee_mode=11nght20\n"), u)
		if u["wireless.ap0"] != "" && u["wireless.ap0.disabled"] != "1" {
			t.Fatal("removed WLAN still active")
		}
		for _, key := range []string{"auth_secret", "acct_secret"} {
			if u["wireless.ap0."+key] != "" {
				t.Errorf("ap0 kept %s after the WLAN was removed", key)
			}
		}
	})

	t.Run("no-vlan-parent", func(t *testing.T) {
		// Another WLAN requests VLAN 77, but there is no br-lan port or explicit uplink.
		c := ParseCfg(enterpriseCfg + `aaa.1.dynamic_vlan=2
wireless.2.devname=wifi0ap1
wireless.2.parent=wifi0
wireless.2.ssid=tagged
bridge.2.devname=br0.77
bridge.2.port.1.devname=wifi0ap1
`)
		u := ParseUCI(cur)
		apply(c, u)
		if u["wireless.ap0.disabled"] != "1" && u["network.uow77"] != "interface" {
			t.Errorf("mandatory VLAN WLAN active without network.uow77, mapping=%q", u["wireless.uowppsk_ap0_v77.network"])
		}
	})

	t.Run("management-cipher", func(t *testing.T) {
		u := ParseUCI(cur)
		u["wireless.ap0.ieee80211w_mgmt_cipher"] = "BIP-GMAC-256"
		apply(ParseCfg(enterpriseCfg+"aaa.1.pmf.cipher=AES-128-CMAC\n"), u)
		// OpenWrt 25.12.7 uses the local option ahead of its CCMP default.
		v := u["wireless.ap0.ieee80211w_mgmt_cipher"]
		if u["wireless.ap0.disabled"] != "1" && v != "" && v != "AES-128-CMAC" {
			t.Errorf("local cipher %q still overrides AES-128-CMAC", v)
		}
	})
}
