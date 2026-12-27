// SPDX-License-Identifier: GPL-2.0-or-later

package ftrelay

import (
	"encoding/hex"
	"strings"
)

// ParseHostapd reads hostapd's running configuration files (their text, one
// after the other) and returns the BSSes the relay can serve: 802.11r on,
// and the wildcard R0KH entry that carries the WLAN's key.
func ParseHostapd(conf string) []BSS {
	var out []BSS
	var cur map[string]string
	flush := func() {
		if cur == nil {
			return
		}
		b := BSS{Iface: cur["iface"], Bridge: cur["ft_iface"]}
		if b.Bridge == "" {
			b.Bridge = cur["bridge"]
		}
		md, err1 := hex.DecodeString(cur["mobility_domain"])
		bssid, err2 := ParseMAC(cur["bssid"])
		key, err3 := hex.DecodeString(cur["key"])
		if b.Iface == "" || b.Bridge == "" || err1 != nil || len(md) != 2 || err2 != nil || err3 != nil || len(key) != 16 {
			return
		}
		copy(b.WLAN[:], md)
		b.BSSID, b.Key = bssid, key
		out = append(out, b)
	}
	for _, line := range strings.Split(conf, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		switch k {
		case "interface", "bss":
			flush()
			cur = map[string]string{"iface": v}
		case "bssid", "bridge", "ft_iface", "mobility_domain":
			if cur != nil {
				cur[k] = v
			}
		case "r0kh":
			// r0kh=ff:ff:ff:ff:ff:ff * <key>
			if f := strings.Fields(v); cur != nil && len(f) == 3 && f[0] == "ff:ff:ff:ff:ff:ff" && f[1] == "*" {
				cur["key"] = f[2]
			}
		}
	}
	flush()
	return out
}

// parseEvent reads a single hostapd control datagram. The socket identifies
// the BSS. Never take an interface name or an event from arbitrary log text.
func parseEvent(line string) (client MAC, joined, ok bool) {
	line = strings.TrimSuffix(line, "\n")
	if len(line) < 4 || line[0] != '<' || line[1] < '0' || line[1] > '9' || line[2] != '>' || strings.ContainsAny(line, "\r\n\x00") {
		return MAC{}, false, false
	}
	event, rest, _ := strings.Cut(line[3:], " ")
	if event != "AP-STA-CONNECTED" && event != "AP-STA-DISCONNECTED" {
		return MAC{}, false, false
	}
	addr, _, _ := strings.Cut(rest, " ")
	m, err := ParseMAC(addr)
	if err != nil || m == (MAC{}) || m[0]&1 != 0 {
		return MAC{}, false, false
	}
	return m, event == "AP-STA-CONNECTED", true
}
