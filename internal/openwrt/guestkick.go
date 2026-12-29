// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// KickGuests disconnects the stations of guest interfaces once, without a ban,
// so that they rejoin and ask for a lease again. bss has the SSID of each
// interface. One that hostapd serves with another SSID by now is left alone:
// An ordinary WLAN can have taken over the name. So is one on a VLAN bridge,
// where guests need no binding. It returns the number of stations and what
// failed, and goes on after a failure.
func (cl *Client) KickGuests(bss map[string]string) (int, error) { return kickGuests(cl, bss) }

func kickGuests(cl guestRunner, bss map[string]string) (n int, err error) {
	var failed []error
	for _, i := range slices.Sorted(maps.Keys(bss)) {
		if !ifnameOK.MatchString(i) {
			failed = append(failed, fmt.Errorf("bad interface name %q", i))
			continue
		}
		macs, err := guestsOf(cl, i, bss[i])
		if err == nil && len(macs) > 0 {
			_, err = cl.Run(fmt.Sprintf(`r=0; for m in %s; do ubus call hostapd.%s del_client "{\"addr\":\"$m\",\"reason\":3,\"deauth\":true,\"ban_time\":0}" >/dev/null 2>&1 || r=1; done; exit $r`, strings.Join(macs, " "), i))
		}
		if err != nil {
			failed = append(failed, fmt.Errorf("%s: %v", i, err))
			continue
		}
		n += len(macs)
	}
	// one line in the log
	if len(failed) > 0 {
		return n, errors.New(strings.ReplaceAll(errors.Join(failed...).Error(), "\n", ", "))
	}
	return n, nil
}

// guestsOf lists the stations of an interface that has this SSID.
func guestsOf(cl guestRunner, iface, ssid string) ([]string, error) {
	out, err := cl.Run(fmt.Sprintf(`l=$(ubus list) || exit 1
echo "$l" | grep -qxF hostapd.%[1]s || exit 0
case "$(readlink /sys/class/net/%[1]s/master)" in */br-uow[0-9]*) exit 0;; esac
ubus call hostapd.%[1]s get_status && echo "=== clients" && ubus call hostapd.%[1]s get_clients`, iface))
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, nil // on a VLAN bridge, or not on the air: Nobody is there
	}
	status, clients, _ := strings.Cut(string(out), "=== clients\n")
	var s struct{ SSID string }
	var c struct{ Clients map[string]any }
	if json.Unmarshal([]byte(status), &s) != nil || json.Unmarshal([]byte(clients), &c) != nil || c.Clients == nil {
		return nil, errors.New("no station list from hostapd")
	}
	if s.SSID != ssid {
		return nil, nil
	}
	var macs []string
	for m := range c.Clients {
		if m = strings.ToLower(m); macOK.MatchString(m) {
			macs = append(macs, m)
		}
	}
	slices.Sort(macs)
	return macs, nil
}
