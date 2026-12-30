// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Why KickGuests disconnected nobody. With the first two hostapd is not ready:
// netifd can report an interface before hostapd has it under that name.
var (
	ErrGuestNotServed = errors.New("not served by hostapd")
	ErrGuestOtherSSID = errors.New("hostapd has another SSID on it")
	ErrGuestNone      = errors.New("no stations")
	ErrGuestVLAN      = errors.New("on a VLAN bridge, where guests need no binding")
)

// KickGuests disconnects the stations of a guest interface, without a ban, so
// that they rejoin and ask for a lease again. An interface that hostapd serves
// with another SSID is left alone: An ordinary WLAN can have the name. n is
// the number that hostapd took, also when others failed.
func (cl *Client) KickGuests(iface, ssid string) (n int, err error) {
	return kickGuests(cl, iface, ssid)
}

func kickGuests(cl guestRunner, iface, ssid string) (n int, err error) {
	if !ifnameOK.MatchString(iface) {
		return 0, errors.New("bad interface name")
	}
	macs, err := guestsOf(cl, iface, ssid)
	if err != nil {
		return 0, err
	}
	if len(macs) == 0 {
		return 0, ErrGuestNone
	}
	for _, m := range macs {
		SentAway(m)
	}
	out, err := cl.Run(fmt.Sprintf(`n=0; for m in %s; do ubus call hostapd.%s del_client "{\"addr\":\"$m\",\"reason\":3,\"deauth\":true,\"ban_time\":0}" >/dev/null 2>&1 && n=$((n+1)); done; echo $n`, strings.Join(macs, " "), iface))
	if err != nil {
		return 0, err
	}
	n, err = strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || n < 0 || n > len(macs) {
		return 0, errors.New("no count from the disconnect script")
	}
	if n < len(macs) {
		return n, fmt.Errorf("%d of %d stations could not be disconnected", len(macs)-n, len(macs))
	}
	return n, nil
}

// guestsOf lists the stations of an interface that has this SSID.
func guestsOf(cl guestRunner, iface, ssid string) ([]string, error) {
	out, err := cl.Run(fmt.Sprintf(`case "$(readlink /sys/class/net/%[1]s/master)" in */br-uow[0-9]*) echo vlan; exit 0;; esac
l=$(ubus list) || exit 1
echo "$l" | grep -qxF hostapd.%[1]s || { echo none; exit 0; }
ubus call hostapd.%[1]s get_status && echo "=== clients" && ubus call hostapd.%[1]s get_clients`, iface))
	if err != nil {
		return nil, err
	}
	switch strings.TrimSpace(string(out)) {
	case "vlan":
		return nil, ErrGuestVLAN
	case "none":
		return nil, ErrGuestNotServed
	}
	status, clients, _ := strings.Cut(string(out), "=== clients\n")
	var s struct{ SSID string }
	var c struct{ Clients map[string]any }
	if json.Unmarshal([]byte(status), &s) != nil || json.Unmarshal([]byte(clients), &c) != nil || c.Clients == nil {
		return nil, errors.New("no station list from hostapd")
	}
	if s.SSID != ssid {
		return nil, ErrGuestOtherSSID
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
