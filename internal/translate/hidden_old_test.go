// SPDX-License-Identifier: GPL-2.0-or-later

package translate

import (
	"strings"
	"testing"
)

// hostapd_bss_options can hold any hostapd option that root put there, also a
// RADIUS secret. The log names the change and not the old value.
func TestOldBSSOptionsHidden(t *testing.T) {
	const key, old = "wireless.w.hostapd_bss_options", "auth_server_shared_secret=topsecret"
	for _, tc := range []struct {
		op   Op
		want string
	}{
		{Op{Del: true, Key: key, Old: old}, `uci delete wireless.w.hostapd_bss_options   (was '<hidden>')`},
		{Op{Key: key, List: []string{"wpa_key_mgmt=SAE"}, Old: old}, `uci set list wireless.w.hostapd_bss_options=["wpa_key_mgmt=SAE"]   (was "<hidden>")`},
		{Op{Key: key, List: []string{"wpa_key_mgmt=SAE"}}, `uci set list wireless.w.hostapd_bss_options=["wpa_key_mgmt=SAE"]   (was "")`},
		{Op{Key: "wireless.w.ssid", Value: "b", Old: "a"}, `uci set wireless.w.ssid='b'   (was 'a')`},
		{Op{Key: "wireless.w.maclist", List: []string{"b"}, Old: "a"}, `uci set list wireless.w.maclist=["b"]   (was "a")`},
	} {
		if got := tc.op.String(); got != tc.want || strings.Contains(got, "topsecret") {
			t.Errorf("got  %s\nwant %s", got, tc.want)
		}
		if tc.op.Key == key && tc.op.Old == "<hidden>" {
			t.Error("the change itself lost its old value")
		}
	}
}
