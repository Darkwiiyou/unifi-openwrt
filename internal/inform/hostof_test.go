// SPDX-License-Identifier: GPL-2.0-or-later

package inform

import "testing"

// A user name and password in the URL are no part of the host.
func TestInformIPUserInfo(t *testing.T) {
	for raw, want := range map[string]string{
		"http://user:pw@192.0.2.1:8080/inform":     "192.0.2.1",
		"http://user:p@w@192.0.2.1/inform":         "192.0.2.1",
		"http://user:pw@[2001:db8::1]:8080/inform": "2001:db8::1",
		"http://192.0.2.1:8080/inform?mail=a@b":    "192.0.2.1",
		"http://[fe80::1%25br-lan]:8080/inform":    "fe80::1%br-lan",
	} {
		if got, err := InformIP(raw); err != nil || got != want {
			t.Errorf("%s: %q, %v", raw, got, err)
		}
	}
}
