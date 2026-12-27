// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"os"

	"github.com/antoniocosta/unifi-openwrt/internal/device"
	"github.com/antoniocosta/unifi-openwrt/internal/translate"
)

// deviceLogin checks an SSH login against the site's device login (UniFi:
// Device Authentication), which the controller sends in its configuration
// as users.N.name and users.N.password, a SHA-512 crypt hash. The file is
// read on every login, so a changed login counts at once.
func deviceLogin(cfgPath string) func(user, password string) bool {
	return func(user, password string) bool {
		b, err := os.ReadFile(cfgPath)
		if err != nil || user == "" {
			return false
		}
		// DeviceLogins, not Users: The rules for local accounts do not
		// decide which login the controller may use.
		ok := false
		for _, u := range translate.DeviceLogins(translate.ParseCfg(string(b))) {
			// every entry is checked, so the time taken does not tell which
			// name exists
			if device.CheckSHA512Crypt(password, u.Hash) && u.Name == user {
				ok = true
			}
		}
		return ok
	}
}
