// SPDX-License-Identifier: GPL-2.0-or-later

package translate

import (
	"regexp"
	"strings"
)

// User is a device login the controller wants (system_cfg users.N: the
// site's "Device Authentication"). Hash is a crypt(3) hash: a secret.
type User struct {
	Name string
	Hash string
}

var (
	userName  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,31}$`)
	cryptHash = regexp.MustCompile(`^\$[0-9a-z]+\$[^:\s]+$`)
	// never managed: the AP's own accounts
	systemUsers = map[string]bool{"root": true, "nobody": true, "daemon": true, "ftp": true, "network": true, "dnsmasq": true, "ntp": true, "logd": true, "ubus": true}
)

// Users returns the admin logins from system_cfg (enabled, with a valid name
// and crypt hash, not an AP system account) and notes about skipped ones.
func Users(cfg Cfg) ([]User, []string) {
	if cfg["users.status"] != "enabled" {
		return nil, nil
	}
	var out []User
	var notes []string
	for _, n := range indices(cfg, "users") {
		p := "users." + n + "."
		name, hash := cfg[p+"name"], cfg[p+"password"]
		switch {
		case cfg[p+"status"] != "enabled":
		case systemUsers[name]:
			notes = append(notes, "users."+n+": "+name+" is an AP system account: left alone")
		case strings.HasSuffix(cfg[p+"shell"], "/false"):
			notes = append(notes, "users."+n+": "+name+" has no shell: skipped")
		case !userName.MatchString(name) || !cryptHash.MatchString(hash):
			notes = append(notes, "users."+n+": bad name or password hash: skipped")
		default:
			out = append(out, User{Name: name, Hash: hash})
		}
	}
	return out, notes
}

// DeviceLogins returns every enabled login of the site's device
// authentication as the controller sent it. Unlike Users it applies none of
// the rules for local accounts: A name OpenWrt cannot hold as an account (it
// starts with a digit, say) is still the login the controller's own SSH
// adoption uses. Entries without a shell or without a crypt hash are not
// logins (a controller sends root with password "x" and /bin/false).
func DeviceLogins(cfg Cfg) []User {
	if cfg["users.status"] != "enabled" {
		return nil
	}
	var out []User
	for _, n := range indices(cfg, "users") {
		p := "users." + n + "."
		if name, hash := cfg[p+"name"], cfg[p+"password"]; cfg[p+"status"] == "enabled" && name != "" && cryptHash.MatchString(hash) && !strings.HasSuffix(cfg[p+"shell"], "/false") {
			out = append(out, User{Name: name, Hash: hash})
		}
	}
	return out
}
