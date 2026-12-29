// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"log"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
)

// An Enterprise WLAN whose plan had to wait because the AP's capabilities
// could not be read is planned again once a read succeeds.

// The first retry comes after enterpriseWaitMin, each later one after twice
// the time, up to enterpriseWaitMax.
const enterpriseWaitMax = 5 * time.Minute

var (
	enterpriseWaitMin = 30 * time.Second // a variable for the tests
	enterpriseWait    time.Duration      // 0 = no WLAN is waiting
	enterpriseNext    time.Time          // the next retry
)

// noteEnterprise takes over from a plan why an Enterprise WLAN is waiting
// ("" = none is) and logs only when that starts or ends.
func noteEnterprise(deferred string) {
	switch {
	case deferred == "" && enterpriseWait > 0:
		enterpriseWait = 0
		log.Printf("ENTERPRISE: No WLAN is waiting for the AP's capabilities any more")
	case deferred != "" && enterpriseWait == 0:
		enterpriseWait = enterpriseWaitMin
		enterpriseNext = time.Now().Add(enterpriseWait)
		log.Printf("ENTERPRISE: The AP's capabilities could not be read (%s). Live Enterprise WLANs keep their settings and new ones stay off until a read succeeds", deferred)
	}
}

// checkEnterprise reads the capabilities again when a retry is due. It
// changes and logs nothing, and returns true when no WLAN has to wait any
// more, so the caller plans again. A read without any radio (netifd is
// restarting) does not count: Its plan would switch WLANs off.
func checkEnterprise(ap *openwrt.Client, cfgPath string) bool {
	if enterpriseWait == 0 || time.Now().Before(enterpriseNext) {
		return false
	}
	r, err := plan(ap, cfgPath)
	enterpriseWait = min(2*enterpriseWait, enterpriseWaitMax)
	enterpriseNext = time.Now().Add(enterpriseWait)
	return err == nil && r.EnterpriseDeferred == "" && !r.NoRadios
}
