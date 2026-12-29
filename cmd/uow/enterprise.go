// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"log"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
)

// An empty radio list delays the whole plan. A failed capability probe
// delays only Enterprise WLANs. Both use the same retry timer.
//
// The first retry comes after enterpriseWaitMin, each later one after twice
// the time, up to enterpriseWaitMax.
const enterpriseWaitMax = 5 * time.Minute

var (
	enterpriseWaitMin = 30 * time.Second // a variable for the tests
	enterpriseWait    time.Duration      // 0 = no WLAN is waiting
	enterpriseNext    time.Time          // the next retry
	waitingForRadios  bool
)

func startRetry() {
	if enterpriseWait == 0 {
		enterpriseWait = enterpriseWaitMin
		enterpriseNext = time.Now().Add(enterpriseWait)
	}
}

func waitForRadios() {
	if !waitingForRadios {
		log.Print("PLAN: The AP reported no radios, waiting to plan again")
		waitingForRadios = true
		startRetry()
	}
}

// noteEnterprise takes over from a plan why an Enterprise WLAN is waiting
// ("" = none is) and logs only when that starts or ends.
func noteEnterprise(deferred string) {
	if waitingForRadios {
		log.Print("PLAN: The AP reports radios again")
		waitingForRadios = false
		enterpriseWait = 0
	}
	switch {
	case deferred == "" && enterpriseWait > 0:
		enterpriseWait = 0
		log.Printf("ENTERPRISE: No WLAN is waiting for the AP's capabilities any more")
	case deferred != "" && enterpriseWait == 0:
		startRetry()
		log.Printf("ENTERPRISE: The AP's capabilities could not be read (%s). Live Enterprise WLANs keep their settings and new ones stay off until a read succeeds", deferred)
	}
}

// checkEnterprise reads the capabilities again when a retry is due. It
// changes and logs nothing. Once the radios return, the rest of the plan
// can proceed even if Enterprise WLANs still have to wait.
func checkEnterprise(ap *openwrt.Client, cfgPath string) bool {
	if enterpriseWait == 0 || time.Now().Before(enterpriseNext) {
		return false
	}
	r, err := plan(ap, cfgPath)
	enterpriseWait = min(2*enterpriseWait, enterpriseWaitMax)
	enterpriseNext = time.Now().Add(enterpriseWait)
	return err == nil && !r.NoRadios && (waitingForRadios || r.EnterpriseDeferred == "")
}
