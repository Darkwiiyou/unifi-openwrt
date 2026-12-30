// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"log"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
)

// An incomplete radio list delays the whole plan. A failed capability probe
// delays only Enterprise WLANs. Both use the same retry timer.
//
// The first retry comes after enterpriseWaitMin, each later one after twice
// the time, up to enterpriseWaitMax.
const enterpriseWaitMax = 5 * time.Minute

// Allow a device with no wireless configuration to take its wired settings
// after two normal retries. Keep looking for radios in case they appear later.
const radioWaitMax = 90 * time.Second

var (
	enterpriseWaitMin = 30 * time.Second // a variable for the tests
	enterpriseWait    time.Duration      // 0 = no WLAN is waiting
	enterpriseNext    time.Time          // the next retry
	waitingForRadios  bool
	radioWaitUntil    time.Time
	wiredPlanned      bool
	afterApplyWait    bool // the missing read was a check of a confirmed apply
)

func startRetry() {
	if enterpriseWait == 0 {
		enterpriseWait = enterpriseWaitMin
		enterpriseNext = time.Now().Add(enterpriseWait)
	}
}

func waitForRadios() {
	if !waitingForRadios {
		log.Print("PLAN: Waiting for a complete radio list")
		waitingForRadios = true
		radioWaitUntil = now().Add(radioWaitMax)
		enterpriseWait = 0
		startRetry()
	}
}

// noteEnterprise takes over from a plan why an Enterprise WLAN is waiting
// ("" = none is) and logs only when that starts or ends.
func noteEnterprise(deferred string) {
	if waitingForRadios {
		log.Print("PLAN: The AP reports a complete radio list again")
		waitingForRadios = false
		wiredPlanned, afterApplyWait = false, false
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

// checkEnterprise reads the capabilities again when a retry is due.
// Once the radios return, the rest of the plan can proceed even if
// Enterprise WLANs still have to wait.
func checkEnterprise(ap *openwrt.Client, cfgPath string, guests *guestRuntime) bool {
	if enterpriseWait == 0 || time.Now().Before(enterpriseNext) {
		return false
	}
	r, err := plan(ap, cfgPath)
	enterpriseWait = min(2*enterpriseWait, enterpriseWaitMax)
	enterpriseNext = time.Now().Add(enterpriseWait)
	if err != nil || r.NoRadios || (r.WiredOnly && wiredPlanned) {
		return false
	}
	if afterApplyWait {
		// This is the missing check, not a new configuration. Leftover
		// changes still have to go through the two-try limit.
		afterApplyWait = false
		if r.WiredOnly {
			wiredPlanned = true
		} else {
			noteEnterprise(r.EnterpriseDeferred)
			guests.synced()
		}
		replanAfter(len(r.Ops))
		return false
	}
	return waitingForRadios || r.EnterpriseDeferred == ""
}
