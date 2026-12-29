// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"testing"
	"time"
)

func TestAppliedMsg(t *testing.T) {
	for how, want := range map[string]string{
		"reload": "apply ID: committed, reloading; checking (rollback in 5 min unless confirmed)",
		"live":   "apply ID: committed, MAC lists changed in hostapd without a Wi-Fi reload; checking (rollback in 5 min unless confirmed)",
		"reload: no hostapd control socket for phy0-ap0": "apply ID: committed, live MAC list update not possible (no hostapd control socket for phy0-ap0): Wi-Fi reloaded; checking (rollback in 5 min unless confirmed)",
	} {
		if got := appliedMsg("ID", how); got != want {
			t.Errorf("%q:\n got %s\nwant %s", how, got, want)
		}
	}
}

// Two tries in a row used up, then a clean plan: The next change that leaves
// something over is planned again. A log-only plan says nothing.
func TestReplanTriesReset(t *testing.T) {
	defer func() { replanAt, replanTries = time.Time{}, 0 }()
	for range 3 {
		replanAt = time.Time{}
		replanAfter(1)
	}
	if !replanAt.IsZero() {
		t.Fatal("a third try in a row")
	}
	if !nothingToApply(false, 0) || !nothingToApply(false, 1) || nothingToApply(true, 1) || replanTries != 2 {
		t.Fatal("only a plan without changes, while applying, ends the row")
	}
	if !nothingToApply(true, 0) {
		t.Fatal("nothing to apply")
	}
	replanAfter(1)
	if replanAt.IsZero() {
		t.Error("no try for a new change after a clean plan")
	}
}
