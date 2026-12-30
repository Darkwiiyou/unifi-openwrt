// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"bytes"
	"flag"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
	"github.com/antoniocosta/unifi-openwrt/internal/unifiapi"
)

// enterpriseAP makes a folder of stand-in commands the only PATH and writes
// a system_cfg with one new Enterprise WLAN into a state folder.
func enterpriseAP(t *testing.T) (command func(name, script string), state string) {
	t.Helper()
	bin, state := t.TempDir(), t.TempDir()
	for _, name := range []string{"awk", "grep", "readlink", "tr"} {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Skip(err)
		}
		if err := os.Symlink(p, filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	command = func(name, script string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	command("cat", `case "$1" in */br-lan/address) echo 02:00:00:00:00:01;; esac`)
	command("hostapd", "# auth_server_shared_secret acct_server_shared_secret")
	command("uci", `[ "$2" = wireless ] && echo wireless.radio0=wifi-device && echo "wireless.radio0.band='2g'"
exit 0`)
	t.Setenv("PATH", bin)
	if err := os.WriteFile(filepath.Join(state, "system_cfg.txt"), []byte(`radio.1.phyname=wifi0
radio.1.ieee_mode=11nght20
wireless.1.ssid=example
wireless.1.parent=wifi0
aaa.1.wpa=2
aaa.1.wpa.key.1.mgmt=WPA-EAP
aaa.1.wpa.1.pairwise=CCMP
aaa.1.radius.auth.1.ip=192.0.2.1
aaa.1.radius.auth.1.port=1812
aaa.1.radius.auth.1.secret=example-auth
`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(resetWait)
	return command, state
}

func resetWait() {
	enterpriseWait, enterpriseNext, waitingForRadios = 0, time.Time{}, false
	radioWaitUntil, wiredPlanned, afterApplyWait = time.Time{}, false, false
}

// ubusRadio answers every call and shows one 2.4 GHz radio.
const ubusRadio = `[ "$2" = network.wireless ] && echo '{"radio0":{"config":{"band":"2g"}}}' || echo '{}'`

// A new Enterprise WLAN that stayed off because a read failed is planned
// again by itself.
func TestEnterpriseRetry(t *testing.T) {
	command, state := enterpriseAP(t)
	command("ubus", "echo 'ubus: no answer' >&2; exit 1")
	cfg := filepath.Join(state, "system_cfg.txt")
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	ap := openwrt.NewClient(openwrt.Target{Addr: "local"})
	guests, _ := newGuestRuntime(t, false)
	sync := func() string {
		out.Reset()
		syncAP(ap, guests, cfg, false, nil, unifiapi.Health{}, "", nil)
		return out.String()
	}
	const section = "wireless.unifi_radio0_1"

	if checkEnterprise(ap, cfg, guests) {
		t.Error("retry without a waiting WLAN")
	}
	s := sync()
	if strings.Count(s, "ENTERPRISE:") != 1 || !strings.Contains(s, "collecting radio features: ") || strings.Contains(s, section) {
		t.Fatalf("failed read:\n%s", s)
	}
	if strings.Contains(s, "example-auth") {
		t.Error("secret in the log")
	}
	if d := time.Until(enterpriseNext); d < 25*time.Second || d > enterpriseWaitMin {
		t.Errorf("first retry in %s", d)
	}
	if s := sync(); strings.Contains(s, "ENTERPRISE:") {
		t.Errorf("logged the same wait twice:\n%s", s)
	}

	// Still failing: Quiet, and further and further apart.
	out.Reset()
	for _, want := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, enterpriseWaitMax, enterpriseWaitMax} {
		enterpriseNext = time.Now()
		if checkEnterprise(ap, cfg, guests) {
			t.Fatal("planned again after another failed read")
		}
		if d := time.Until(enterpriseNext); d < want-5*time.Second || d > want {
			t.Errorf("next retry in %s, want %s", d, want)
		}
	}
	// The AP answers but shows no radio: netifd is restarting.
	command("ubus", "echo '{}'")
	enterpriseNext = time.Now()
	if checkEnterprise(ap, cfg, guests) {
		t.Error("planned again from a read without a radio")
	}
	if enterpriseWait != enterpriseWaitMax || time.Until(enterpriseNext) < enterpriseWaitMax-5*time.Second {
		t.Errorf("the wait ended without a radio: %s", enterpriseWait)
	}
	if out.Len() != 0 {
		t.Errorf("a retry logged:\n%s", out.String())
	}

	// A radio that is switched off is a radio.
	command("ubus", strings.Replace(ubusRadio, `{"config"`, `{"disabled":true,"config"`, 1))
	enterpriseNext = time.Now()
	if !checkEnterprise(ap, cfg, guests) {
		t.Error("a radio that is off does not count as one")
	}
	command("ubus", ubusRadio)
	if checkEnterprise(ap, cfg, guests) {
		t.Error("retry before it is due")
	}
	enterpriseNext = time.Now()
	if !checkEnterprise(ap, cfg, guests) {
		t.Fatal("no new plan after a good read")
	}
	s = sync()
	if strings.Count(s, "ENTERPRISE:") != 1 || !strings.Contains(s, "any more") || !strings.Contains(s, section+".auth_server") {
		t.Errorf("good read:\n%s", s)
	}
	if s := sync(); strings.Contains(s, "ENTERPRISE:") {
		t.Errorf("logged the end of the wait twice:\n%s", s)
	}
	if enterpriseNext = time.Now(); checkEnterprise(ap, cfg, guests) {
		t.Error("retry after the good read")
	}
	// Reading the uci fails: No plan, so no answer either.
	noteEnterprise("example cause")
	enterpriseNext = time.Now()
	command("uci", "exit 1")
	if checkEnterprise(ap, cfg, guests) {
		t.Error("planned again without the AP's uci")
	}
}

// netifd can return an empty radio list on the first sync or between a
// successful retry probe and the sync that follows it.
func TestNoRadios(t *testing.T) {
	command, state := enterpriseAP(t)
	cfg := filepath.Join(state, "system_cfg.txt")
	ap := openwrt.NewClient(openwrt.Target{Addr: "local"})
	guests, _ := newGuestRuntime(t, false)
	var out bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&out)
	sync := func() {
		out.Reset()
		syncAP(ap, guests, cfg, false, nil, unifiapi.Health{}, "", nil)
	}
	retry := func() bool {
		enterpriseNext = time.Now()
		return checkEnterprise(ap, cfg, guests)
	}

	command("ubus", "echo '{}'")
	sync()
	if enterpriseWait != enterpriseWaitMin || strings.Contains(out.String(), "PLAN (") {
		t.Errorf("did not defer the first sync:\n%s", out.String())
	}
	if retry() || enterpriseWait != 2*enterpriseWaitMin {
		t.Error("empty retry did not back off")
	}

	command("ubus", ubusRadio)
	if !retry() {
		t.Fatal("no retry after the radio appeared")
	}
	command("ubus", "echo '{}'")
	sync()
	if enterpriseWait != 4*enterpriseWaitMin || strings.Contains(out.String(), "PLAN (") {
		t.Errorf("lost the wait after a good probe:\n%s", out.String())
	}

	command("ubus", "exit 1")
	if retry() {
		t.Error("treated a failed read as the return of the radios")
	}
	command("ubus", ubusRadio)
	if !retry() {
		t.Fatal("no retry after the radio returned")
	}
	sync()
	if enterpriseWait != 0 || !strings.Contains(out.String(), ".auth_server") {
		t.Errorf("did not resume planning:\n%s", out.String())
	}
}

func TestWiredOnlyRetry(t *testing.T) {
	command, state := enterpriseAP(t)
	command("uci", "echo 'system.@system[0]=system'")
	command("ubus", "echo '{}'")
	cfg := filepath.Join(state, "system_cfg.txt")
	ap := openwrt.NewClient(openwrt.Target{Addr: "local"})
	guests, _ := newGuestRuntime(t, false)
	sync := func() { syncAP(ap, guests, cfg, false, nil, unifiapi.Health{}, "", nil) }
	retry := func() bool {
		enterpriseNext = time.Now()
		return checkEnterprise(ap, cfg, guests)
	}
	sync()
	if !waitingForRadios || retry() {
		t.Fatal("did not wait for radio discovery")
	}
	radioWaitUntil = now().Add(-time.Second)
	if !retry() {
		t.Fatal("no wired plan after timeout")
	}
	sync()
	if !wiredPlanned || !waitingForRadios || retry() {
		t.Fatal("wired plan repeated or stopped checking for radios")
	}
	command("ubus", ubusRadio)
	if !retry() {
		t.Fatal("did not resume wireless planning")
	}
}

func TestPostApplyRadioRetry(t *testing.T) {
	command, state := enterpriseAP(t)
	cfg := filepath.Join(state, "system_cfg.txt")
	ap := openwrt.NewClient(openwrt.Target{Addr: "local"})
	guests, _ := newGuestRuntime(t, false)
	defer func(at time.Time, tries int) { replanAt, replanTries = at, tries }(replanAt, replanTries)
	replanAfter(0)
	for i := 1; i <= 3; i++ {
		waitForRadios()
		afterApplyWait = true
		replanAt = time.Time{}
		command("ubus", "echo '{}'")
		enterpriseNext = time.Now()
		if checkEnterprise(ap, cfg, guests) || !afterApplyWait || !replanAt.IsZero() {
			t.Fatal("empty read consumed a try")
		}
		command("ubus", ubusRadio)
		enterpriseNext = time.Now()
		if checkEnterprise(ap, cfg, guests) || waitingForRadios || replanTries != min(i, 2) || replanAt.IsZero() != (i > 2) {
			t.Fatalf("attempt %d: %d tries, next %v", i, replanTries, replanAt)
		}
	}
}

// logBuffer can be read while the daemon still logs.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// The main loop retries by itself. The daemon runs in log-only mode with
// stand-in commands and a controller that never answers.
func TestEnterpriseLoop(t *testing.T) {
	command, state := enterpriseAP(t)
	// The first reading is the start of the daemon, the second its first plan.
	count := filepath.Join(state, "count")
	command("ubus", `if [ "$3" = board ]; then
	echo x >> `+count+`
	n=0; while read -r _; do n=$((n+1)); done < `+count+`
	[ $n = 2 ] && exit 1
fi
`+ubusRadio)
	t.Setenv("GOGC", "100") // main leaves the test's garbage collector alone
	var out logBuffer
	log.SetOutput(&out)
	args, flags, logFlags, wait := os.Args, flag.CommandLine, log.Flags(), enterpriseWaitMin
	defer func() {
		os.Args, flag.CommandLine, enterpriseWaitMin = args, flags, wait
		log.SetOutput(os.Stderr)
		log.SetFlags(logFlags)
	}()
	enterpriseWaitMin = time.Millisecond
	scans.mu.Lock()
	scans.lastBG, scans.lastRRM = time.Now(), time.Now() // no background scan
	scans.mu.Unlock()
	flag.CommandLine = flag.NewFlagSet("uow", flag.ContinueOnError)
	os.Args = []string{"uow", "-ap", "local", "-mac", "02:00:00:00:00:01", "-url", "http://127.0.0.1:1/inform",
		"-ssh-listen", "", "-health-every", "0", "-ft-relay=false", "-state", state}

	done := make(chan struct{})
	go func() { main(); close(done) }()
	const end = "ENTERPRISE: No WLAN is waiting"
	for start := time.Now(); time.Since(start) < 20*time.Second && !strings.Contains(out.String(), end); {
		time.Sleep(20 * time.Millisecond)
	}
	syscall.Kill(os.Getpid(), syscall.SIGTERM) // main stops on it
	<-done
	s := out.String()
	if strings.Count(s, end) != 1 || strings.Count(s, "PLAN (log-only") != 2 || !strings.Contains(s, ".auth_server") {
		t.Errorf("not planned again:\n%s", s)
	}
}
