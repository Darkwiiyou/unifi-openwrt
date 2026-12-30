// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/device"
	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
)

// doctorAP is a healthy AP. The tests change one thing each.
type doctorAP struct {
	t                                         *testing.T
	uci, setup, collect, features, bridge     string
	uciErr, setupErr, collectErr, featuresErr error
	proc                                      fstest.MapFS
	state                                     *device.State // nil = no state.json
	stateDir                                  string
	dialErr                                   error
	resolveErr                                error
	anon                                      bool
	ran                                       []string // commands the AP was given
	dialled                                   []string
	conn                                      *silentConn
	policy                                    string // answer to "uci show wireless; ..."
}

// silentConn counts what is sent on it.
type silentConn struct {
	net.Conn
	sent, closed int
}

func (c *silentConn) Write(b []byte) (int, error) { c.sent += len(b); return len(b), nil }
func (c *silentConn) Read([]byte) (int, error)    { return 0, errors.New("nothing is read") }
func (c *silentConn) Close() error                { c.closed++; return nil }

const (
	doctorTestKey = "00112233445566778899aabbccddeeff"
	goodUCI       = "unifi-openwrt.main=unifi\nunifi-openwrt.main.enabled='1'\nunifi-openwrt.main.model='U7PG2'\nunifi-openwrt.main.inform_url='http://192.0.2.1:8080/inform'\n"
	goodSetup     = "bridge\nboot\nhave hostapd\nhave hostapd_runs\nhave hostapd_cli\nhave nft\nhave apk\nhave veth\nfree 50000\nroute br-lan 192.0.2.1\nnet 192.0.2.2/24\n"
	goodFeatures  = "radius\n11r\n11k\n11v\nciphers:phy0\nccmp:phy0\n"
	goodCollect   = `=== board
{"model":"Test AP"}
=== wstatus
{"radio0":{"up":true,"config":{"band":"2g"},"interfaces":[]},"radio1":{"up":true,"config":{"band":"5g"},"interfaces":[]}}
=== devphy
radio0 phy0
radio1 phy1
=== lan
    inet 192.0.2.2/24 brd 192.0.2.255 scope global br-lan
02:00:00:00:00:01
`
	bridgeProbe = `if [ -d /sys/module/nft_meta_bridge ] || ls /lib/modules/*/nft_meta_bridge.ko >/dev/null 2>&1; then echo yes; fi`
	policyRead  = "uci show wireless; uci show system; uci show network"
)

func procEntry(fsys fstest.MapFS, pid, ppid int, args ...string) {
	fsys[fmt.Sprintf("%d/cmdline", pid)] = &fstest.MapFile{Data: []byte(strings.Join(args, "\x00") + "\x00")}
	fsys[fmt.Sprintf("%d/stat", pid)] = &fstest.MapFile{Data: []byte(fmt.Sprintf("%d (u) w) S %d 1 1 0", pid, ppid))}
}

func daemonArgs(mac string) []string {
	return []string{"/usr/bin/uow", "-ap", "local", "-mac", mac, "-model", "U7PG2", "-apply"}
}

func newDoctorAP(t *testing.T) *doctorAP {
	a := &doctorAP{t: t, uci: goodUCI, setup: goodSetup, collect: goodCollect, features: goodFeatures, bridge: "yes\n",
		proc: fstest.MapFS{}, stateDir: filepath.Join(t.TempDir(), "state"),
		state: &device.State{Key: doctorTestKey, Adopted: true, Confirmed: true, InformURL: "http://192.0.2.1:8080/inform"}}
	procEntry(a.proc, 1, 0, "/sbin/procd")
	procEntry(a.proc, 100, 1, daemonArgs("02:00:00:00:00:01")...)
	return a
}

func (a *doctorAP) client() *openwrt.Client {
	return openwrt.NewFuncClient(func(cmd string, stdin []byte) ([]byte, error) {
		a.ran = append(a.ran, cmd)
		if stdin != nil {
			a.t.Errorf("text on stdin of %q", cmd)
		}
		switch {
		case cmd == "uci show unifi-openwrt":
			return []byte(a.uci), a.uciErr
		case cmd == openwrt.SetupScript():
			return []byte(a.setup), a.setupErr
		case cmd == openwrt.CollectScript():
			return []byte(a.collect), a.collectErr
		case cmd == bridgeProbe:
			return []byte(a.bridge), nil
		case strings.HasPrefix(cmd, `b=$(readlink -f "$(command -v hostapd)")`): // featureScript
			return []byte(a.features), a.featuresErr
		case cmd == policyRead:
			return []byte(a.policy), nil
		}
		a.t.Errorf("a command that is not on the list of read-only ones: %q", cmd)
		return nil, errors.New("refused")
	})
}

func (a *doctorAP) writeState() {
	a.t.Helper()
	if err := os.MkdirAll(a.stateDir, 0o700); err != nil {
		a.t.Fatal(err)
	}
	b, _ := json.Marshal(a.state)
	if err := os.WriteFile(filepath.Join(a.stateDir, "state.json"), b, 0o600); err != nil {
		a.t.Fatal(err)
	}
}

func (a *doctorAP) run() (string, int) {
	a.t.Helper()
	if a.state != nil {
		a.writeState()
	}
	d := &doctor{ap: a.client(), stateDir: a.stateDir, proc: a.proc, self: 999, anon: a.anon,
		resolve: func(string) (string, error) { return "192.0.2.1", a.resolveErr },
		dial: func(_ context.Context, network, addr string) (net.Conn, error) {
			a.dialled = append(a.dialled, network+" "+addr)
			if a.dialErr != nil {
				return nil, a.dialErr
			}
			a.conn = &silentConn{}
			return a.conn, nil
		}}
	var out strings.Builder
	code := d.run(&out)
	return out.String(), code
}

func tree(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := e.Info()
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s %s %d %s\n", p, fi.Mode(), fi.Size(), fi.ModTime())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// Each case changes one thing on the healthy AP and names the line it
// expects. Exit code 1 comes with a FAIL and only with one.
func TestDoctorChecks(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	setUCI := func(line string) func(*doctorAP) {
		return func(a *doctorAP) { a.uci += "unifi-openwrt.main." + line + "\n" }
	}
	replace := func(field func(*doctorAP) *string, old, new string) func(*doctorAP) {
		return func(a *doctorAP) {
			p := field(a)
			if !strings.Contains(*p, old) {
				a.t.Fatalf("%q is not in the test data", old)
			}
			*p = strings.ReplaceAll(*p, old, new)
		}
	}
	setup := func(a *doctorAP) *string { return &a.setup }
	collect := func(a *doctorAP) *string { return &a.collect }
	features := func(a *doctorAP) *string { return &a.features }
	for _, tc := range []struct {
		name   string
		change func(*doctorAP)
		want   string // start of the line, then "|" and a part of the rest
	}{
		{"config unreadable", func(a *doctorAP) { a.uciErr = errors.New("not found") }, "FAIL  config: |Run this as root"},
		{"model", nil, "OK    model: |(U7PG2)"},
		{"model unknown", setUCI("model='NOPE'"), "FAIL  model: |\"NOPE\""},
		{"model fix", setUCI("model='NOPE'"), "FAIL  model: |main.model=CODE; uci commit unifi-openwrt; /etc/init.d/unifi-openwrt restart"},
		{"service", nil, "OK    service: |Enabled"},
		{"service off", setUCI("enabled='0'"), "WARN  service: |main.enabled=1"},
		{"apply off", setUCI("apply='0'"), "INFO  apply: |logged, not applied"},
		{"discovery_from", setUCI("discovery='1'\nunifi-openwrt.main.discovery_from='lan'"), "WARN  discovery: |discovery_from"},
		{"boot off", replace(setup, "boot\n", ""), "WARN  boot: |/etc/init.d/unifi-openwrt enable"},
		{"daemon has another model", setUCI("model='U7PRO'"), "WARN  daemon options: |model \"U7PG2\", and"},
		{"unknown model with a running daemon", setUCI("model='NOPE'"), "WARN  daemon options: |Do not restart it yet"},
		{"daemon applies, config not", setUCI("apply='0'"), "WARN  daemon options: |apply on"},
		{"config applies, daemon not", func(a *doctorAP) {
			procEntry(a.proc, 100, 1, "/usr/bin/uow", "-ap", "local", "-mac", "02:00:00:00:00:01", "-model", "u7pg2")
		}, "WARN  daemon options: |with apply off"},

		{"daemon", nil, "OK    daemon: |process 100"},
		{"daemon missing", func(a *doctorAP) { delete(a.proc, "100/cmdline") }, "FAIL  daemon: |no daemon is running"},
		{"daemon off", func(a *doctorAP) { delete(a.proc, "100/cmdline"); setUCI("enabled='0'")(a) }, "INFO  daemon: |Not running"},
		{"two daemons", func(a *doctorAP) { procEntry(a.proc, 200, 1, daemonArgs("02:00:00:00:00:01")...) }, "FAIL  daemon: |process 100, 200"},

		{"state", nil, "OK    state: |mode 700"},
		{"state mode", func(a *doctorAP) { a.writeState(); os.Chmod(a.stateDir, 0o755) }, "WARN  state: |chmod 700"},
		{"state missing", func(a *doctorAP) { a.state = nil }, "INFO  state: |not there yet"},
		{"state is a file", func(a *doctorAP) {
			a.state = nil
			if err := os.WriteFile(a.stateDir, nil, 0o600); err != nil {
				a.t.Fatal(err)
			}
		}, "FAIL  state: |cannot be read"},
		{"adopted", nil, "OK    adoption: |Adopted"},
		{"adopted, no answer", func(a *doctorAP) { a.state.Confirmed = false }, "WARN  adoption: |not answered"},
		{"not adopted", func(a *doctorAP) { a.state.Adopted, a.state.Confirmed = false, false }, "INFO  adoption: |Click Adopt"},
		{"state broken", func(a *doctorAP) {
			a.writeState()
			a.state = nil
			if err := os.WriteFile(filepath.Join(a.stateDir, "state.json"), []byte("{"), 0o600); err != nil {
				a.t.Fatal(err)
			}
		}, "FAIL  adoption: |does not start"},

		{"inform_url", nil, "OK    inform_url: |IP address"},
		{"inform_url name", setUCI("inform_url='http://unifi.example:8080/inform'"), "WARN  inform_url: |host name"},
		{"inform_url broken", setUCI("inform_url='192.0.2.1'"), "WARN  inform_url: |uses the address in its state"},
		{"inform_url broken, no state", func(a *doctorAP) { a.state = nil; setUCI("inform_url='192.0.2.1'")(a) }, "FAIL  inform_url: |no http"},
		{"moved while adopted", func(a *doctorAP) { a.state.InformURL = "http://192.0.2.9:8080/inform" }, "INFO  inform address: |192.0.2.9"},
		{"moved while not adopted", func(a *doctorAP) {
			a.state.Adopted, a.state.InformURL = false, "http://192.0.2.9:8080/inform"
		}, "WARN  inform address: |rm /etc/unifi-openwrt/state/state.json"},
		{"state URL broken", func(a *doctorAP) { a.state.InformURL = "" }, "FAIL  controller: |in the state"},
		{"controller", nil, "OK    controller: |No inform was sent"},
		{"controller https", func(a *doctorAP) { a.state.InformURL = "https://192.0.2.1/inform" }, "OK    controller: |certificate was not checked"},
		{"controller refused", func(a *doctorAP) { a.dialErr = refused }, "FAIL  controller: |connection refused"},
		{"controller silent", func(a *doctorAP) { a.dialErr = context.DeadlineExceeded }, "FAIL  controller: |no answer in 5 s"},
		{"controller unresolved", func(a *doctorAP) { a.resolveErr = errors.New("host has no address") }, "FAIL  controller: |DNS lookup of its host name failed"},
		{"link-local without zone", func(a *doctorAP) { a.state.InformURL = "http://[fe80::1]:8080/inform" }, "FAIL  controller: |needs the AP's interface as its zone. Fix: Add the zone"},
		{"link-local with zone", func(a *doctorAP) { a.state.InformURL = "http://[fe80::1%25br-lan]:8080/inform" }, "OK    controller: |No inform"},
		{"controller refused, discovery", func(a *doctorAP) {
			a.dialErr, a.state = refused, nil
			setUCI("discovery='1'")(a)
		}, "WARN  controller: |can still find the AP"},
		{"controller refused, service never on", func(a *doctorAP) {
			a.dialErr, a.state = refused, nil
			delete(a.proc, "100/cmdline")
			setUCI("enabled='0'")(a)
		}, "WARN  controller: |has not run yet"},

		{"AP unreadable", func(a *doctorAP) { a.setupErr = errors.New("no") }, "FAIL  access point: |Run this as root"},
		{"reading fails", func(a *doctorAP) { a.collectErr = errors.New("exit status 1") }, "FAIL  access point: |exit status 1"},
		{"br-lan", nil, "OK    br-lan: |02:00:00:00:00:01, IPv4 address 192.0.2.2"},
		{"no br-lan", replace(setup, "bridge\n", ""), "FAIL  br-lan: |no interface br-lan"},
		{"no address", replace(collect, "    inet 192.0.2.2/24 brd 192.0.2.255 scope global br-lan\n", ""), "WARN  br-lan: |no IPv4 address"},
		{"no MAC", replace(collect, "02:00:00:00:00:01\n", "\n"), "FAIL  br-lan: |no usable MAC"},
		{"group MAC", func(a *doctorAP) {
			replace(collect, "02:00:00:00:00:01", "03:00:00:00:00:01")(a)
			delete(a.proc, "100/cmdline")
		}, "FAIL  br-lan: |no usable MAC"},
		{"another MAC", func(a *doctorAP) { procEntry(a.proc, 100, 1, daemonArgs("02:00:00:00:00:77")...) }, "FAIL  br-lan: |started with MAC address 02:00:00:00:00:77"},
		{"gateway", nil, "OK    gateway: |192.0.2.1"},
		{"gateway on wan", replace(setup, "route br-lan", "route wan"), "WARN  gateway: |through wan"},

		{"radios", nil, "OK    radios: |radio0 2.4 GHz, radio1 5 GHz"},
		{"one radio off", replace(collect, `"radio1":{"up":true`, `"radio1":{"disabled":true,"up":false`), "INFO  radios off: |radio1. To switch one on: uci set wireless.radio1.disabled=0"},
		{"all radios off", replace(collect, `{"up":true`, `{"disabled":true,"up":false`), "WARN  radios: |All are disabled"},
		{"radio given up", func(a *doctorAP) {
			a.setup += "wireless\n" + `{"radio0":{"up":true},"radio1":{"up":false,"retry_setup_failed":true}}`
		}, "WARN  radios: |given up starting radio1. Fix: Look for the cause in logread"},
		{"radio only down", func(a *doctorAP) { a.setup += "wireless\n" + `{"radio0":{"up":false,"pending":true}}` }, "OK    radios: |radio0"},
		{"no radio", func(a *doctorAP) {
			a.collect = "=== board\n{}\n=== wstatus\n{}\n=== lan\n02:00:00:00:00:01\n"
		}, "FAIL  radios: |No Wi-Fi radio found"},

		{"hostapd", nil, "OK    hostapd: |Full build"},
		{"no hostapd", replace(setup, "have hostapd\n", ""), "FAIL  hostapd: |apk add wpad-mbedtls && /etc/init.d/wpad enable && /etc/init.d/wpad start"},
		{"broken hostapd", func(a *doctorAP) {
			replace(setup, "have hostapd_runs\n", "")(a)
			a.setup += "wpad wpad-mbedtls\n"
		}, "FAIL  hostapd: |does not run, so there is no Wi-Fi. A full flash can cut the file off. Fix: Free some flash space, then over a cable: apk update && apk del wpad-mbedtls && apk add wpad-mbedtls && /etc/init.d/wpad enable"},
		{"broken hostapd with opkg", func(a *doctorAP) {
			replace(setup, "have hostapd_runs\n", "")(a)
			replace(setup, "have apk\n", "")(a)
			a.setup += "wpad wpad-basic-mbedtls\n"
		}, "FAIL  hostapd: |opkg update && opkg remove wpad-basic-mbedtls && opkg install wpad-basic-mbedtls && /etc/init.d/wpad enable"},
		{"basic", func(a *doctorAP) { a.setup += "wpad wpad-basic-mbedtls\n"; a.features = "11r\n" }, "WARN  hostapd: |without 802.11k, 802.11v, WPA-Enterprise. Fix: Over a cable, as the Wi-Fi restarts (50000 kB of flash space are free, 3072 kB are needed): if { df -k /overlay 2>/dev/null || df -k /; } | awk '/%/ { f = $(NF-2) } END { exit (f+0 < 3072) }'; then apk update && { apk del wpad-basic-mbedtls && apk add wpad-mbedtls || { apk del wpad-mbedtls; apk add wpad-basic-mbedtls; }; } && /etc/init.d/wpad enable && /etc/init.d/wpad start; else echo 'Not started: The swap needs 3072 kB of free flash space'; false; fi"},
		{"basic, just enough space", func(a *doctorAP) {
			replace(setup, "free 50000", "free 3072")(a)
			a.setup += "wpad wpad-basic-mbedtls\n"
		}, "WARN  hostapd: |(3072 kB of flash space are free, 3072 kB are needed): if { df"},
		{"basic, little space", func(a *doctorAP) {
			replace(setup, "free 50000", "free 3071")(a)
			a.setup += "wpad wpad-basic-mbedtls\n"
		}, "WARN  hostapd: |Fix: Free some flash space first. A swap for wpad-mbedtls needs 3072 kB and 3071 kB are free."},
		{"basic with opkg", func(a *doctorAP) {
			a.setup = strings.Replace(a.setup, "have apk\n", "", 1) + "wpad wpad-basic-wolfssl\n"
		}, "WARN  hostapd: |opkg update && { opkg remove wpad-basic-wolfssl && opkg install wpad-wolfssl && hostapd -v 2>&1 | grep -q 'hostapd v' || { opkg remove wpad-wolfssl; opkg install wpad-basic-wolfssl; }; } && /etc/init.d/wpad enable"},
		{"feature missing", replace(features, "11v\n", ""), "WARN  hostapd: |no 802.11v"},
		{"features unreadable", func(a *doctorAP) { a.featuresErr = errors.New("exit status 2") }, "WARN  hostapd: |cannot be read"},
		{"stock iw", replace(features, "ciphers:phy0\nccmp:phy0\n", ""), "INFO  iw: |iw-full"},

		{"hostapd-utils", nil, "OK    hostapd-utils: |Installed"},
		{"no hostapd-utils", replace(setup, "have hostapd_cli\n", ""), "WARN  hostapd-utils: |apk update && apk add hostapd-utils"},
		{"nftables", nil, "OK    nftables: |Installed"},
		{"no nftables", replace(setup, "have nft\n", ""), "WARN  nftables: |apk add nftables"},
		{"kmod-nft-bridge", nil, "OK    kmod-nft-bridge: |Installed"},
		{"no kmod-nft-bridge", func(a *doctorAP) { a.bridge = "" }, "WARN  kmod-nft-bridge: |guest isolation"},
		{"kmod-veth", nil, "OK    kmod-veth: |Installed"},
		{"no kmod-veth", replace(setup, "have veth\n", ""), "WARN  kmod-veth: |fast roaming"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newDoctorAP(t)
			if tc.change != nil {
				tc.change(a)
			}
			out, code := a.run()
			start, part, _ := strings.Cut(tc.want, "|")
			found := false
			for _, l := range strings.Split(out, "\n") {
				found = found || strings.HasPrefix(l, start) && strings.Contains(l, part)
				if (strings.HasPrefix(l, "WARN") || strings.HasPrefix(l, "FAIL")) && !strings.Contains(l, ". Fix: ") {
					t.Errorf("no fix in %q", l)
				}
			}
			if !found {
				t.Errorf("no line %q in\n%s", tc.want, out)
			}
			if fails := strings.Contains(out, "FAIL  "); (code == 1) != fails || code > 1 {
				t.Errorf("exit code %d in\n%s", code, out)
			}
		})
	}
}

// The healthy AP: Nothing to say, one TCP connect without a byte on it, no
// command beyond the read-only ones (client refuses any other), no change in
// the state directory and no key in the output.
func TestDoctorReadsOnly(t *testing.T) {
	a := newDoctorAP(t)
	a.writeState()
	before := tree(t, a.stateDir)
	a.state = nil // written already
	out, code := a.run()
	t.Log("\n" + out)
	if code != 0 || !strings.Contains(out, "\n0 failed, 0 warning(s)") {
		t.Errorf("exit code %d", code)
	}
	if after := tree(t, a.stateDir); after != before {
		t.Errorf("the state directory changed:\n%s\n%s", before, after)
	}
	if got := strings.Join(a.dialled, ","); got != "tcp 192.0.2.1:8080" {
		t.Errorf("dialled %q", got)
	}
	if a.conn.sent != 0 || a.conn.closed != 1 {
		t.Errorf("%d bytes sent, closed %d times", a.conn.sent, a.conn.closed)
	}
	if len(a.ran) == 0 {
		t.Error("the AP was not read")
	}
	if strings.Contains(out, doctorTestKey) {
		t.Error("the device key is in the output")
	}
}

// No TLS handshake for an https controller either.
func TestDoctorHTTPSConnectOnly(t *testing.T) {
	a := newDoctorAP(t)
	a.state.InformURL = "https://[2001:db8::1]/inform"
	a.run()
	if got := strings.Join(a.dialled, ","); got != "tcp [2001:db8::1]:443" || a.conn.sent != 0 {
		t.Errorf("dialled %q, %d bytes sent", got, a.conn.sent)
	}
}

func TestDoctorAnon(t *testing.T) {
	for _, raw := range []string{"http://admin:hunter2@unifi.home.example:8080/inform", "http://[2001:db8::1]:8080/inform", "http://198.51.100.7:8080/inform"} {
		a := newDoctorAP(t)
		a.anon, a.state.InformURL = true, raw
		a.uci = strings.ReplaceAll(a.uci, "http://192.0.2.1:8080/inform", raw)
		a.collect = strings.ReplaceAll(a.collect, "02:00:00:00:00:01", "0a:11:22:33:44:55")
		out, _ := a.run()
		for _, bad := range []string{"home.example", "2001:db8", "198.51.100", "192.0.2.", "0a:11:22", "hunter2", "admin"} {
			if strings.Contains(out, bad) {
				t.Errorf("%s: %q is in\n%s", raw, bad, out)
			}
		}
		if !strings.Contains(out, ":8080/inform accepts") {
			t.Errorf("%s: the controller line is gone:\n%s", raw, out)
		}
	}
}

func TestDaemons(t *testing.T) {
	p := fstest.MapFS{"self/cmdline": {}, "meminfo": {}, "2/cmdline": {}} // 2: A kernel thread
	procEntry(p, 10, 1, daemonArgs("02:00:00:00:00:01")...)
	procEntry(p, 11, 10, daemonArgs("02:00:00:00:00:01")...) // the daemon starting a command
	procEntry(p, 12, 1, "uow", "wire-probe", "192.0.2.1", "2", "lan1")
	procEntry(p, 13, 1, "uow", "-doctor")
	procEntry(p, 14, 1, "uow", "--dump=-")
	procEntry(p, 15, 1, "logread", "-e", "uow")
	procEntry(p, 16, 1, "uow", "-ap", "local") // this process
	l, err := daemons(p, 16)
	if err != nil || len(l) != 1 || l[0].pid != 10 {
		t.Errorf("got %v, %v", l, err)
	}
	if mac, ok := argValue(l[0].args, "mac"); !ok || mac != "02:00:00:00:00:01" {
		t.Errorf("mac %q %v", mac, ok)
	}
	if _, ok := argValue(l[0].args, "url"); ok {
		t.Error("a flag that was not given")
	}
}

// A MAC address in another form is the same address, and one that differs is
// printed in the form that -anon replaces.
func TestDoctorMACForms(t *testing.T) {
	a := newDoctorAP(t)
	procEntry(a.proc, 100, 1, daemonArgs("02-00-00-00-00-01")...)
	if out, code := a.run(); code != 0 {
		t.Errorf("the same address:\n%s", out)
	}
	a = newDoctorAP(t)
	a.anon = true
	procEntry(a.proc, 100, 1, daemonArgs("0A-11-22-33-44-55")...)
	out, code := a.run()
	if code != 1 || strings.Contains(strings.ToLower(out), "0a-11") || strings.Contains(out, "0a:11") {
		t.Errorf("exit code %d:\n%s", code, out)
	}
}

func TestDoctorDiscoveryList(t *testing.T) {
	for list, bad := range map[string]bool{"'192.0.2.1'": false, "'192.0.2.1' '192.0.2.0/24'": false, "'192.0.2.1' 'lan'": true} {
		a := newDoctorAP(t)
		a.uci += "unifi-openwrt.main.discovery='1'\nunifi-openwrt.main.discovery_from=" + list + "\n"
		if out, _ := a.run(); strings.Contains(out, "WARN  discovery: ") != bad {
			t.Errorf("%s:\n%s", list, out)
		}
	}
}

// The lookup has its own 5 s and does not take from those of the connection.
// With no answer the line names DNS, and an address the daemon learned for the
// name is used.
func TestDoctorSlowLookup(t *testing.T) {
	for _, tc := range []struct {
		name, learned, dialled, want string
		lookup                       time.Duration
	}{
		{"slow", "", "unifi.example:8080", "OK    controller: ", 4 * time.Second},
		{"dead", "", "", "FAIL  controller: ", 21 * time.Second},
		{"dead, learned", "192.0.2.1", "192.0.2.1:8080", "OK    controller: ", 21 * time.Second},
	} {
		synctest.Test(t, func(t *testing.T) {
			a := newDoctorAP(t)
			a.state.InformURL = "http://unifi.example:8080/inform"
			if tc.learned != "" {
				a.state.InformAddr = map[string]string{"unifi.example": tc.learned}
			}
			a.writeState()
			var left time.Duration
			dialled := ""
			d := &doctor{ap: a.client(), stateDir: a.stateDir, proc: a.proc, self: 999,
				resolve: func(string) (string, error) { time.Sleep(tc.lookup); return "192.0.2.1", nil },
				dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
					end, _ := ctx.Deadline()
					left, dialled = time.Until(end), addr
					return &silentConn{}, ctx.Err()
				}}
			var out strings.Builder
			start := time.Now()
			d.run(&out)
			if took := time.Since(start); took > 5*time.Second {
				t.Errorf("%s: took %s", tc.name, took)
			}
			if dialled != tc.dialled || dialled != "" && left != 5*time.Second {
				t.Errorf("%s: dialled %q with %s left", tc.name, dialled, left)
			}
			if !strings.Contains(out.String(), tc.want) || strings.Contains(out.String(), "DNS server gave no answer") != (dialled == "") {
				t.Errorf("%s:\n%s", tc.name, out.String())
			}
			time.Sleep(time.Minute) // the lookup ends
		})
	}
}

// The lines come one by one, so a check that hangs shows which one it is.
func TestDoctorPrintsAsItGoes(t *testing.T) {
	a := newDoctorAP(t)
	a.writeState()
	var out strings.Builder
	d := &doctor{ap: a.client(), stateDir: a.stateDir, proc: a.proc, self: 999,
		resolve: func(string) (string, error) {
			if !strings.Contains(out.String(), "OK    adoption: ") {
				t.Errorf("nothing printed before the lookup: %q", out.String())
			}
			return "192.0.2.1", nil
		},
		dial: func(context.Context, string, string) (net.Conn, error) { return &silentConn{}, nil }}
	d.run(&out)
}

// The command for a basic wpad, run in a shell with stand-ins: The basic one
// is back at the end when the full one cannot be installed or does not run.
func TestSwapWpad(t *testing.T) {
	const start = ",wpad enable,wpad start"
	const back = "update,remove basic,add full,remove full,add basic" + start
	for _, tool := range []string{"apk", "opkg"} {
		cases := map[string]string{
			"":             "update,remove basic,add full" + start,
			"update":       "update",
			"remove basic": "update,remove basic,remove full,add basic" + start,
			"add full":     back,
		}
		if tool == "opkg" {
			cases["hostapd"] = back
		}
		for fail, want := range cases {
			dir := t.TempDir()
			stub := func(name, body string) {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			linkTools(t, dir, "grep", "awk")
			stub("df", dfStub("/dev/loop0", 3072))
			stub(tool, `case "$1" in del|remove) set -- remove "$2";; add|install) set -- add "$2";; esac
case "$2" in wpad-basic-mbedtls) set -- "$1 basic";; wpad-mbedtls) set -- "$1 full";; esac
echo "$1" >> `+dir+`/calls
[ "$1" != "`+fail+`" ]
`)
			// the real one exits with 1 after its version too
			stub("hostapd", `[ "`+fail+`" = hostapd ] && kill -SEGV $$
echo "hostapd v2.12-devel" >&2
exit 1
`)
			stub("wpad", "echo \"wpad $1\" >> "+dir+"/calls\n")
			su := openwrt.Setup{APK: tool == "apk", BasicWpad: "wpad-basic-mbedtls"}
			cmd := exec.Command("/bin/sh", "-c", strings.ReplaceAll(swapWpad(su, "wpad-mbedtls"), "/etc/init.d/", dir+"/"))
			cmd.Env = []string{"PATH=" + dir}
			cmd.Run()
			b, _ := os.ReadFile(filepath.Join(dir, "calls"))
			if got := strings.ReplaceAll(strings.TrimSpace(string(b)), "\n", ","); got != want {
				t.Errorf("%s, %q fails: got %q, want %q", tool, fail, got, want)
			}
		}
	}
}

func linkTools(t *testing.T, dir string, tools ...string) {
	t.Helper()
	for _, tool := range tools {
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Skip("no " + tool)
		}
		if err := os.Symlink(p, filepath.Join(dir, tool)); err != nil {
			t.Fatal(err)
		}
	}
}

// dfStub answers df -k as busybox does for a file system with free kB.
func dfStub(dev string, free int) string {
	return fmt.Sprintf("echo 'Filesystem           1K-blocks      Used Available Use%% Mounted on'\nprintf '%%b 60000 1000 %d 2%%%% /overlay\\n' '%s'\n", free, dev)
}

// Without room the swap does not start: No package command runs, one line says
// why and the exit code is not 0.
func TestSwapNeedsSpace(t *testing.T) {
	const refused = "Not started: The swap needs 3072 kB of free flash space\n"
	for _, tc := range []struct {
		name, df string
		starts   bool
	}{
		{"enough", dfStub("/dev/loop0", 3072), true},
		{"too little", dfStub("/dev/loop0", 3071), false},
		{"full", dfStub("/dev/loop0", 0), false},
		{"long device name", dfStub("/dev/a-device-with-a-long-name\\n", 50000), true},
		{"long device name, too little", dfStub("/dev/a-device-with-a-long-name\\n", 1500), false},
		{"no /overlay", `[ "$2" = /overlay ] && { echo "df: /overlay: No such file or directory" >&2; exit 1; }` + "\n" + dfStub("/dev/root", 50000), true},
		{"no /overlay, too little", `[ "$2" = /overlay ] && exit 1` + "\n" + dfStub("/dev/root", 1500), false},
		{"df fails", "exit 1\n", false},
	} {
		for _, tool := range []string{"apk", "opkg"} {
			dir := t.TempDir()
			linkTools(t, dir, "grep", "awk")
			for name, body := range map[string]string{"df": tc.df, tool: "echo ran >> " + dir + "/calls\n",
				"hostapd": "echo hostapd v2.12-devel\nexit 1\n", "wpad": ""} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			su := openwrt.Setup{APK: tool == "apk", BasicWpad: "wpad-basic-mbedtls"}
			cmd := exec.Command("/bin/sh", "-c", strings.ReplaceAll(swapWpad(su, "wpad-mbedtls"), "/etc/init.d/", dir+"/"))
			cmd.Env = []string{"PATH=" + dir}
			out, err := cmd.Output()
			_, noCalls := os.Stat(filepath.Join(dir, "calls"))
			if tc.starts && (err != nil || noCalls != nil || len(out) > 0) {
				t.Errorf("%s, %s: %v, %v, %q", tool, tc.name, err, noCalls, out)
			}
			if !tc.starts && (err == nil || noCalls == nil || string(out) != refused) {
				t.Errorf("%s, %s: %v, package command ran %v, %q", tool, tc.name, err, noCalls == nil, out)
			}
		}
	}
}

func TestDoctorNoSwapWithoutSpace(t *testing.T) {
	a := newDoctorAP(t)
	a.setup = strings.Replace(a.setup, "free 50000", "free 1500", 1) + "wpad wpad-basic-mbedtls\n"
	out, code := a.run()
	if code != 0 || !strings.Contains(out, "1500 kB are free") || strings.Contains(out, "apk del") {
		t.Errorf("exit code %d\n%s", code, out)
	}
}

// The installer runs, and the package and its documentation print, the same
// command as the doctor.
func TestSwapText(t *testing.T) {
	for _, tc := range []struct {
		file, basic, full string
		apk, opkg         bool
	}{
		{"packaging/install.sh", "$basic", "$full", true, true},
		{"docs/packaging.md", "wpad-basic-mbedtls", "wpad-mbedtls", true, false}, // apk only
	} {
		b, err := os.ReadFile(filepath.Join("..", "..", tc.file))
		if err != nil {
			t.Fatal(err)
		}
		for _, apk := range []bool{true, false} {
			want := swapWpad(openwrt.Setup{APK: apk, BasicWpad: tc.basic}, tc.full)
			if (apk && tc.apk || !apk && tc.opkg) && !strings.Contains(string(b), want) {
				t.Errorf("%s does not have: %s", tc.file, want)
			}
		}
	}
}

// The hint of the package's postinst, as the shell prints it.
func TestSwapTextPostinst(t *testing.T) {
	b, err := os.ReadFile("../../packaging/openwrt/unifi-openwrt/Makefile")
	if err != nil {
		t.Fatal(err)
	}
	_, loop, _ := strings.Cut(strings.ReplaceAll(string(b), "$$", "$"), "\nfor f in /lib/apk/packages/wpad-basic")
	loop, _, ok := strings.Cut(loop, "\ndone\n")
	if !ok {
		t.Fatal("the hint is not there")
	}
	loop = "for f in /lib/apk/packages/wpad-basic" + loop + "\ndone\n"
	for _, list := range []string{"/lib/apk/packages/", "/usr/lib/opkg/info/"} {
		root, bin := t.TempDir(), t.TempDir()
		linkTools(t, bin, "sed")
		if err := os.MkdirAll(root+list, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(root+list+"wpad-basic-mbedtls.list", nil, 0o644); err != nil {
			t.Fatal(err)
		}
		script := strings.NewReplacer("/usr/lib/opkg/", root+"/usr/lib/opkg/", "/lib/apk/", root+"/lib/apk/").Replace(loop)
		cmd := exec.Command("/bin/sh", "-c", script)
		cmd.Env = []string{"PATH=" + bin}
		out, err := cmd.CombinedOutput()
		want := swapWpad(openwrt.Setup{APK: strings.Contains(list, "apk"), BasicWpad: "wpad-basic-mbedtls"}, "wpad-mbedtls")
		if err != nil || !strings.Contains(string(out), "unifi-openwrt:   "+want+"\n") {
			t.Errorf("%s: %v\n%s\nwant %s", list, err, out, want)
		}
	}
}

// iw-full is named only where it can be installed next to iw.
func TestDoctorIWHint(t *testing.T) {
	for _, apk := range []bool{true, false} {
		a := newDoctorAP(t)
		a.features = "radius\n11r\n11k\n11v\n"
		if !apk {
			a.setup = strings.Replace(a.setup, "have apk\n", "", 1)
		}
		if out, _ := a.run(); !strings.Contains(out, "INFO  iw: ") || strings.Contains(out, "iw-full") != apk {
			t.Errorf("apk %v:\n%s", apk, out)
		}
	}
}

func TestDiagnoseArguments(t *testing.T) {
	for _, args := range []string{
		"-doctor -ap 192.0.2.2:22", "-doctor -plan", "-plan -anon", "-anon", "-doctor extra", "-plan extra",
		"-doctor -state /tmp/x", "-plan -model U7PRO", "-plan -uplink-port wan",
	} {
		fs := flag.NewFlagSet("uow", flag.ContinueOnError)
		doctorOn, planOn, anon := fs.Bool("doctor", false, ""), fs.Bool("plan", false, ""), fs.Bool("anon", false, "")
		ap := fs.String("ap", "", "")
		for _, name := range []string{"state", "model", "uplink-port"} {
			fs.String(name, "", "")
		}
		if err := fs.Parse(strings.Fields(args)); err != nil {
			t.Fatal(err)
		}
		if code := diagnose(fs, *doctorOn, *planOn, *anon, *ap); code != 2 {
			t.Errorf("%s: exit code %d", args, code)
		}
	}
}
