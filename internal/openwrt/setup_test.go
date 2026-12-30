// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseSetup(t *testing.T) {
	got := parseSetup("bridge\nhave hostapd\nhave hostapd_cli\nhave nft\nhave apk\nboot\nhave veth\nhave hostapd_runs\nfree 1500\nwpad wpad-basic-mbedtls\n" +
		"route br-lan 192.0.2.1\nnet 192.0.2.2/24\nnet nonsense\nwireless\n" +
		`{"radio2":{"up":false,"retry_setup_failed":true},"radio0":{"up":false,"retry_setup_failed":true},"radio1":{"up":false,"pending":true},"radio3":{"disabled":true,"retry_setup_failed":true}}`)
	want := Setup{Bridge: true, Hostapd: true, HostapdRuns: true, FreeKB: 1500, Wpad: "wpad-basic-mbedtls", HostapdCLI: true, NFT: true, APK: true, Boot: true, Veth: true, FailedRadios: []string{"radio0", "radio2"}, BasicWpad: "wpad-basic-mbedtls",
		RouteDev: "br-lan", Gateway: "192.0.2.1", Nets: []netip.Prefix{netip.MustParsePrefix("192.0.2.2/24")}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if got := parseSetup(""); !reflect.DeepEqual(got, Setup{}) {
		t.Errorf("empty: %+v", got)
	}
	cl := NewFuncClient(func(string, []byte) ([]byte, error) { return nil, errors.New("no AP") })
	if _, err := cl.Setup(); err == nil {
		t.Error("a failed read gave no error")
	}
}

func TestGuestLAN(t *testing.T) {
	for _, tc := range []struct{ out, why string }{
		{"route br-lan 192.0.2.1\nnet 192.0.2.2/24\n", ""},
		{"route br-lan.1 192.0.2.1\nnet 198.51.100.2/24\nnet 192.0.2.2/24\n", ""},
		{"net 192.0.2.2/24\n", "no IPv4 default route"},
		{"route wan 192.0.2.1\nnet 192.0.2.2/24\n", "goes through wan"},
		{"route br-lan\nnet 192.0.2.2/24\n", "no gateway address"},
		{"route br-lan 192.0.2.1\nnet 198.51.100.2/24\n", "no IPv4 address in the subnet"},
	} {
		ok, why := parseSetup(tc.out).GuestLAN()
		if ok != (tc.why == "") || !strings.Contains(why, tc.why) {
			t.Errorf("%q: %v %q, want %q", tc.out, ok, why, tc.why)
		}
	}
}

// The script itself, in a shell whose PATH holds stand-ins and the few text
// tools it needs, on a made-up file tree.
func TestSetupScript(t *testing.T) {
	root, bin := t.TempDir(), t.TempDir()
	for _, tool := range []string{"awk", "sed", "grep"} {
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Skip("no " + tool)
		}
		if err := os.Symlink(p, filepath.Join(bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	calls := filepath.Join(root, "calls")
	stub := func(name, body string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stub("ip", `echo "$*" >> `+calls+`
case "$*" in
"-4 route show default") echo "default via 192.0.2.1 dev br-lan  src 192.0.2.2 ";;
"-4 addr show br-lan") echo "    inet 192.0.2.2/24 brd 192.0.2.255 scope global br-lan";;
*) exit 1;;
esac
`)
	stub("df", `[ "$2" = /overlay ] && { echo "no /overlay" >&2; exit 1; }
printf 'Filesystem 1K-blocks Used Available Use%% Mounted on\n/dev/a-device-with-a-long-name\n 60000 1000 50000 2%% /\n'
`)
	stub("ubus", `echo "ubus $*" >> `+calls+`
echo '{"radio0": {"up": false, "retry_setup_failed": true}}'
`)
	for _, c := range []string{"nft", "apk"} {
		stub(c, "echo "+c+" >> "+calls+"\n") // must be looked up, not run
	}
	// a working hostapd exits with 1 after its version
	stub("hostapd", "echo hostapd v2.12-devel >&2; exit 1\n")
	run := func() Setup {
		script := setupScript
		for _, dir := range []string{"/sys/", "/lib/", "/usr/lib/", "/etc/"} {
			script = strings.ReplaceAll(script, " "+dir, " "+root+dir)
		}
		c := exec.Command("/bin/sh", "-c", script)
		c.Env = []string{"PATH=" + bin}
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return parseSetup(string(out))
	}
	want := Setup{Hostapd: true, HostapdRuns: true, FreeKB: 50000, NFT: true, APK: true, RouteDev: "br-lan", Gateway: "192.0.2.1",
		FailedRadios: []string{"radio0"}, Nets: []netip.Prefix{netip.MustParsePrefix("192.0.2.2/24")}}
	if got := run(); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	put := func(f, text string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, f)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, f), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// each sign of the veth driver alone
	put("lib/modules/6.12/modules.builtin", "kernel/drivers/net/loopback.ko\n")
	for _, sign := range []string{"sys/module/veth/x", "sys/class/net/uowft0/x", "lib/modules/6.12/veth.ko", "lib/apk/packages/kmod-veth.list", "lib/modules/6.12/modules.builtin"} {
		put(sign, "kernel/drivers/net/veth.ko\n")
		if !run().Veth {
			t.Errorf("%s: no veth driver found", sign)
		}
		os.Remove(filepath.Join(root, sign))
		os.Remove(filepath.Dir(filepath.Join(root, sign))) // when empty
		if run().Veth {
			t.Fatalf("%s: veth is still there", sign)
		}
	}
	put("etc/rc.d/S19unifi-openwrt-early", "") // another service
	if run().Boot {
		t.Error("the early script taken for the service")
	}
	for _, f := range []string{"sys/class/net/br-lan/address", "lib/modules/6.12/veth.ko", "lib/apk/packages/wpad-basic-mbedtls.list", "etc/rc.d/S99unifi-openwrt"} {
		put(f, "")
	}
	want.Boot = true
	want.Bridge, want.Veth, want.BasicWpad, want.Wpad = true, true, "wpad-basic-mbedtls", "wpad-basic-mbedtls"
	if got := run(); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	// a file that a full flash cut off
	stub("hostapd", "kill -SEGV $$\n")
	put("lib/apk/packages/hostapd-common.list", "")
	put("lib/apk/packages/hostapd-utils.list", "")
	want.HostapdRuns = false
	if got := run(); !reflect.DeepEqual(got, want) {
		t.Errorf("broken hostapd: got %+v, want %+v", got, want)
	}
	os.Remove(filepath.Join(root, "lib/apk/packages/wpad-basic-mbedtls.list"))
	if got := run(); got.Wpad != "" || got.BasicWpad != "" {
		t.Errorf("package %q", got.Wpad)
	}
	put("lib/apk/packages/wpad-mbedtls.list", "")
	if got := run(); got.Wpad != "wpad-mbedtls" || got.BasicWpad != "" {
		t.Errorf("package %q, basic %q", got.Wpad, got.BasicWpad)
	}
	b, _ := os.ReadFile(calls)
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if l != "-4 route show default" && l != "-4 addr show br-lan" && l != "-4 addr show br-lan.1" && l != "ubus call network.wireless status" {
			t.Errorf("the script ran %q", l)
		}
	}
}

func TestTextScrubber(t *testing.T) {
	scrub := TextScrubber()
	got := scrub("0a:11:22:33:44:55 at 198.51.100.7") + ", " + scrub("192.0.2.1 and 198.51.100.7, again 0A:11:22:33:44:55")
	if want := "02:00:00:00:00:01 at 192.168.1.1, 192.168.1.2 and 192.168.1.1, again 02:00:00:00:00:01"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestLocalTimeout(t *testing.T) {
	cl := NewClient(Target{Addr: "local", Timeout: 100 * time.Millisecond})
	start := time.Now()
	if _, err := cl.Run("sleep 20; echo done"); err == nil || !strings.Contains(err.Error(), "no end after") {
		t.Errorf("got %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("ended after %s", d)
	}
	cl = NewClient(Target{Addr: "local", Timeout: time.Minute})
	if out, err := cl.Run("echo ok"); err != nil || string(out) != "ok\n" {
		t.Errorf("got %q, %v", out, err)
	}
	if _, err := cl.Run("echo why >&2; exit 3"); err == nil || !strings.Contains(err.Error(), "exit status 3: why") {
		t.Errorf("got %v", err)
	}
}
