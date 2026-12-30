// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	// tools that change something wherever they stand in a script
	writeTool = regexp.MustCompile(`(?:^|[^\w./-])(touch|rm|mv|cp|ln|tee|dd|mkdir|chmod|chown|ping6?|arping|kill|killall|reboot|insmod|modprobe|rmmod|logger|flush)(?:\s|;|$)`)
	// words that are also file or field names: only as a command
	writeCommand = regexp.MustCompile(`(?m)(?:^|[;&|({!]|\b(?:do|then|else|exec|xargs)\b)\s*(wifi|apk|opkg|service|/etc/init[.]d/\S+)(?:\s|;|$)`)
	scriptUCI    = regexp.MustCompile(`\buci((?:\s+-\w+)*)\s+(\w+)`)
	scriptUbus   = regexp.MustCompile(`\bubus\s+(?:-\S+\s+)*(\w+)(?:\s+(\S+)\s+(\w+))?`)
	scriptIP     = regexp.MustCompile(`\bip\s+(?:-\S+\s+)*(?:link|addr|address|route|neigh|rule)\s+(\w+)`)
	scriptNft    = regexp.MustCompile(`\bnft\s+(\S+)`)
	scriptIW     = regexp.MustCompile(`\biw\s+(?:dev|phy)\s+\S+\s+(set|del|scan|connect|disconnect|interface)\b`)
	scriptSedI   = regexp.MustCompile(`\bsed\s+-\w*i`)
	redirect     = regexp.MustCompile(`>+\s*([^\s;)}]+)`)
	ubusReads    = []string{"board", "info", "status", "devices", "assoclist", "get_clients", "txpowerlist"}
)

// scriptWrites lists what in a shell script could change the AP.
func scriptWrites(script string) []string {
	var bad []string
	for _, re := range []*regexp.Regexp{writeTool, writeCommand} {
		for _, m := range re.FindAllStringSubmatch(script, -1) {
			bad = append(bad, m[1])
		}
	}
	only := func(re *regexp.Regexp, group int, allowed ...string) {
		for _, m := range re.FindAllStringSubmatch(script, -1) {
			if !slices.Contains(allowed, m[group]) {
				bad = append(bad, m[0])
			}
		}
	}
	only(scriptUCI, 2, "show", "get")
	only(scriptIP, 1, "show")
	only(scriptNft, 1, "list")
	only(scriptIW, 1)
	only(scriptUbus, 1, "call", "list")
	only(scriptUbus, 3, append(ubusReads, "")...)
	bad = append(bad, scriptSedI.FindAllString(script, -1)...)
	for _, m := range redirect.FindAllStringSubmatch(script, -1) {
		// ">=" is a comparison in awk
		if to := m[1]; to != "/dev/null" && to != "&1" && to != "&2" && !strings.HasPrefix(to, "=") {
			bad = append(bad, m[0])
		}
	}
	return bad
}

// Every script that -doctor and -plan run on the AP, by its text.
func TestDiagnoseScriptsOnlyRead(t *testing.T) {
	a := planAP(t)
	a.setup += "wpad wpad-basic-mbedtls\n"
	a.run()
	if code := showPlan(&strings.Builder{}, a.client(), a.stateDir); code != 0 {
		t.Fatalf("no plan, exit code %d", code)
	}
	slices.Sort(a.ran)
	scripts := slices.Compact(a.ran)
	if len(scripts) != 6 {
		t.Errorf("%d different scripts, want 6", len(scripts))
	}
	for _, s := range scripts {
		if bad := scriptWrites(s); len(bad) > 0 {
			t.Errorf("%q could change the AP in:\n%s", bad, s)
		}
		// and the scan sees each of these when it is added to the script
		for _, w := range []string{
			"touch /etc/x", "rm -f /etc/x", "mv a b", "ping -c 1 192.0.2.1", "arping 192.0.2.1", "wifi", "wifi reload",
			"ip neigh flush dev br-lan", "ip link add x type veth", "ip link set x up", "ip addr add 192.0.2.3/24 dev br-lan", "ip route del default",
			"uci set a.b.c=1", "uci -q commit", "uci delete a.b", "uci add a b", "uci batch", "nft -f -", "nft delete table ip x",
			"echo 1 > /proc/x", "echo 1 >> /etc/x", "echo 1 >/tmp/x", "echo 1 | tee /etc/x", "sed -i s/a/b/ /etc/x",
			"ubus call network reload", "ubus send x", "iw dev phy0-ap0 scan", "/etc/init.d/network restart", "service network restart", "kill 1",
		} {
			for _, with := range []string{w + "\n" + s, s + "\n" + w, s + "; " + w, "true && " + w + "\n" + s} {
				if len(scriptWrites(with)) == 0 {
					t.Errorf("%q added to a script is not seen", w)
				}
			}
		}
	}
}
