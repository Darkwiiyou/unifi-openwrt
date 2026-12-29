// SPDX-License-Identifier: GPL-2.0-or-later

//go:build unix && meshdiff

package openwrt

import (
	"fmt"
	"math/rand"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// TestMeshDiff runs an older mesh.sh and this one through the same random
// events, at the same counted seconds, and compares three times:
//
//	pair    a cable with link and the station are in one bridge
//	offline neither a cable that leads to the gateway's network nor an
//	        associated station is in the bridge of the network lan
//	misplaced a port is in a bridge that is not the one of the config
//
// The older script is read from a mesh.go:
//
//	git show REV:internal/openwrt/mesh.go > /tmp/old.go
//	MESHDIFF_OLD=/tmp/old.go go test -tags meshdiff -run '^TestMeshDiff$' \
//	    -timeout 0 ./internal/openwrt
//
// MESHDIFF_N is the number of sequences of each mix (100), MESHDIFF_SEED the
// first seed (1), MESHDIFF_MIX one mix only. MESHDIFF_TRACE=1 prints what each
// script did.
//
// The bounds: A network reload may bridge both for 2 s, and a try over the mesh
// may start at another second. "over" counts the sequences in which any of the
// three times is longer, within the bounds or not.
//
// In the mixes none and ports lan never leaves br-lan. There pair and misplaced
// are rarely longer (claim A), and offline mostly where the older script had put
// a moved port into br-lan (claim B). Known exceptions in 4,000 sequences of ports:
// Seed 20427 (a held port that the config moves to no bridge goes back into
// br-lan, as in the older script), seed 70343 (pair 0 to 5 s: The older script
// stayed on the cable through the fault, this one meshes, and the port comes
// back to br-lan after meshing is switched off) and seed 70279 (offline 15 to
// 218 s: A full flash and a network reload just before a drop that fails).
const (
	diffPair    = 2
	diffOffline = 45
)

var diffMixes = []string{"none", "ports", "lan", "wild"}

func newDiffCase(mix string, seed int64) diffCase {
	r := rand.New(rand.NewSource(seed))
	c := diffCase{seed: seed, mix: mix, ports: 1 + r.Intn(3), extra: r.Intn(2) == 0}
	chance := func(p float64, s string) {
		if r.Float64() < p {
			c.state = append(c.state, s)
		}
	}
	chance(0.6, "gw")
	chance(0.8, "icmp")
	chance(0.8, "parent")
	chance(0.5, "noecho")
	for i, f := range []string{"cable", "cable2", "cable3"} {
		if i < c.ports {
			chance(0.5, f)
			if r.Intn(3) == 0 {
				c.down = append(c.down, i+1)
			}
		}
	}
	chance(0.12, "vlans")
	if mix != "none" {
		chance(0.06, "vlans.other")
	}
	if mix == "wild" {
		chance(0.2, "other")
		chance(0.1, "vlans.other")
	}
	c.wifi = []string{"", "1 1", "6 2", "3 10", "12 6"}[r.Intn(5)]

	port := func() string { return fmt.Sprintf("lan%d", 1+r.Intn(c.ports)) }
	base := []func() (string, string){
		func() (string, string) { p := port(); return p + " link down", "echo 0 > $S/../net/" + p + "/carrier" },
		func() (string, string) { p := port(); return p + " link up", "echo 1 > $S/../net/" + p + "/carrier" },
		func() (string, string) { return "gateway down", "rm -f $S/gw" },
		func() (string, string) { return "gateway up", ": > $S/gw" },
		func() (string, string) { return "parent gone", "rm -f $S/parent" },
		func() (string, string) { return "parent there", ": > $S/parent" },
		func() (string, string) { return "wifi reload", "$S/../bin/wifi reload" },
		func() (string, string) { return "next wifi reload lost", ": > $S/lost" },
		func() (string, string) { return "wifi reloads slow", "echo 8 9 > $S/wifi" },
		func() (string, string) { return "network reload", "reload" },
		func() (string, string) { return "flash full", ": > $S/full" },
		func() (string, string) { return "flash writable", "rm -f $S/full" },
		func() (string, string) { return "TERM, respawn", "echo respawn > $S/action; kill -TERM $G" },
		func() (string, string) { return "kill, respawn", "echo respawn > $S/action; kill -9 -$G" },
		func() (string, string) { return "service stop", "echo stop > $S/action; kill -TERM $G" },
		func() (string, string) { return "kill, release", "echo stop > $S/action; kill -9 -$G" },
		func() (string, string) { return "service start", ": > $S/go" },
		func() (string, string) {
			return "meshing off", "[ -f $S/../mesh.conf ] && mv $S/../mesh.conf $S/../mesh.off; rm -f $S/cfg; $S/../bin/wifi reload"
		},
		func() (string, string) {
			return "mesh.conf gone", "[ -f $S/../mesh.conf ] && mv $S/../mesh.conf $S/../mesh.off"
		},
		func() (string, string) {
			return "meshing on", "[ -f $S/../mesh.off ] && mv $S/../mesh.off $S/../mesh.conf"
		},
		func() (string, string) { return "uplink removed", "rm -f $S/cfg; $S/../bin/wifi reload" },
		func() (string, string) { return "ubus silent", ": > $S/noubus" },
		func() (string, string) { return "ubus answers", "rm -f $S/noubus" },
		func() (string, string) { return "master unreadable", ": > $S/unread" },
		func() (string, string) { return "master readable", "rm -f $S/unread" },
	}
	to := func(bridge string) func() (string, string) {
		return func() (string, string) {
			p := port()
			return p + " to " + bridge, "echo " + bridge + " > $S/conf." + p + "; reload"
		}
	}
	ports := []func() (string, string){to("br-lan"), to("br-lan"), to("br-other"), to("br-other"), to("none")}
	lan := []func() (string, string){
		func() (string, string) { return "lan to br-other", "echo br-other > $S/lan; reload" },
		func() (string, string) { return "lan to br-other.10", "echo br-other.10 > $S/lan; reload" },
		func() (string, string) { return "lan to br-lan", "rm -f $S/lan $S/nolan; reload" },
		func() (string, string) {
			return "br-lan renamed to br-other", "all br-lan br-other; echo br-other > $S/lan; : > $S/nolan; rm -f $S/br.phy1-ap0; reload"
		},
		func() (string, string) {
			return "br-lan emptied into br-other", "all br-lan br-other; echo br-other > $S/lan; rm -f $S/br.phy1-ap0; reload"
		},
		func() (string, string) {
			return "all back to br-lan", "all br-other br-lan; rm -f $S/lan $S/nolan; reload"
		},
	}
	do := func(name, cmd string) func() (string, string) {
		return func() (string, string) { return name, cmd }
	}
	wild := []func() (string, string){
		do("config names a VLAN device", "echo lan_vlan > $S/ucilan"),
		do("config names a VLAN device", "echo lan_vlan > $S/ucilan"),
		do("config names eth9 and br-other", "echo eth9 br-other > $S/ucilan"),
		do("config names br-lan", "echo br-lan > $S/ucilan"),
		do("config names nothing", ": > $S/ucilan"),
		do("config is right", "rm -f $S/ucilan"),
		do("lan1 stuck", ": > $S/stuck"),
		do("lan1 not stuck", "rm -f $S/stuck"),
		do("no default route", ": > $S/noroute"),
		do("default route", "rm -f $S/noroute"),
		do("mesh leads nowhere", ": > $S/nomesh"),
		do("mesh leads to the gateway", "rm -f $S/nomesh"),
		do("wifi reload puts ports back", "echo reload > $S/readd"),
		do("station puts ports back", "echo up > $S/readd"),
		do("wifi leaves ports", "rm -f $S/readd"),
		do("br-lan filters VLANs", "echo 1 > $S/vlans"),
		do("br-lan filters no VLANs", "echo 0 > $S/vlans"),
		do("br-other filters VLANs", "echo 1 > $S/vlans.other"),
		do("br-other filters no VLANs", "echo 0 > $S/vlans.other"),
	}
	// in the wild mix the events come in one to three bursts
	when := func() int { return 5 + r.Intn(diffEnd-60) }
	if mix == "wild" {
		var bursts []int
		for range 1 + r.Intn(3) {
			bursts = append(bursts, when())
		}
		when = func() int { return bursts[r.Intn(len(bursts))] + r.Intn(12) }
	}
	pick := func(set []func() (string, string), n int) {
		for range n {
			name, cmd := set[r.Intn(len(set))]()
			c.events = append(c.events, diffEvent{when(), name, cmd})
		}
	}
	pick(base, 2+r.Intn(5))
	switch mix {
	case "ports":
		pick(ports, 1+r.Intn(3))
	case "lan":
		pick(lan, 1+r.Intn(3))
		pick(ports, r.Intn(3))
	case "wild":
		pick(lan, 1+r.Intn(3))
		pick(ports, r.Intn(3))
		pick(wild, 2+r.Intn(4))
	}
	// one event a second, so that each script sees the same order
	sort.SliceStable(c.events, func(i, j int) bool { return c.events[i].at < c.events[j].at })
	for i := 1; i < len(c.events); i++ {
		c.events[i].at = max(c.events[i].at, c.events[i-1].at+1)
	}
	return c
}

// olderScript reads the script to compare with.
func olderScript(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(os.Getenv("MESHDIFF_OLD"))
	if err != nil {
		t.Skip("MESHDIFF_OLD names no older mesh.go")
	}
	_, old, ok := strings.Cut(string(b), "const meshScript = `")
	old, _, ok2 := strings.Cut(old, "\n`\n")
	if !ok || !ok2 {
		t.Fatal("no meshScript in MESHDIFF_OLD")
	}
	old += "\n"
	return old
}

// TestMeshDiffDirected prints the times of the directed sequences on both.
func TestMeshDiffDirected(t *testing.T) {
	old := olderScript(t)
	for name, d := range directed() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			was, is := d.c.run(t, old), d.c.run(t, meshScript)
			t.Logf("DIRECTED pair %d -> %d, offline %d -> %d, misplaced %d -> %d: %s", was.pair, is.pair, was.offline, is.offline, was.misplaced, is.misplaced, name)
		})
	}
}

// extraPair counts the seconds in which only the new script had a cable and the
// station in one bridge, and those of them with lan on br-lan and no other
// bridge named in the config.
func extraPair(was, is string) (all, onLAN int) {
	old, now := strings.Split(was, "\n"), strings.Split(is, "\n")
	for i := 0; i < len(old) && i < len(now); i++ {
		if !strings.HasPrefix(now[i], "1") || strings.HasPrefix(old[i], "1") {
			continue
		}
		all++
		if strings.HasSuffix(now[i], "names=- lan=in") {
			onLAN++
		}
	}
	return all, onLAN
}

func TestMeshDiff(t *testing.T) {
	old := olderScript(t)
	number := func(name string, or int) int {
		if n, err := strconv.Atoi(os.Getenv(name)); err == nil {
			return n
		}
		return or
	}
	n, first := number("MESHDIFF_N", 100), number("MESHDIFF_SEED", 1)
	for _, mix := range diffMixes {
		if m := os.Getenv("MESHDIFF_MIX"); m != "" && m != mix {
			continue
		}
		var mu sync.Mutex
		total, same, better, traded, over, worse := 0, 0, 0, 0, 0, 0
		var sum [6]int
		t.Run(mix, func(t *testing.T) {
			for i := range n {
				c := newDiffCase(mix, int64(first+i))
				t.Run(strconv.FormatInt(c.seed, 10), func(t *testing.T) {
					t.Parallel()
					was, is := c.run(t, old), c.run(t, meshScript)
					if os.Getenv("MESHDIFF_TRACE") != "" {
						t.Logf("%s\nold:\n%s%s\nnew:\n%s%s", c, was.trace, was.log, is.trace, is.log)
					}
					// offline for longer, by the time that the old script was
					// online only because it bridged both, or had put a cable
					// into the wrong bridge
					trade := is.pair <= was.pair+diffPair && is.offline > was.offline+diffOffline &&
						is.offline <= was.offline+max(0, was.pair-is.pair)+max(0, was.borrowed-is.borrowed)+diffOffline
					bad := is.pair > was.pair+diffPair || is.offline > was.offline+diffOffline && !trade ||
						is.misplaced > was.misplaced+diffPair
					if mix == "none" && (is.trace != was.trace || is.log != was.log) {
						bad = true
					}
					if bad {
						t.Errorf("VIOLATION pair %d -> %d, offline %d -> %d, misplaced %d -> %d, %s", was.pair, is.pair, was.offline, is.offline, was.misplaced, is.misplaced, c)
					}
					if trade && !bad {
						t.Logf("TRADE pair %d -> %d, offline %d -> %d, borrowed %d -> %d, misplaced %d -> %d, %s", was.pair, is.pair, was.offline, is.offline, was.borrowed, is.borrowed, was.misplaced, is.misplaced, c)
					}
					if is.pair > was.pair || is.offline > was.offline || is.misplaced > was.misplaced {
						t.Logf("OVER pair %d -> %d, offline %d -> %d, misplaced %d -> %d, %s", was.pair, is.pair, was.offline, is.offline, was.misplaced, is.misplaced, c)
						n, m := extraPair(was.trace, is.trace)
						t.Logf("EXTRA pair %d s, %d s of it with lan on br-lan, seed %d", n, m, c.seed)
						mu.Lock()
						over++
						mu.Unlock()
					}
					if mix == "none" || mix == "ports" {
						// lan is on br-lan for the whole sequence
						if is.pair > was.pair || is.misplaced > was.misplaced {
							t.Errorf("CLAIM A: pair %d -> %d, misplaced %d -> %d, %s", was.pair, is.pair, was.misplaced, is.misplaced, c)
						}
						if is.offline > was.offline && was.misplaced == 0 {
							t.Errorf("CLAIM B: offline %d -> %d, %s", was.offline, is.offline, c)
						}
					}
					mu.Lock()
					defer mu.Unlock()
					total++
					for i, v := range []int{was.pair, is.pair, was.offline, is.offline, was.misplaced, is.misplaced} {
						sum[i] += v
					}
					switch {
					case bad:
						worse++
					case trade:
						traded++
					case was.trace == is.trace && was.log == is.log:
						same++
					case is.pair < was.pair-diffPair || is.offline < was.offline-diffOffline:
						better++
					}
				})
			}
		})
		t.Logf("SUMMARY %s: %d sequences, %d identical, %d better, %d traded, %d violations, %d over, pair %d -> %d s, offline %d -> %d s, misplaced %d -> %d s", mix, total, same, better, traded, worse, over, sum[0], sum[1], sum[2], sum[3], sum[4], sum[5])
	}
}
