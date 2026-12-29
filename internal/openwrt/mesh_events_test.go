// SPDX-License-Identifier: GPL-2.0-or-later

//go:build unix

package openwrt

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Sequences of events at given seconds, with procd and the init script around
// the watcher. Used by the tests at the end of this file and by TestMeshDiff.

// diffEnd is the last second of a sequence.
const diffEnd = 360

// diffLib is what the events are made of. conf.PORT is the bridge of a port in
// the config.
const diffLib = `
reload() { # a network reload: Every port goes where the config has it
	: > $S/members.new
	for p in lan1 lan2 lan3; do
		[ -d $S/../net/$p ] || continue
		c=; read c < $S/conf.$p
		case $c in
		br-lan) echo in > $S/br.$p; echo $p >> $S/members.new ;;
		br-other) echo elsewhere > $S/br.$p ;;
		*) rm -f $S/br.$p ;;
		esac
	done
	b=$(lanbr)
	[ -f $S/br.mesh0 ] && echo $b > $S/br.mesh0
	echo $b > $S/br.phy0-ap0
	[ $b = in ] && echo phy0-ap0 >> $S/members.new
	[ -f $S/br.phy1-ap0 ] && echo phy1-ap0 >> $S/members.new
	mv $S/members.new $S/members
}
all() { # every port of the bridge $1 moves to $2 in the config
	for p in lan1 lan2 lan3; do
		[ -d $S/../net/$p ] || continue
		c=; read c < $S/conf.$p
		[ "$c" = $1 ] && echo $2 > $S/conf.$p
	done
}
word() { w=-; [ -f $S/br.$1 ] && { w=; read w < $S/br.$1; w=${w:-in}; }; }
`

const diffTick = `n=0; read n < $S/now; n=$((n + 1)); echo $n > $S/now
b=$(lanbr)
P=0; O=1; X=0; M=0
word mesh0; m=$w; t=$n
[ $m = $b ] && [ -f $S/parent ] && O=0
for i in "lan1 cable" "lan2 cable2" "lan3 cable3"; do
	p=${i% *}
	[ -d $S/../net/$p ] || continue
	word $p; read c < $S/../net/$p/carrier
	t="$t $p=$w/$c"
	read h < $S/conf.$p
	case $h in br-lan) h=in ;; br-other) h=elsewhere ;; *) h=- ;; esac
	[ $w = - ] || [ $w = $h ] || M=1
	[ $c = 1 ] || continue
	[ $w = $m ] && [ $m != - ] && P=1
	[ $w = $b ] && [ -f $S/${i#* } ] || continue
	[ $h = $b ] && O=0 || X=1
done
[ $O = 0 ] && X=0
[ $X = 1 ] && O=0
c=0; [ -f $S/cfg ] && c=1
u=-; [ -f $S/ucilan ] && case "$(cat $S/ucilan)" in *br-other*) u=elsewhere ;; esac
echo "$P $O $X $M $t mesh0=$m cfg=$c names=$u lan=$b" >> $S/trace
[ $n -ge $END ] && { : > $S/end; kill -9 -$G; }
[ -f $S/ev.$n ] && . $S/ev.$n
`

type diffEvent struct {
	at        int
	name, cmd string
}

type diffCase struct {
	seed   int64
	mix    string
	ports  int
	state  []string
	down   []int // the ports without link
	wifi   string
	extra  bool // br-lan has a member that is no cable and does not follow lan
	events []diffEvent
}

func (c diffCase) String() string {
	var s []string
	for _, e := range c.events {
		s = append(s, fmt.Sprintf("s%d %s", e.at, e.name))
	}
	return fmt.Sprintf("mix %s seed %d: %d ports, no link on %v, %v, wifi %q, extra %t: %s", c.mix, c.seed, c.ports, c.down, c.state, c.wifi, c.extra, strings.Join(s, ", "))
}

type diffResult struct {
	pair, offline int
	// online only by a cable that the config has in another bridge
	borrowed int
	// a port is in a bridge that is not the one of the config, of use or not
	misplaced  int
	trace, log string
}

func (c diffCase) run(t *testing.T, script string) diffResult {
	t.Helper()
	a := newMeshAP(t, script, c.state...)
	for i := 1; i <= c.ports; i++ {
		p := fmt.Sprintf("lan%d", i)
		os.MkdirAll(filepath.Join(a.dir, "net", p), 0o755)
		a.write("net/"+p+"/carrier", "1\n")
		a.write("s/br."+p, "in\n")
		a.write("s/conf."+p, "br-lan\n")
	}
	for _, p := range c.down {
		a.write(fmt.Sprintf("net/lan%d/carrier", p), "0\n")
	}
	for _, f := range []string{"vlans", "vlans.other"} {
		if a.has(f) {
			a.write("s/"+f, "1\n")
		}
	}
	if c.wifi != "" {
		a.write("s/wifi", c.wifi+"\n")
	}
	members := ""
	for i := 1; i <= c.ports; i++ {
		members += fmt.Sprintf("lan%d\n", i)
	}
	a.write("s/br.phy0-ap0", "in\n")
	members += "phy0-ap0\n"
	if c.extra {
		a.write("s/br.phy1-ap0", "in\n")
		members += "phy1-ap0\n"
	}
	a.write("s/members", members)
	if a.has("other") {
		a.write("s/other", "br.x\n")
		if err := os.Rename(filepath.Join(a.dir, "net/br-other"), filepath.Join(a.dir, "net/br.x")); err != nil {
			t.Fatal(err)
		}
	}
	a.failCommand("wifi", `[ "$1" != done ] && [ -f $S/lost ] && { rm $S/lost; exit 0; }`)
	for _, e := range c.events {
		cmd := e.cmd
		if strings.Contains(cmd, "$S/action") {
			cmd = "if [ -f $S/watching ]; then " + cmd + "; fi"
		}
		a.write(fmt.Sprintf("s/ev.%d", e.at), cmd+"\n")
	}
	a.write("s/now", "0\n")
	a.write("s/tick", fmt.Sprintf("END=%d\n", diffEnd)+diffLib+diffTick)
	a.write("idle.sh", a.prelude()+"while [ ! -f $S/go ]; do sleep 1; done\n")
	a.write("wait.sh", a.prelude()+fmt.Sprintf("sleep %d\n", 1))

	// one script at a time, each to its end, as procd and the init script do
	run := func(args ...string) {
		cmd := exec.Command("sh", args...)
		cmd.Env = append(os.Environ(), fmt.Sprintf("PARENT=%d", a.parent))
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		stuck := time.AfterFunc(5*time.Minute, func() {
			t.Errorf("stuck: %s", c)
			a.write("s/end", "")
			syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		})
		cmd.Wait()
		stuck.Stop()
		groupGone(cmd.Process.Pid)
	}
	mesh := filepath.Join(a.dir, "mesh.sh")
	for !a.has("end") {
		a.remove("action")
		a.remove("go")
		a.write("s/watching", "")
		run(mesh)
		a.remove("watching")
		if a.has("end") {
			break
		}
		if a.read("action") == "respawn\n" {
			run(filepath.Join(a.dir, "wait.sh"))
			continue
		}
		run(mesh, "release")
		if !a.has("end") {
			run(filepath.Join(a.dir, "idle.sh"))
		}
	}
	res := diffResult{trace: a.read("trace"), log: a.read("log")}
	for _, l := range strings.Split(res.trace, "\n") {
		if strings.HasPrefix(l, "1") {
			res.pair++
		}
		if len(l) > 2 && l[2] == '1' {
			res.offline++
		}
		if len(l) > 4 && l[4] == '1' {
			res.borrowed++
		}
		if len(l) > 6 && l[6] == '1' {
			res.misplaced++
		}
	}
	return res
}

// directed are sequences that went wrong once: The most seconds with a cable
// and the station in one bridge, the most without a network, and the most with a
// port in a bridge that is not the one of the config.
func directed() map[string]struct {
	c                        diffCase
	pair, offline, misplaced int
} {
	ev := func(e ...any) (l []diffEvent) {
		for i := 0; i < len(e); i += 2 {
			l = append(l, diffEvent{e[i].(int), e[i+1].(string), e[i+1].(string)})
		}
		return l
	}
	const (
		lanMoves = "echo br-other > $S/lan; reload"
		empty    = "all br-lan br-other; rm -f $S/br.phy1-ap0; " + lanMoves
		renamed  = ": > $S/nolan; " + empty
		away     = "echo lan_vlan > $S/ucilan; echo br-other > $S/conf.lan2; " + lanMoves
		back     = "rm -f $S/lan $S/cfg; $S/../bin/wifi reload; reload"
		stop     = "echo stop > $S/action; kill -TERM $G"
		link2    = "echo 1 > $S/../net/lan2/carrier"
		linkDown = "echo 0 > $S/../net/lan1/carrier"
		linkUp   = "echo 1 > $S/../net/lan1/carrier"
		named    = "echo lan_vlan > $S/ucilan; all br-lan br-other; " + lanMoves
		term     = "echo respawn > $S/action; kill -TERM $G"
	)
	mesh := []string{"gw", "icmp", "parent", "noecho"}
	good := []string{"icmp", "cable"}
	cable := append([]string{"cable"}, mesh...)
	return map[string]struct {
		c                        diffCase
		pair, offline, misplaced int
	}{
		// a moved port has left the list, then lan moves to its bridge
		"forgotten, joined again": {diffCase{ports: 3, state: mesh, extra: true, events: ev(
			60, "echo br-other > $S/conf.lan3; reload", 70, "rm -f $S/cfg; $S/../bin/wifi reload", 120, lanMoves)}, 242, 88, 0},
		"forgotten, respawned": {diffCase{ports: 2, state: mesh, extra: true, events: ev(
			60, "echo br-other > $S/conf.lan2; reload", 70, term, 150, lanMoves)}, 212, 89, 0},
		// lan moves while the cable is held, and br-lan is gone or empty
		"br-lan renamed":               {diffCase{ports: 1, state: good, events: ev(70, renamed)}, 33, 34, 0},
		"br-lan renamed, gateway back": {diffCase{ports: 1, state: good, events: ev(60, renamed, 62, ": > $S/gw")}, 4, 24, 0},
		"br-lan renamed, respawned":    {diffCase{ports: 1, state: good, events: ev(70, renamed, 75, term)}, 7, 34, 0},
		"br-lan emptied":               {diffCase{ports: 1, state: good, extra: true, events: ev(70, empty)}, 33, 34, 0},
		// the config does not name the bridge that lan is in
		"config names br-lan":     {diffCase{ports: 1, state: mesh, wifi: "12 6", extra: true, events: ev(46, "echo br-lan > $S/ucilan; all br-lan br-other; "+lanMoves)}, 3, 57, 0},
		"config names a VLAN":     {diffCase{ports: 1, state: mesh, wifi: "12 6", extra: true, events: ev(46, "echo lan_vlan > $S/ucilan; all br-lan br-other; "+lanMoves)}, 3, 57, 0},
		"config names two":        {diffCase{ports: 1, state: mesh, wifi: "12 6", extra: true, events: ev(46, "echo eth9 br-other > $S/ucilan; all br-lan br-other; "+lanMoves)}, 3, 57, 0},
		"config does not answer":  {diffCase{ports: 1, state: mesh, wifi: "12 6", extra: true, events: ev(46, ": > $S/ucilan; all br-lan br-other; "+lanMoves)}, 3, 57, 0},
		"unreadable, stuck, full": {diffCase{ports: 1, state: mesh, extra: true, events: ev(70, ": > $S/unread; : > $S/stuck; : > $S/full; echo br-other > $S/conf.lan1; reload", 80, "rm -f $S/../mesh.conf")}, 2, 46, 0},
		"stuck, full, lan moves":  {diffCase{ports: 1, state: mesh, extra: true, events: ev(55, ": > $S/stuck; : > $S/full; all br-lan br-other; "+lanMoves)}, 307, 46, 0},
		// a held cable that the config leaves in br-lan goes back there
		"lan moves, cable does not": {diffCase{ports: 1, state: good, extra: true, events: ev(60, lanMoves)}, 2, 324, 0},
		// the config names a VLAN device that is on no other bridge
		"no bridge in the config": {diffCase{ports: 1, state: good, extra: true, events: ev(60, ": > $S/members; echo lan_vlan > $S/ucilan")}, 2, 129, 0},
		// the cable that lan has taken along is still the uplink
		"lan and a good cable move": {diffCase{ports: 1, state: cable, extra: true, events: ev(60, "all br-lan br-other; "+lanMoves)}, 283, 5, 0},
		// br-lan goes while the station does
		"br-lan renamed, station leaves": {diffCase{ports: 1, state: mesh, wifi: "1 10", events: ev(
			70, "rm -f $S/cfg; $S/../bin/wifi reload", 73, renamed)}, 8, 327, 0},
		// the first cable comes with the new bridge of lan
		"br-lan renamed, first cable": {diffCase{ports: 1, state: mesh, events: ev(
			5, "echo none > $S/conf.lan1; reload", 60, "echo br-lan > $S/conf.lan1; "+renamed)}, 302, 30, 0},
		// br-lan is renamed to a bridge that filters VLANs: No uplink is added
		"renamed, filters VLANs, stopped": {diffCase{ports: 1, down: []int{1}, state: append([]string{"vlans.other"}, mesh...), events: ev(
			2, renamed, 60, "echo stop > $S/action; kill -TERM $G", 90, linkUp)}, 2, 365, 0},
		"renamed, filters VLANs, link during a join": {diffCase{ports: 1, down: []int{1}, wifi: "12 6", state: append([]string{"vlans.other"}, mesh...), events: ev(
			2, renamed, 27, linkUp)}, 2, 365, 0},
		// lan is on a VLAN device with its own name, on a bridge with a dot in
		// its name, or uci does not answer for a while
		"named VLAN device":                  {diffCase{ports: 1, state: cable, extra: true, events: ev(5, named)}, 338, 5, 0},
		"named VLAN device, reloads":         {diffCase{ports: 1, state: cable, extra: true, events: ev(5, named, 100, "reload", 200, "reload")}, 338, 5, 0},
		"named VLAN device, respawned":       {diffCase{ports: 1, state: cable, extra: true, events: ev(5, named, 60, "echo respawn > $S/action; kill -9 -$G", 120, term)}, 338, 5, 0},
		"named VLAN device, killed settling": {diffCase{ports: 1, state: cable, wifi: "1 8", extra: true, events: ev(5, named, 32, "echo respawn > $S/action; kill -9 -$G")}, 338, 5, 0},
		"named VLAN device, filters VLANs":   {diffCase{ports: 1, state: append([]string{"vlans.other"}, cable...), extra: true, events: ev(5, named)}, 338, 5, 0},
		"dotted bridge":                      {diffCase{ports: 1, state: append([]string{"other"}, cable...), extra: true, events: ev(5, "all br-lan br-other; echo br.x > $S/lan; reload")}, 338, 5, 0},
		"dotted bridge, VLAN":                {diffCase{ports: 1, state: append([]string{"other"}, cable...), extra: true, events: ev(5, "all br-lan br-other; echo br.x.10 > $S/lan; reload")}, 338, 5, 0},
		"uci silent": {diffCase{ports: 1, down: []int{1}, state: cable, extra: true, events: ev(
			5, "all br-lan br-other; "+lanMoves, 30, ": > $S/ucilan", 60, linkUp, 100, "rm $S/ucilan")}, 302, 24, 0},
		"uci silent, reloads": {diffCase{ports: 1, down: []int{1}, state: cable, extra: true, events: ev(
			5, "all br-lan br-other; "+lanMoves, 30, ": > $S/ucilan", 60, linkUp, 80, "reload", 100, "rm $S/ucilan", 150, "reload")}, 302, 24, 0},
		// the station is down for a while before the uplink goes
		"named VLAN device, station lost": {diffCase{ports: 1, state: mesh, extra: true, events: ev(
			5, named, 60, "rm -f $S/br.mesh0", 70, "rm -f $S/cfg; : > $S/cable; $S/../bin/wifi reload")}, 327, 40, 0},
		// netifd is silent, and a port of br-lan is out when another one does
		// not leave the bridge of lan
		"stuck, netifd silent": {diffCase{ports: 2, state: []string{"icmp", "parent", "noecho"}, extra: true, events: ev(
			5, "echo br-other > $S/conf.lan1; "+lanMoves, 10, ": > $S/noubus; : > $S/stuck")}, 62, 305, 0},
		// the same for a port of the bridge of lan, that was in br-lan before
		"stuck, netifd silent, both of lan": {diffCase{ports: 2, state: []string{"icmp"}, extra: true, events: ev(
			120, "all br-lan br-other; "+lanMoves, 125, ": > $S/noubus; echo lan2 > $S/stuck")}, 183, 365, 0},
		// lan was on br-other for a while, with a port that has nothing to do with it
		"lan comes back": {diffCase{ports: 2, state: mesh, extra: true, events: ev(
			5, "echo br-other > $S/conf.lan2; reload", 40, lanMoves, 80, "rm -f $S/cfg $S/br.mesh0 $S/lan; reload", 200, "rm -f $S/cfg; $S/../bin/wifi reload")}, 41, 131, 0},
		// lan was on br-other, by a name that is no bridge, with lan2 there. It
		// comes back, and nobody watches when lan2 gets link
		"E1": {diffCase{ports: 2, down: []int{1, 2}, state: cable, extra: true, events: ev(
			5, away, 60, back, 150, stop, 170, link2)}, 2, 25, 0},
		"E2": {diffCase{ports: 2, down: []int{1, 2}, state: cable, extra: true, events: ev(
			5, away, 50, "echo br-other > $S/conf.lan1; reload", 55, linkUp, 100, "echo br-lan > $S/conf.lan1; "+back, 130, linkDown, 200, stop, 220, link2)}, 2, 88, 45},
		"E3": {diffCase{ports: 2, down: []int{1, 2}, state: cable, extra: true, events: ev(
			5, away, 50, "echo br-other > $S/conf.lan1; reload", 55, linkUp, 100, "echo br-lan > $S/conf.lan1; "+back, 130, linkDown, 200, "echo stop > $S/action; kill -9 -$G", 220, link2)}, 2, 88, 45},
		"A1": {diffCase{ports: 2, down: []int{1, 2}, state: cable, extra: true, events: ev(
			5, away, 60, back, 62, link2, 250, linkUp)}, 2, 27, 0},
		"A4": {diffCase{ports: 2, down: []int{1, 2}, state: cable, extra: true, events: ev(
			5, away, 50, stop, 60, back, 62, link2, 70, ": > $S/go", 250, linkUp)}, 2, 55, 0},
		"A7": {diffCase{ports: 2, down: []int{1, 2}, state: cable, extra: true, events: ev(
			5, away, 50, "mv $S/../mesh.conf $S/../mesh.off; rm -f $S/cfg; $S/../bin/wifi reload", 60, back, 70, "mv $S/../mesh.off $S/../mesh.conf", 72, link2, 280, linkUp)}, 2, 66, 0},
		"E6": {diffCase{ports: 2, down: []int{1, 2}, wifi: "12 6", state: append([]string{"vlans.other"}, cable...), extra: true, events: ev(
			5, away, 50, stop, 60, back, 62, ": > $S/go", 90, linkUp)}, 2, 64, 0},
		// a port of br-lan stays one when only lan moves
		"lan moves alone": {diffCase{ports: 2, state: append([]string{"cable2"}, mesh...), extra: true, events: ev(
			60, "echo br-other > $S/conf.lan2; "+lanMoves)}, 2, 5, 0},
	}
}

// The bounds are what this script does, not what is wanted: The wireless uplink
// assumes the network lan on br-lan. In a sequence that moves lan elsewhere the
// cable and the station can be in one bridge for long. TestMeshDiffDirected
// prints what an older script does.
//
// Not parallel to the other tests: Nothing in a sequence sleeps, so it takes all
// the CPU it gets, and the others give up after a time on the clock.
func TestMeshDirected(t *testing.T) {
	for name, d := range directed() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := d.c.run(t, meshScript)
			t.Logf("PAIR %d s, offline %d s, misplaced %d s: %s", r.pair, r.offline, r.misplaced, name)
			if r.pair > d.pair || r.offline > d.offline || r.misplaced > d.misplaced {
				t.Errorf("want at most %d, %d and %d:\n%s%s", d.pair, d.offline, d.misplaced, r.trace, r.log)
			}
		})
	}
}
