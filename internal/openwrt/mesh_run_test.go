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

// meshAP runs the watcher (meshScript) against stand-ins for the AP's
// commands. The files in its state directory are the world around it:
//
//	gw      the gateway is up
//	icmp    ... and answers a ping
//	cable   the cable leads to the gateway's network
//	cable2  the same for the second cable, lan2 (there once net/lan2 is)
//	parent  a parent AP of that network is in range
//	noecho  the network swallows the probe: It never comes back in
//	vlans   br-lan filters VLANs
//	held    At the start: A killed watcher left lan1 in mesh.held
//	cfg     the wireless uplink is in the config
//	br.*    the bridge members, br.mesh0 while the station is up. "elsewhere"
//	        in it: The port is in another bridge
//	wifi    "A B": A Wi-Fi reload takes A s when it adds the uplink and B s
//	        when it removes it, one after the other. Not there: No time
//	noroute no default route
//	nomesh  the mesh does not lead to the gateway
//	noubus  netifd does not answer
//	full    uci cannot write
//	stuck   lan1 does not leave the bridge
//	readd   "reload": Each Wi-Fi reload puts the wired ports back into the
//	        bridge, as a network reload does. "up": At the moment the station
//	        comes up
//
// Time is counted, not waited for: A pass of the loop is a second, and so is
// each ARP request and each ping that nothing answers.
//
//	clock   one x per second
//	loops   one x per second with a cable and the uplink bridged to one network
//	pair    one x per second with a cable that has link and the uplink bridged
//	        and one x each time the watcher puts them there
//	out     one x per second with lan1 out of the bridge
//	asks    one x per start of the helper
type meshAP struct {
	t   *testing.T
	dir string
	cmd *exec.Cmd
	// the process that must live for the scripts to go on: this one
	parent int
}

// meshStandIns are the commands of the AP that mesh.sh runs. It must never
// reach the real ones of the machine that runs the tests.
var meshStandIns = []string{"ubus", "jsonfilter", "uci", "wifi", "brif", "ip", "iw", "logger", "ping", "sleep"}

// meshTools makes a directory with the only real commands the scripts and the
// stand-ins may use.
func meshTools(t *testing.T, dir string) string {
	t.Helper()
	d := filepath.Join(dir, "tools")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"cat", "chmod", "grep", "mkdir", "mv", "rm", "sort", "touch", "tr"} {
		p, err := exec.LookPath(c)
		if err == nil {
			err = os.Symlink(p, filepath.Join(d, c))
		}
		if err != nil {
			t.Skipf("no %s: %v", c, err)
		}
	}
	return d
}

// prelude goes in front of mesh.sh. PATH holds the stand-ins and meshTools and
// nothing else. The stand-ins are functions as well, as a busybox shell may
// prefer its own ip, ping, sleep and logger to those in PATH. G is the process
// group: start gives each script its own.
func (a *meshAP) prelude() string {
	pre := "PATH=" + a.dir + "/bin:" + a.dir + "/tools; S=" + a.dir + "/s; G=$$; export PATH S G\n"
	for _, c := range meshStandIns {
		pre += c + "() { " + a.dir + "/bin/" + c + " \"$@\"; }\n"
	}
	return pre
}

func startMeshAP(t *testing.T, state ...string) *meshAP {
	t.Helper()
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep")
	}
	a := &meshAP{t: t, dir: t.TempDir(), parent: os.Getpid()}
	meshTools(t, a.dir)
	for _, d := range []string{"bin", "s", "net/lan1", "net/mesh0"} {
		if err := os.MkdirAll(filepath.Join(a.dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	const linked = `[ -f $S/br.mesh0 ] && [ -f $S/parent ]`
	// up PORT: in the bridge, with link
	const up = `up() { [ -f $S/br.$1 ] && read c < $S/../net/$1/carrier && [ "$c" = 1 ]; }
`
	const loop = `{ { [ -f $S/cable ] && up lan1; } || { [ -f $S/cable2 ] && up lan2; }; } && ` + linked
	const pair = `[ -f $S/br.mesh0 ] && { up lan1 || up lan2; }`
	// setup: The seconds left and the result (1 = a station) of the Wi-Fi
	// reload that runs, and of the one after it
	const turn = `turn() {
read n s m t < $S/setup
[ $n = 0 ] && return
n=$((n - 1))
if [ $n = 0 ]; then $S/../bin/wifi done $s; echo "$m $t 0 0" > $S/setup
else echo "$n $s $m $t" > $S/setup; fi
}
`
	sec := up + turn + `sec() {
turn
` + loop + ` && echo x >> $S/loops
` + pair + ` && echo x >> $S/pair
[ -f $S/br.lan1 ] || echo x >> $S/out
echo x >> $S/clock
` + sleep + ` 0.002
}
`
	for name, body := range map[string]string{
		"ubus": `[ -f $S/noubus ] && exit 1; echo "{}"`,
		// netifd lists the configured members, in the bridge or not
		"jsonfilter": `[ -f $S/noubus ] && exit 0
case "$*" in
*bridge-members*) echo lan1; [ -d $S/../net/lan2 ] && echo lan2;;
*pending*) read n s < $S/setup; [ $n = 0 ] && echo false || echo true;;
*) if [ -f $S/wifi ]; then [ -f $S/br.mesh0 ]; else [ -f $S/cfg ]; fi && echo mesh0;;
esac
exit 0`,
		"uci": `[ -f $S/full ] && case "$*" in *delete*|*commit*) exit 1;; esac
case "$*" in
*get*) [ -f $S/cfg ] && echo wifi-iface;;
*delete*) rm -f $S/cfg;;
batch) cat > /dev/null; : > $S/cfg; echo x >> $S/joins;;
esac
exit 0`,
		"brif": `cd $S && for i in br.*; do [ -f $i ] && read w < $i; [ "$w" != elsewhere ] && echo ${i#br.}; done; exit 0`,
		"wifi": `back() {
[ -f $S/readd ] && read w < $S/readd && [ "$w" = $1 ] || return 0
for p in lan1 lan2; do [ -d $S/../net/$p ] && echo in > $S/br.$p; done
}
c=0; [ -f $S/cfg ] && c=1
[ "$1" = done ] || { echo x >> $S/reloads; back reload; }
if [ "$1" = done ]; then c=$2
elif [ -f $S/wifi ]; then
	read a b < $S/wifi; [ $c = 1 ] || a=$b
	read n s m t < $S/setup
	if [ $n = 0 ]; then echo "$a $c 0 0" > $S/setup; else echo "$n $s $a $c" > $S/setup; fi
	exit 0
fi
if [ $c = 1 ]; then echo in > $S/br.mesh0; back up; else rm -f $S/br.mesh0; fi`,
		"ip": up + `case "$*" in
"route show default") [ -f $S/noroute ] || echo "default via 192.0.2.1 dev br-lan";;
*"lan1 nomaster") [ -f $S/stuck ] && exit 1; rm -f $S/br.lan1;;
*nomaster|*down) rm -f $S/br.$3;;
"link set mesh0 up") echo in > $S/br.mesh0; ` + pair + ` && echo x >> $S/pair;;
*"master br-lan") echo in > $S/br.$3; ` + pair + ` && echo x >> $S/pair;;
esac
exit 0`,
		"iw":     linked + ` && echo "Connected to 02:00:00:00:00:01"`,
		"logger": `echo "$*" >> $S/log`,
		"ping": sec + `if [ -f $S/gw ] && [ -f $S/icmp ]; then
[ -f $S/cable ] && [ -f $S/br.lan1 ] && exit 0
` + linked + ` && [ ! -f $S/nomesh ] && exit 0
fi
f=0x0
[ -f $S/gw ] && ` + linked + ` && [ ! -f $S/nomesh ] && f=0x2
echo "192.0.2.1 0x1 $f 02:00:00:00:00:09 * br-lan" > $S/arp
sec
exit 1`,
		"helper": sec + `echo x >> $S/asks
to=
for p in "$@"; do case $p in
lan1) [ -f $S/cable ] && to=1;;
lan2) [ -f $S/cable2 ] && to=1;;
esac; done
[ -n "$to" ] && [ -f $S/gw ] && exit 0
sec
[ -n "$to" ] && [ ! -f $S/noecho ] && ` + linked + ` && exit 3
exit 1`,
		// A test binary that is killed, or that go test ends after its
		// timeout, runs no cleanup. The script then ends itself.
		// The loop does not count in n, as turn sets that.
		"sleep": `kill -0 $PARENT 2>/dev/null || kill -9 -$G
` + sec + `k=0; while [ $k -lt $1 ]; do sec; k=$((k + 1)); done`,
	} {
		a.write("bin/"+name, "#!/bin/sh\n"+body+"\n")
	}
	a.write("net/lan1/carrier", "1\n")
	a.write("net/mesh0/phy80211", "")
	a.write("s/arp", "")
	a.write("s/setup", "0 0 0 0\n")
	a.write("mesh.conf", "MESH_SSID=x\nMESH_PSK=x\nMESH_RADIO=radio1\nMESH_UOW="+a.dir+"/bin/helper\n")
	a.write("s/br.lan1", "in\n")
	for _, f := range state {
		a.write("s/"+f, "")
		if f == "held" {
			a.remove("br.lan1")
			if err := os.Mkdir(filepath.Join(a.dir, "run"), 0o700); err != nil {
				t.Fatal(err)
			}
			a.write("run/mesh.held", "lan1\n")
		}
	}
	script := strings.NewReplacer(
		"#!/bin/sh\n", a.prelude(),
		"ls /sys/class/net/br-lan/brif", "brif",
		"/proc/net/arp", a.dir+"/s/arp",
		"/etc/unifi-openwrt/mesh.conf", a.dir+"/mesh.conf",
		"/var/run/unifi-openwrt", a.dir+"/run",
		"/sys/class/net/$p/master", a.dir+"/s/br.$p",
		"/sys/class/net/br-lan/bridge/vlan_filtering", a.dir+"/s/vlans",
		"/sys/class/net", a.dir+"/net",
	).Replace(meshScript)
	a.write("mesh.sh", script)
	t.Cleanup(func() {
		// a stand-in that still runs may write there once more
		for range 100 {
			if os.RemoveAll(filepath.Join(a.dir, "s")) == nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
	a.start()
	return a
}

// start runs mesh.sh, as procd does, or with the word "release".
func (a *meshAP) start(args ...string) *exec.Cmd {
	a.t.Helper()
	cmd := exec.Command("sh", append([]string{filepath.Join(a.dir, "mesh.sh")}, args...)...)
	cmd.Env = append(os.Environ(), fmt.Sprintf("PARENT=%d", a.parent))
	// Its own process group, so that the stand-ins it has started end with it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		a.t.Fatal(err)
	}
	a.t.Cleanup(func() {
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		cmd.Wait()
		if !groupGone(cmd.Process.Pid) {
			a.t.Errorf("processes of group %d are still there", cmd.Process.Pid)
		}
	})
	if len(args) == 0 {
		a.cmd = cmd
	}
	return cmd
}

// run runs a script with the stand-ins and nothing else, next to the watcher or
// without one, and waits for it.
func (a *meshAP) run(script string) {
	a.t.Helper()
	a.write("run.sh", a.prelude()+script+"\n")
	cmd := exec.Command("sh", filepath.Join(a.dir, "run.sh"))
	cmd.Env = append(os.Environ(), fmt.Sprintf("PARENT=%d", a.parent))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Run(); err != nil {
		a.t.Fatal(err)
	}
}

// idle lets n seconds pass while no watcher runs.
func (a *meshAP) idle(n int) {
	a.t.Helper()
	a.run(fmt.Sprintf("n=0; while [ $n -lt %d ]; do sleep 1; n=$((n + 1)); done", n))
}

// reload is a network reload: The wired ports are in the bridge again.
func (a *meshAP) reload() {
	a.t.Helper()
	for _, p := range []string{"lan1", "lan2"} {
		if _, err := os.Stat(filepath.Join(a.dir, "net", p)); err == nil {
			a.write("s/br."+p, "in\n")
		}
	}
}

// groupGone waits up to 5 s for the last process of a group to end.
func groupGone(pgid int) bool {
	for range 1000 {
		if syscall.Kill(-pgid, 0) == syscall.ESRCH {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

func (a *meshAP) write(name, body string) {
	a.t.Helper()
	if err := os.WriteFile(filepath.Join(a.dir, name), []byte(body), 0o755); err != nil {
		a.t.Fatal(err)
	}
}

func (a *meshAP) remove(name string) { os.Remove(filepath.Join(a.dir, "s", name)) }

func (a *meshAP) has(name string) bool {
	_, err := os.Stat(filepath.Join(a.dir, "s", name))
	return err == nil
}

func (a *meshAP) read(name string) string {
	b, _ := os.ReadFile(filepath.Join(a.dir, "s", name))
	return string(b)
}

func (a *meshAP) count(name string) int { return strings.Count(a.read(name), "x") }

func (a *meshAP) until(what string, ok func() bool) {
	a.t.Helper()
	for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if ok() {
			return
		}
	}
	a.t.Fatalf("never happened: %s\n%s", what, a.read("log"))
}

// seconds waits until n seconds have been counted.
func (a *meshAP) seconds(n int) {
	a.t.Helper()
	end := a.count("clock") + n
	a.until("the loop turning", func() bool { return a.count("clock") >= end })
}

// never fails when the uplink and a cable with link were in the bridge
// together, whether they led to one network or not.
func (a *meshAP) never() {
	a.t.Helper()
	if n, m := a.count("pair"), a.count("loops"); n > 0 || m > 0 {
		a.t.Errorf("both bridged for %d s, a loop for %d s:\n%s", n, m, a.read("log"))
	}
}

func (a *meshAP) cableAlone() bool {
	return a.has("br.lan1") && !a.has("br.mesh0") && !a.has("cfg")
}

func (a *meshAP) uplinkAlone() bool {
	return !a.has("br.lan1") && a.has("br.mesh0") && a.has("cfg")
}

// link gives a cable link or takes it away.
func (a *meshAP) link(port string, up bool) {
	a.t.Helper()
	v := "0\n"
	if up {
		v = "1\n"
	}
	a.write("net/"+port+"/carrier.new", v)
	if err := os.Rename(filepath.Join(a.dir, "net", port, "carrier.new"), filepath.Join(a.dir, "net", port, "carrier")); err != nil {
		a.t.Fatal(err)
	}
}

// The scripts end when the process that runs the tests is gone without a
// cleanup.
func TestMeshHarnessEndsAlone(t *testing.T) {
	t.Parallel()
	parent := exec.Command("sleep", "60")
	if err := parent.Start(); err != nil {
		t.Skip(err)
	}
	a := startMeshAP(t, "gw", "icmp", "cable")
	a.parent = parent.Process.Pid
	cmd := a.start()
	a.seconds(5)
	parent.Process.Kill()
	parent.Wait()
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("mesh.sh runs on without the test")
	}
	if !groupGone(cmd.Process.Pid) {
		t.Error("a stand-in runs on without the test")
	}
}

// The sleep stand-in returns, after as many counted seconds as it was given.
func TestMeshHarnessSleep(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t)
	a.cmd.Process.Kill()
	a.cmd.Wait()
	for _, setup := range []string{"0 0 0 0\n", "2 1 2 0\n"} {
		a.write("s/setup", setup)
		from := a.count("clock")
		a.write("mesh.sh", a.prelude()+"sleep 4\n")
		cmd := a.start()
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("sleep 4 runs on after %d s", a.count("clock")-from)
		}
		if n := a.count("clock") - from; n != 4 {
			t.Errorf("sleep 4 counted %d s", n)
		}
	}
}

// No stand-in is the real command, in any shell at hand.
func TestMeshHarnessIsolated(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "cable")
	for _, sh := range [][]string{{"sh"}, {"dash"}, {"busybox", "ash"}} {
		if _, err := exec.LookPath(sh[0]); err != nil {
			continue
		}
		for _, c := range meshStandIns {
			// what the shell runs, and what it runs without the function
			out, err := exec.Command(sh[0], append(sh[1:], "-c", a.prelude()+"type "+c+"; unset -f "+c+"; echo; [ -x "+a.dir+"/bin/"+c+" ] && echo \"$PATH\"")...).CombinedOutput()
			kind, path, _ := strings.Cut(string(out), "\n\n")
			if err != nil || !strings.Contains(kind, "function") || strings.TrimSpace(path) != a.dir+"/bin:"+a.dir+"/tools" {
				t.Errorf("%v: %s is %q (%v)", sh, c, out, err)
			}
		}
	}
	for _, c := range meshStandIns {
		if _, err := os.Lstat(filepath.Join(a.dir, "tools", c)); err == nil {
			t.Errorf("the real %s is in PATH", c)
		}
	}
}

// The gateway goes down, the switch and the parent AP stay up: The cable and
// the wireless uplink lead to one network and must not both be in the bridge.
func TestMeshGatewayDownNoLoop(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "cable", "parent")
	a.seconds(40)
	if a.has("joins") {
		t.Fatalf("joined with a gateway that answers:\n%s", a.read("log"))
	}
	a.remove("gw")
	a.until("a try over the mesh", func() bool { return a.count("joins") == 1 })
	a.until("the cable back and the uplink gone", a.cableAlone)
	a.seconds(250) // 42 s to the first try, then 84, then 168
	if n := a.count("joins"); n < 2 || n > 3 {
		t.Errorf("%d tries: the wait must double", n)
	}
	a.write("s/gw", "")
	a.until("the cable alone again", a.cableAlone)
	a.never()
}

// The gateway comes back while the cable is held out of the bridge and the
// uplink has not associated: The cable has to go back in.
func TestMeshGatewayBackWhileHeld(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "cable")
	a.remove("gw")
	a.until("the cable held", a.uplinkAlone)
	a.write("s/gw", "")
	a.until("the cable back in the bridge", a.cableAlone)
	a.never()
}

// A cable to an empty VLAN: The uplink stays, the cable stays out.
func TestMeshCableElsewhere(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "parent")
	a.until("the uplink", a.uplinkAlone)
	a.seconds(300)
	if n := a.count("joins"); n != 1 || !a.uplinkAlone() {
		t.Errorf("%d joins, the uplink did not stay:\n%s", n, a.read("log"))
	}
	if n := strings.Count(a.read("log"), "The cable stays out of the bridge while the wireless uplink is up"); n != 1 {
		t.Errorf("%d log lines about the held cable:\n%s", n, a.read("log"))
	}
	a.never()
}

// A gateway that answers ARP but no ping is there.
func TestMeshGatewayARPOnly(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "cable", "parent")
	a.seconds(300)
	if a.has("joins") {
		t.Errorf("joined next to a cable that reaches the gateway:\n%s", a.read("log"))
	}
	if n := a.count("asks"); n < 5 || n > 12 {
		t.Errorf("the helper ran %d times in 300 s, want about one in 30 s", n)
	}
}

// On a cable whose gateway answers a ping the helper is not started at all.
func TestMeshCableNoHelperRuns(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "icmp", "cable", "parent")
	a.seconds(300)
	if n := a.count("asks"); n != 0 || a.has("joins") {
		t.Errorf("the helper ran %d times, joined: %t", n, a.has("joins"))
	}
}

// A cable gets link while the AP is meshing, and the switch port forwards
// only some seconds later (spanning tree), with the daemon's helper and
// without it.
func TestMeshCableForwardsLate(t *testing.T) {
	t.Parallel()
	for _, helper := range []bool{true, false} {
		for _, late := range []int{4, 12, 33} {
			t.Run(fmt.Sprintf("helper=%v/late=%d", helper, late), func(t *testing.T) {
				a := startMeshAP(t, "gw", "icmp", "parent")
				if !helper {
					a.write("mesh.conf", "MESH_SSID=x\nMESH_PSK=x\nMESH_RADIO=radio1\nMESH_UOW=\n")
				}
				a.link("lan1", false)
				a.until("the uplink", a.uplinkAlone)
				a.seconds(3)
				a.link("lan1", true)
				a.seconds(late)
				a.write("s/cable", "")
				from := a.count("clock")
				a.until("the cable alone", a.cableAlone)
				if n := a.count("clock") - from; n > 6 {
					t.Errorf("the cable took %d s to go back in", n)
				}
				a.never()
			})
		}
	}
}

// The watcher is stopped while it holds the cable out of the bridge: The
// cable has to go back in, and the uplink has to go, as nothing watches the
// two any more.
func TestMeshStoppedWhileHeld(t *testing.T) {
	t.Parallel()
	for _, parent := range []bool{false, true} {
		state := []string{"gw", "icmp", "cable", "noecho"}
		if parent {
			state = append(state, "parent")
		}
		a := startMeshAP(t, state...)
		a.remove("gw")
		a.until("the cable held", a.uplinkAlone)
		a.cmd.Process.Signal(syscall.SIGTERM)
		a.until("the cable back, its list and the uplink gone", func() bool { return a.cableAlone() && !a.heldFile() })
		a.never()
	}
}

// Stopped with no cable plugged in: The uplink stays, as the AP needs it.
func TestMeshStoppedWithoutCable(t *testing.T) {
	t.Parallel()
	a := startMeshAP(t, "gw", "parent")
	a.link("lan1", false)
	a.until("the uplink", a.uplinkAlone)
	a.cmd.Process.Signal(syscall.SIGTERM)
	a.until("the port back in", func() bool { return a.has("br.lan1") && !a.heldFile() })
	if !a.has("cfg") || !a.has("br.mesh0") {
		t.Errorf("the uplink is gone:\n%s", a.read("log"))
	}
}
