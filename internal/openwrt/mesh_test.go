// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"os/exec"
	"strings"
	"testing"
)

func TestMeshScript(t *testing.T) {
	c := exec.Command("sh", "-n")
	c.Stdin = strings.NewReader(meshScript)
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v %s", err, out)
	}
	// the order that prevents a loop: on cable, the link goes down first
	d := meshScript[strings.Index(meshScript, "drop() {"):]
	if down := strings.Index(d, `ip link set "$i" down`); down < 0 || down > strings.Index(d, "uci -q delete") {
		t.Fatal("drop must take the link down before cleaning up")
	}
	// a cable that is the uplink must reset the wait for an uplink that does
	// not associate
	if !strings.Contains(meshScript, "if wire; then\n\t\t\t\t\tlost=0 down=0 wait=60") ||
		!strings.Contains(meshScript, "if reach; then\n\t\t\t\tdead=0 wait=60") ||
		!strings.Contains(meshScript, "elif wire && [ $W != 2 ]; then\n\t\t\t\tdead=0 wait=60") {
		t.Fatal("a cable that reaches the gateway must reset down and wait")
	}
	// every join follows a hold, in the same condition
	for _, j := range strings.Split(meshScript, "join \"")[1:] {
		i := strings.Index(meshScript, "join \""+j)
		if h := strings.LastIndex(meshScript[:i], "if hold; then"); h < 0 || strings.Count(meshScript[h:i], "\n") > 2 {
			t.Fatalf("a join without a hold: %.60q", j)
		}
	}
	// a wireless uplink next to a cable with link needs the probe
	j := meshScript[strings.Index(meshScript, "if [ $dead -ge $gwait ]; then"):]
	if h, k := strings.Index(j, "elif hold; then"), strings.Index(j, "join "); h < 0 || k < 0 || h > k || !strings.Contains(j[:h], "if [ $W = 2 ]; then") {
		t.Fatal("joining next to a cable with link must hold the cable first, and needs the probe")
	}
	if strings.Contains(meshScript, "`") {
		t.Fatal("a backquote would end the Go string")
	}
	if meshSafe.MatchString("a'b") || meshSafe.MatchString("a\nb") {
		t.Fatal("quote/newline accepted")
	}
}
