// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"fmt"
	"regexp"
	"strings"
)

// meshScript is the AP-side mesh-uplink watcher (procd instance "mesh"). It
// keeps a 4-address (WDS) client to the site's mesh SSID up only while no
// wired bridge port has link: 20 s without cable -> join; cable back -> the
// wireless uplink goes down within a second, then is removed. So the AP is
// never uplinked by cable and Wi-Fi at once (no loop).
const meshScript = `#!/bin/sh
C=/etc/unifi-openwrt/mesh.conf
D=/etc/unifi-openwrt/mesh.disabled
STA=unifi_mesh
armed() { [ -s "$C" ] && [ ! -e "$D" ]; }
wired() {
	for p in $(ubus call network.device status | jsonfilter -e '@["br-lan"]["bridge-members"][*]'); do
		case "$p" in phy*|wlan*|mesh*) continue ;; esac
		# any Wi-Fi interface, whatever its name (e.g. wl0.1-ap0 on ath12k MLO builds)
		[ -e /sys/class/net/$p/phy80211 ] && continue
		[ "$(cat /sys/class/net/$p/carrier 2>/dev/null)" = 1 ] && return 0
	done
	return 1
}
meshing() { [ "$(uci -q get wireless.$STA)" = wifi-iface ]; }
linked() {
	for i in $(ubus call network.wireless status | jsonfilter -e "@.*.interfaces[@.section='$STA'].ifname"); do
		case "$(iw dev "$i" link 2>/dev/null)" in Connected*) return 0 ;; esac
	done
	return 1
}
drop() {
	for i in $(ubus call network.wireless status | jsonfilter -e "@.*.interfaces[@.section='$STA'].ifname"); do ip link set "$i" down; done
	uci -q delete wireless.$STA; uci commit wireless; wifi reload
	logger -t unifi-mesh "$1: wireless uplink removed"
}
join() {
	armed || return
	uci batch <<UCI
set wireless.$STA=wifi-iface
set wireless.$STA.device='$MESH_RADIO'
set wireless.$STA.mode='sta'
set wireless.$STA.network='lan'
set wireless.$STA.ssid='$MESH_SSID'
set wireless.$STA.encryption='psk2+ccmp'
set wireless.$STA.key='$MESH_PSK'
set wireless.$STA.wds='1'
UCI
	# Mesh Parent (mesh.serial1/2): accept only the chosen parents' BSSIDs
	for a in $MESH_ACCEPT; do uci add_list wireless.$STA.bssid_whitelist="$a"; done
	uci commit wireless; wifi reload
	logger -t unifi-mesh "no wired uplink for 20 s: joining the mesh as a wireless uplink"
}
lost=0
down=0
wait=60
while :; do
	# Cable loop prevention is independent of the controller's policy.
	# Disarming stops new joins. Never tear down a working uplink just
	# because the controller disabled mesh or the config is unavailable.
	if wired; then
		lost=0 down=0 wait=60
		meshing && drop "wired uplink back"
	elif ! armed; then
		lost=0 down=0 wait=60
	else
		MESH_ACCEPT=
		. "$C"   # MESH_SSID MESH_PSK MESH_RADIO MESH_ACCEPT (written by the daemon; re-read each loop)
		lost=$((lost + 1))
		[ $lost -ge 20 ] && ! meshing && join
		# The uplink is configured but does not associate. Seen on mwl8k after a
		# boot with the uplink already in the config: the radio's first setup has
		# the AP waiting for the uplink, the uplink's scans return nothing, and
		# setting the radio up again does not help. Removing the uplink lets the
		# AP start alone; the join above then adds it back to a running radio.
		# With no parent in range this would restart the radio, and its AP,
		# every 80 s for as long as it lasts. So each failed try doubles the
		# wait, up to 10 minutes; an uplink that associates, a cable or
		# meshing switched off start it at 60 s again.
		if meshing && ! linked; then
			down=$((down + 1))
			if [ $down -ge $wait ] && armed; then
				drop "not associated for $wait s"
				down=0
				lost=0
				wait=$((wait * 2))
				[ $wait -gt 600 ] && wait=600
			fi
		else
			down=0
			meshing && wait=60
		fi
	fi
	sleep 1
done
`

var meshSafe = regexp.MustCompile(`^[A-Za-z0-9._@+=:,/~!#%^*()\[\]{}-]{1,63}$`)

// MeshAccept turns the controller's Mesh Parent choice (mesh.serial1/2: the
// parent devices' MACs, any notation) into wpa_supplicant bssid_accept
// entries. A UniFi device's BSSIDs share bytes 2-5 of its MAC (a device
// 40:11:22:33:44:01 -> 5a:11:22:33:44:03/04), so each parent becomes
// "00:11:22:33:44:00/00:ff:ff:ff:ff:00". No parent = any (Auto).
func MeshAccept(serials ...string) []string {
	var out []string
	for _, s := range serials {
		h := strings.ToLower(strings.NewReplacer(":", "", "-", "", ".", "").Replace(strings.TrimSpace(s)))
		if len(h) != 12 || strings.Trim(h, "0123456789abcdef") != "" {
			continue
		}
		out = append(out, fmt.Sprintf("00:%s:%s:%s:%s:00/00:ff:ff:ff:ff:00", h[2:4], h[4:6], h[6:8], h[8:10]))
	}
	return out
}

// Install by rename. A running watcher keeps reading its old inode, and a
// watcher from before the marker knows only mesh.conf: It would still join
// with mesh disabled. So when the script changed, the running watcher is
// stopped and procd starts the new file (respawn in the init script). Never
// unlink mesh.conf to disarm: Older watchers take a missing config as an
// instruction to drop.
const publishMeshWatcher = `
cat > /etc/unifi-openwrt/mesh.sh.new <<'SCRIPT'
` + meshScript + `SCRIPT
chmod 755 /etc/unifi-openwrt/mesh.sh.new
restarted=
if cmp -s /etc/unifi-openwrt/mesh.sh.new /etc/unifi-openwrt/mesh.sh; then
	rm -f /etc/unifi-openwrt/mesh.sh.new
else
	mv /etc/unifi-openwrt/mesh.sh.new /etc/unifi-openwrt/mesh.sh
	pid=$(ubus call service list '{"name":"unifi-openwrt"}' 2>/dev/null | jsonfilter -e '@[*].instances.mesh.pid' 2>/dev/null) || pid=
	if [ -n "$pid" ]; then kill "$pid" 2>/dev/null && restarted=1 || true; fi
fi
`

// removeMesh is for the AP's own switch (mesh_uplink off). With it off
// the init script starts no watcher, so a saved uplink would stay beside a
// cable with nothing to drop it. Take the uplink out, with the config (it
// holds the passphrase) and the marker.
const removeMesh = `rm -f /etc/unifi-openwrt/mesh.conf /etc/unifi-openwrt/mesh.disabled
[ "$(uci -q get wireless.unifi_mesh)" = wifi-iface ] && { uci delete wireless.unifi_mesh; uci commit wireless; wifi reload; }; true`

// RemoveMesh removes the wireless uplink and its config. Only for
// mesh_uplink off: Controller policy goes through SyncMesh, which never
// touches a working uplink.
func (cl *Client) RemoveMesh() error {
	_, err := cl.Run(removeMesh)
	return err
}

const disarmMesh = `set -e
[ -f /etc/unifi-openwrt/mesh.sh ] || exit 0
umask 077
[ -e /etc/unifi-openwrt/mesh.disabled ] || touch /etc/unifi-openwrt/mesh.disabled
` + publishMeshWatcher

// armMesh reads the new mesh.conf on stdin.
const armMesh = `set -e
mkdir -p /etc/unifi-openwrt
umask 077
cat > /etc/unifi-openwrt/mesh.conf.new
mv /etc/unifi-openwrt/mesh.conf.new /etc/unifi-openwrt/mesh.conf
rm -f /etc/unifi-openwrt/mesh.disabled
` + publishMeshWatcher + `
# procd starts the "mesh" instance only if mesh.sh exists at service start:
# on the first sync, reload so it starts (unchanged instances keep running)
if [ -z "$restarted" ] && [ "$(ubus call service list '{"name":"unifi-openwrt"}' | jsonfilter -e '@[*].instances.mesh.running')" != true ]; then
	/etc/init.d/unifi-openwrt reload
fi
echo ok`

// syncMeshScript is what SyncMesh runs. Neither script may change the
// station, commit wireless or reload Wi-Fi.
func syncMeshScript(enabled bool) string {
	if enabled {
		return armMesh
	}
	return disarmMesh
}

// SyncMesh arms or disarms future joins only. It must never change the
// station, commit wireless or reload Wi-Fi outside Apply's rollback. The PSK
// is a secret: it travels on stdin and is stored root-only. accept: the
// Mesh Parent BSSID masks (MeshAccept); empty = any parent.
func (cl *Client) SyncMesh(enabled bool, ssid, psk, radio string, accept []string) error {
	if !enabled {
		_, err := cl.Run(syncMeshScript(false))
		return err
	}
	for _, v := range []string{ssid, psk} {
		if !meshSafe.MatchString(v) {
			return fmt.Errorf("mesh ssid/psk with characters this AP will not put in a config")
		}
	}
	if !sectionOK.MatchString(radio) {
		return fmt.Errorf("bad radio %q", radio)
	}
	conf := fmt.Sprintf("MESH_SSID='%s'\nMESH_PSK='%s'\nMESH_RADIO='%s'\nMESH_ACCEPT='%s'\n", ssid, psk, radio, strings.Join(accept, " "))
	out, err := cl.RunStdin("sh -c "+shQuote(syncMeshScript(true)), []byte(conf))
	if err != nil {
		return fmt.Errorf("mesh: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
