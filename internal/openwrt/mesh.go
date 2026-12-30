// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"fmt"
	"regexp"
	"strings"
)

// meshScript is the AP-side mesh-uplink watcher (procd instance "mesh"). It
// keeps a 4-address (WDS) client to the site's mesh SSID up only while no
// cable is the uplink. The one rule above all others: It never puts a cable
// with link and the wireless uplink into the bridge together, as that is a
// loop when both lead to one network. What others do (a network reload) it
// undoes on its next pass, see docs/internals.md for the times. While the
// uplink is configured, every wired port is held (out of br-lan), with link or
// without. Only ports still configured on br-lan go back in when the uplink
// is gone.
//
// A cable is the uplink when the gateway answers through it, not when it has
// link: a client plugged into the AP, or a cable to a switch that has lost
// its own uplink, has link too. Measured on a Linksys E4200 v2 whose switch
// port was moved to an empty VLAN: with link alone as the rule it stayed off
// the network for as long as that lasted. So:
//   - No cable has link for 20 s: The ports are held and the uplink is added.
//   - on a cable: A gateway that answers neither a ping nor ARP in 6 looks
//     (about 42 s) brings the wireless uplink, with the ports held.
//   - meshing, and a cable has link: The daemon's own binary sends an ARP
//     request for the gateway out of the held cable ("uow wire-probe",
//     cmd/uow/wireprobe_linux.go), on each of the first 40 passes and every
//     10 s after that. An answer: The cable is the uplink. The request itself
//     coming back in through the wireless uplink: Both lead to one network.
//     Either way the uplink goes, and then the cable goes back in.
//   - nothing comes back: The cable stays held. That can be wrong (the
//     network may swallow the request), and then costs the devices behind the
//     cable their network, but it is never a loop.
//   - nobody can ask (the daemon runs elsewhere, the probe fails, or br-lan
//     filters VLANs, see vlans below): A cable with link removes the wireless
//     uplink, and none is added next to it. An AP on a cable that leads
//     nowhere then stays off the network.
//
// A step that fails never adds a second path: A port that does not leave the
// bridge means no wireless uplink, and one that does not go back in stays in
// mesh.held and is tried again every second. It can leave none: When the uplink
// cannot be removed from the config, the station is down after a stop next to a
// cable, and for up to two minutes after a network reload at the wrong moment.
// On a bridge that filters VLANs it is also down after a cable was plugged in
// and pulled again, until the config can be written, a Wi-Fi reload sets it up
// or a cable has link.
//
// The ports go back in only when the Wi-Fi has settled: No radio is being set
// up, the status names no wireless uplink, and none is associated. Setting up
// takes seconds, and a station from a join that was just undone comes up at the
// end of it.
//
// An AP that never had a default gateway cannot ask: A cable with link is then
// the uplink, as it always was.
//
// The controller's policy (mesh.disabled) decides only whether a new uplink may
// be added. It never removes one: An uplink without a cable stays, associated or
// not. What a cable with link does to an uplink is the same with either policy.
const meshScript = `#!/bin/sh
C=/etc/unifi-openwrt/mesh.conf
D=/etc/unifi-openwrt/mesh.disabled
STA=unifi_mesh
# The held ports are named in the runtime directory, which only root can
# write: The watcher can put the ports it names back into the bridge.
R=/var/run/unifi-openwrt
H=$R/mesh.held
mkdir -p $R && chmod 700 $R
# armed: New joins are allowed. The controller's policy is the file D.
armed() { [ -s "$C" ] && [ ! -e "$D" ]; }
# bridge: The ports of br-lan, those of the config (held or not) and those that
# are in it now. The second list does not need netifd to answer.
bridge() {
	ubus call network.device status | jsonfilter -e '@["br-lan"]["bridge-members"][*]'
	ls /sys/class/net/br-lan/brif 2>/dev/null
}
# cables NAME...: The wired ones of these ports, each once
cables() {
	o=
	for p in $*; do
		case "$p" in phy*|wlan*|mesh*) continue ;; esac
		# the fast roaming relay's own port: always has link, and leads nowhere
		case "$p" in uowft*|uowfp*) continue ;; esac
		case " $o " in *" $p "*) continue ;; esac
		# any Wi-Fi interface, whatever its name (e.g. wl0.1-ap0 on ath12k MLO builds)
		[ -e /sys/class/net/$p/phy80211 ] && continue
		[ -e /sys/class/net/$p ] || continue
		o="$o $p"
		echo "$p"
	done
}
# ports: The wired bridge ports with link, in the bridge or held
ports() {
	for p in $(cables $(bridge) $held); do
		[ "$(cat /sys/class/net/$p/carrier 2>/dev/null)" = 1 ] && echo "$p"
	done
}
wired() { [ -n "$(ports)" ]; }
meshing() { [ "$(uci -q get wireless.$STA)" = wifi-iface ]; }
gw() { ip route show default 2>/dev/null | while read a b c d; do [ "$b" = via ] && { echo "$c"; break; }; done; }
# route: The variable g is the default gateway. While meshing the last one counts too: The
# join may have taken the lease and the route with it for a moment.
lastg=
route() {
	g=$(gw)
	if [ -n "$g" ]; then lastg=$g; elif meshing; then g=$lastg; fi
	[ -n "$g" ]
}
# the gateway answers within a second (no default gateway: nothing to ask, yes)
reach() { route || return 0; ping -c 1 -W 1 "$g" >/dev/null 2>&1; }
# known: After a ping without an answer, has the gateway answered the kernel's
# ARP request? For a gateway that filters pings. The entry of one that is gone
# is invalid some 10 s later, as the pings keep asking.
known() {
	while read a t f m; do
		[ "$a" = "$g" ] && [ "$f" = 0x2 ] && return 0
	done < /proc/net/arp
	return 1
}
helper() { [ -n "$MESH_UOW" ] && [ -x "$MESH_UOW" ]; }
# A port that leaves a bridge with VLAN filtering loses its VLANs, and gets
# only VLAN 1 when it goes back in. Nothing is held on such a bridge: A cable
# with link removes the wireless uplink there.
vlans() { [ "$(cat /sys/class/net/br-lan/bridge/vlan_filtering 2>/dev/null)" = 1 ]; }
# wire: Is a cable the uplink? An ARP request for the gateway goes out of the
# cables only, and a second is given to the answer. The wireless uplink is not
# touched. Yes when the gateway answers (W=0), and when the request itself
# comes back in (W=3): The cable and the wireless uplink then lead to one
# network, whether the gateway is there or not. Yes as well when nobody can
# ask (W=2): The two may lead to one network, and then the cable is the one to
# keep. Only "asked, and nothing came back" (W=1) is a no. A probe that fails
# counts as that twice, as a cable next to an uplink is held meanwhile. The
# third failure in a row is a W=2.
bad=0
wire() {
	W=0
	route || return 0
	W=1
	l=$(ports)
	[ -n "$l" ] || return 1
	W=2
	[ -n "$MESH_UOW" ] && ! vlans || return 0
	r=2 # the helper is not there (an upgrade replaces it)
	# It ends itself after 2 s. Not every busybox has a timeout command.
	if helper; then
		"$MESH_UOW" wire-probe "$g" 1 $l >/dev/null 2>&1
		r=$?
	fi
	case $r in
	0|1|3) W=$r bad=0 ;;
	*) bad=$((bad + 1)); [ $bad -ge 3 ] || W=1 ;;
	esac
	[ $W != 1 ]
}
why() {
	case $W in
	2) echo "a cable has link and may lead to the network of the wireless uplink, and nothing can tell (the daemon is not on this AP, its probe failed, or the bridge filters VLANs)" ;;
	3) echo "the cable and the wireless uplink lead to one network" ;;
	*) echo "wired uplink back" ;;
	esac
}
# foreign NAME: It is a bridge, and not br-lan. No for a name that is empty.
foreign() { [ "$1" != br-lan ] && [ -e "/sys/class/net/$1/bridge" ]; }
# master PORT: The bridge it is in, empty when that cannot be read
master() {
	m=$(readlink /sys/class/net/$1/master 2>/dev/null)
	echo "${m##*/}"
}
# apart PORT: It is in another bridge than br-lan (moved in the config), and the
# wireless uplink is not in that one. last names the station (see drop). netifd is
# asked only while that is not known.
apart() {
	foreign "$(master $1)" || return 1
	[ -n "$last" ] || last=$(echo $(stas))
	for i in $last; do
		[ "$(master $i)" = "$(master $1)" ] && return 1
	done
	return 0
}
# hold: Every wired port leaves the bridge, with link or without, so that a
# cable plugged in later is out already. Run on every pass, as a network
# reload puts them back. Fails with 1 when a port did not leave, and with 2
# when the bridge's ports are not known. A port that is apart is left where
# it is. It stays in the list, as it may come back.
held=
stuck=0
hold() {
	vlans && return 0
	b=$(bridge)
	[ -n "$b" ] || return 2
	for p in $(cables $b $held); do
		case " $held " in *" $p "*) ;; *) held="${held:+$held }$p"; echo "$held" > $H ;; esac
		[ -e /sys/class/net/$p/master ] || continue
		apart $p && continue
		ip link set "$p" nomaster 2>/dev/null || return 1
	done
}
# configured: A held port is out of the kernel bridge either way. Ask
# netifd which ports still belong to br-lan. With no members in the
# reply, check the bridge in UCI before forgetting the last cable.
configured() {
	s=$(ubus call network.device status '{"name":"br-lan"}') || return 1
	m=$(printf '%s\n' "$s" | jsonfilter -e '@["bridge-members"][*]') || m=
	if [ -n "$m" ]; then
		printf '%s\n' "$m"
		return
	fi
	i=0
	while :; do
		d="network.@device[$i]"
		[ "$(uci -q get "$d")" = device ] || return 1
		i=$((i + 1))
		[ "$(uci -q get "$d.name")" = br-lan ] || continue
		# An empty bridge has no ports option.
		m=$(uci -q get "$d.ports") || m=
		[ "$(uci -q get "$d.type")" = bridge ] || return 1
		printf '%s\n' "$m" | tr ' ' '\n'
		return
	done
}
# release: Put back only ports still configured on br-lan. Keep the list
# for another try if netifd did not answer.
release() {
	[ -z "$held" ] || b=$(configured) || return 1
	l=
	for p in $held; do
		printf '%s\n' "$b" | grep -Fxq -e "$p" || continue
		[ -e /sys/class/net/$p/master ] && continue
		ip link set "$p" master br-lan 2>/dev/null && continue
		[ -e /sys/class/net/$p ] && l="${l:+$l }$p"
	done
	held=$l
	if [ -n "$held" ]; then
		echo "$held" > $H
		[ $stuck = 0 ] && logger -t unifi-mesh "$held could not be put back into the bridge, trying again every second"
		stuck=1
		return 1
	fi
	stuck=0
	rm -f $H
}
# inside PORT...: One of these ports is in br-lan (another bridge is no loop)
inside() {
	b=" $(echo $(ls /sys/class/net/br-lan/brif 2>/dev/null)) "
	for p in $*; do
		case "$b" in *" $p "*) return 0 ;; esac
	done
	return 1
}
stas() { ubus call network.wireless status | jsonfilter -e "@.*.interfaces[@.section='$STA'].ifname"; }
# strays: Wi-Fi ports of the bridge that the status does not name
strays() {
	k=" $(echo $(ubus call network.wireless status | jsonfilter -e '@.*.interfaces[*].ifname')) "
	for i in $(ls /sys/class/net/br-lan/brif 2>/dev/null); do
		[ -e /sys/class/net/$i/phy80211 ] || continue
		case "$k" in *" $i "*) ;; *) echo "$i" ;; esac
	done
}
# joined: The interfaces of the wireless uplink that are associated. Strays are
# asked too, as the status may stop naming an interface before it is down.
joined() {
	for i in $(stas) $(strays); do
		case "$(iw dev "$i" link 2>/dev/null)" in Connected*) echo "$i" ;; esac
	done
}
linked() { [ -n "$(joined)" ]; }
# pending: The uplink's radio (any radio, if that is not known) is being set up
radio=
pending() {
	e='@.*.pending'
	[ -n "$radio" ] && e="@['$radio'].pending"
	case "$(ubus call network.wireless status | jsonfilter -e "$e")" in *true*) return 0 ;; esac
	return 1
}
# gone: The wireless uplink, out of the config already, is not up and will not
# come up. No status is no answer.
gone() {
	[ -n "$(ubus call network.wireless status)" ] || return 1
	! pending && [ -z "$(stas)" ] && ! linked
}
# settled: Gone, twice in a row, a second apart. Asked once per second while
# ports are held without an uplink in the config.
quiet=0
waited=0
settled() {
	waited=$((waited + 1))
	if gone; then quiet=$((quiet + 1)); else quiet=0; fi
	if [ $quiet -ge 2 ]; then
		quiet=0 waited=0 last= radio=
		return 0
	fi
	[ $waited = 30 ] && logger -t unifi-mesh "the wireless uplink is not down yet: The wired ports stay out of the bridge until it is"
	# the reload may have been lost
	[ $((waited % 30)) = 0 ] && ! pending && wifi reload
	return 1
}
# drop WHY: The wireless uplink goes. Fails when it does not leave the config
# (a full flash). last is its last interface, for a status that says nothing.
# With no cable with link in the bridge it is the one path, so it goes on. Not
# when the watcher ends: Nothing would hold a port that a reload puts back.
last=
nodrop=0
ending=0
drop() {
	d=$(echo $(stas) $last $(joined) | tr " " "\n" | sort -u)
	for i in $d; do ip link set "$i" down; done
	if uci -q delete wireless.$STA && uci commit wireless; then
		nodrop=0
		wifi reload
		logger -t unifi-mesh "$1: wireless uplink removed"
		return 0
	fi
	uci -q revert wireless.$STA
	[ $ending = 0 ] && [ -n "$held" ] && ! inside $(ports) && for i in $d; do ip link set "$i" up; done
	[ $nodrop = 0 ] && logger -t unifi-mesh "$1, but the wireless uplink could not be removed from the config (is the flash full?), trying again every minute"
	nodrop=1
	return 1
}
# leave WHY: drop, and not again for a minute when that fails. The ports go back
# in when the uplink is gone (see settled).
hush=0
leave() {
	[ $hush = 0 ] || return 1
	drop "$1" && return 0
	hush=60
	return 1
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
	logger -t unifi-mesh "$1: joining the mesh as a wireless uplink"
}
# finish N: Nothing will hold a cable any more. An uplink next to a cable with
# link goes first, and the ports go back in once it is gone. If that takes
# longer than N s they stay out, and in the list. An uplink without such a
# cable stays, as the AP needs it.
finish() {
	ending=1
	wired && meshing && drop "stopped next to a cable"
	[ -n "$held" ] || return 0
	if meshing; then
		wired && return 1
	else
		n=0
		until settled; do
			# a new watcher goes on from the list
			alive && return 0
			hold
			[ $n -ge $1 ] && return 1
			n=$((n + 1))
			sleep 1
		done
	fi
	release || { sleep 1; release; }
}
# alive: Another watcher runs
alive() {
	w=
	read w 2>/dev/null < $R/mesh.pid
	[ -n "$w" ] && [ "$w" != $$ ] && grep -q mesh.sh /proc/$w/cmdline 2>/dev/null
}
MESH_UOW=
[ -s "$C" ] && . "$C"
# "mesh.sh release" (the init script when the service has stopped, the daemon
# when meshing is off): Puts back what a watcher that was killed, or that could
# not wait, has left out of the bridge.
if [ "$1" = release ]; then
	n=0
	while alive; do
		[ $n -ge 20 ] && exit 0
		n=$((n + 1))
		sleep 1
	done
	[ -s $H ] && held=$(echo $(cat $H)) && finish 60
	exit 0
fi
echo $$ > $R/mesh.pid
# What a watcher that was killed left out of the bridge. It stays out for now:
# A wireless uplink may still be there. The loop below decides.
[ -s $H ] && held=$(echo $(cat $H))
# Stopped (service stop, meshing switched off in the config, a new mesh.sh).
# procd waits 15 s before it kills.
trap 'finish 9; exit 0' TERM INT
# A watcher that could not remove the uplink has left the station down. With
# the ports out it may go on at once.
if [ -n "$held" ] && meshing && hold && ! inside $(ports); then
	for i in $(stas); do ip link set "$i" up; done
fi
lost=0
down=0
wait=60
dead=0   # looks, on a cable, at a gateway that did not answer
gwait=6  # looks without an answer before the wireless uplink is tried (about 7 s each)
told=0
said=0   # the log has said that the cable stays out
tick=0   # passes since the last look (on a cable) or question (meshing next to a cable)
seen=    # the cables with link at the last pass
fresh=0  # passes left of the close watch on a cable that has just got link
mute=0   # s without an answer of the gateway through the wireless uplink, next to a cable
# the mesh is no way around a silent gateway here: Try less often
backoff() { gwait=$((gwait * 2)); [ $gwait -gt 120 ] && gwait=120; }
# nojoin: The ports could not be held
nojoin() {
	release
	[ $told = 0 ] && logger -t unifi-mesh "a wired port could not be taken out of the bridge, so no wireless uplink is added"
	told=1
}
while :; do
	[ $hush -gt 0 ] && hush=$((hush - 1))
	if meshing; then
		i=$(stas)
		[ -n "$i" ] && last=$(echo $i)
		radio=$(uci -q get wireless.$STA.device)
		hold
		[ $? = 1 ] && leave "a wired port could not be taken out of the bridge"
		# An uplink that could not be removed comes up again with each Wi-Fi
		# reload. This does not wait for the next try to remove it.
		[ $nodrop = 1 ] && inside $(ports) && for i in $last; do ip link set "$i" down; done
	elif [ -n "$held" ]; then
		if ! settled; then
			hold
			sleep 1
			continue
		fi
		release
	fi
	# no config (-mesh-uplink off): no wireless uplink. Meshing off in the
	# UniFi keeps the config and only disarms (see armed).
	if [ ! -s "$C" ]; then
		lost=0 down=0 wait=60 dead=0 gwait=6
		meshing && leave "meshing off"
		[ -n "$held" ] || [ $nodrop = 1 ] || sleep 4
		sleep 1
		continue
	fi
	MESH_ACCEPT=
	MESH_UOW=
	. "$C"   # MESH_SSID MESH_PSK MESH_RADIO MESH_ACCEPT MESH_UOW (written by the daemon; re-read each loop)
	now=$(ports)
	for p in $now; do
		case " $seen " in *" $p "*) ;; *) fresh=40 said=0 ;; esac
	done
	seen=$(echo $now)
	if [ -n "$now" ] && ! meshing; then
		# on a cable: look at the gateway every 5 s
		lost=0 down=0
		tick=$((tick + 1))
		if ! armed; then
			# nothing to add, so no look and no port held for it
			dead=0 wait=60 gwait=6 tick=0
		elif [ $tick -ge 5 ]; then
			tick=0
			# A ping can only leave by the cable here, and it is cheap. The
			# daemon's binary is started when there is no answer. A gateway
			# that answers only that is asked every 30 s.
			if reach; then
				dead=0 wait=60 gwait=6 told=0
			elif wire && [ $W != 2 ]; then
				dead=0 wait=60 gwait=6 told=0 tick=-25
			else
				dead=$((dead + 1))
			fi
			if [ $dead -ge $gwait ]; then
				dead=0
				if [ $W = 2 ]; then
					[ $told = 0 ] && logger -t unifi-mesh "a cable has link and the gateway does not answer, but no wireless uplink is added, as nothing can tell whether both lead to one network (the daemon is not on this AP, its probe failed, or the bridge filters VLANs)"
					told=1
				# The cable may lead to the same network as the mesh (gateway
				# down, switch up).
				elif hold; then
					# A look: 5 passes, 1 s for the ping, 1 s for the ARP answer
					join "a cable has link but the gateway has not answered $gwait times in a row (about $((gwait * 7)) s)"
					fresh=40 said=0 mute=0
				else
					nojoin
				fi
			fi
		fi
	else
		asked=0
		if [ -n "$now" ]; then
			# meshing, and a held cable has link: Is the cable the uplink?
			tick=$((tick + 1))
			if [ $fresh -gt 0 ] || [ $tick -ge 10 ]; then
				# A switch port may forward only some seconds after it has link
				# (spanning tree: up to 30 s). So a new cable is asked on each
				# of 40 passes (2 s each while nothing answers).
				[ $fresh -gt 0 ] && fresh=$((fresh - 1))
				tick=0
				if wire; then
					lost=0 down=0 wait=60 dead=0
					leave "$(why)" && [ $W != 0 ] && backoff
					sleep 1
					continue
				fi
				asked=1
			fi
		else
			tick=0 dead=0 fresh=0 mute=0
			lost=$((lost + 1))
			# Disarmed, an uplink stays until a cable comes back, also one that
			# is not associated: Nothing would add it again. (down is counted up below.)
			armed || lost=0 down=-1 wait=60
			if [ $lost -ge 20 ] && ! meshing; then
				lost=0
				if hold; then join "no wired uplink for 20 s"; else nojoin; fi
			fi
		fi
		# The uplink is configured but does not associate. Seen on mwl8k after a
		# boot with the uplink already in the config: the radio's first setup has
		# the AP waiting for the uplink, the uplink's scans return nothing, and
		# setting the radio up again does not help. Removing the uplink lets the
		# AP start alone; the join above then adds it back to a running radio.
		# With no parent in range this would restart the radio, and its AP,
		# every 80 s for as long as it lasts. So each failed try doubles the
		# wait, up to 10 minutes; an uplink that associates, a cable that is
		# the uplink or meshing switched off start it at 60 s again.
		# With a cable that has link the wait stays at 60 s, as the cable is
		# out of the bridge for that long. There the time between two tries
		# doubles.
		if meshing && ! linked; then
			down=$((down + 1 + asked))
			limit=$wait
			[ -n "$now" ] && limit=60
			if [ $down -ge $limit ]; then
				leave "not associated for $down s"
				down=0 lost=0
				if [ -n "$now" ]; then
					backoff
					dead=0 tick=0
				else
					wait=$((wait * 2))
					[ $wait -gt 600 ] && wait=600
				fi
			fi
		else
			down=0
			if meshing; then
				wait=60
				if [ $asked = 1 ]; then
					if [ $said = 0 ] && [ $bad = 0 ]; then
						said=1
						logger -t unifi-mesh "the gateway does not answer through the cable: The cable stays out of the bridge while the wireless uplink is up"
					fi
					# The cables are held, so a ping can only leave by the
					# wireless uplink. An uplink that does not lead to the
					# gateway either is no better than the cable.
					hold
					[ $? = 1 ] && leave "a wired port could not be taken out of the bridge"
					if reach || known; then
						mute=0
						# it lasts: The next silent gateway is a new one
						[ $fresh = 0 ] && gwait=6
					else
						mute=$((mute + 2))
					fi
				fi
				if [ -n "$now" ]; then
					mute=$((mute + 1))
				else
					gwait=6
				fi
				if [ $mute -ge 60 ]; then
					leave "the gateway does not answer through the wireless uplink either" && backoff
					mute=0 dead=0 tick=0
				fi
			fi
		fi
	fi
	sleep 1
done
`

// meshRelease puts back what a watcher that no longer runs has left out of
// the bridge. A running one does that itself, and "mesh.sh release" leaves it
// alone. An older mesh.sh does not know the word and would start to watch.
const meshRelease = `[ -s /var/run/unifi-openwrt/mesh.held ] && grep -q '= release ]' /etc/unifi-openwrt/mesh.sh 2>/dev/null && { /etc/unifi-openwrt/mesh.sh release </dev/null >/dev/null 2>&1 & }`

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

// Install by rename. A running watcher keeps reading its old inode (after an
// upgrade procd has started it before this sync), and a watcher from before the
// marker knows only mesh.conf: It would still join with mesh disabled. So when
// the script changed, the running watcher is ended and procd starts the new
// file 1 s later (respawn in the init script). Never unlink mesh.conf to
// disarm: A watcher takes a missing config as an instruction to drop.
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
	case "$pid" in ''|*[!0-9]*) ;; *) kill "$pid" 2>/dev/null && restarted=1 || true ;; esac
fi
`

// removeMesh is for the AP's own switch (mesh_uplink off). With it off
// the init script starts no watcher, so a saved uplink would stay beside a
// cable with nothing to drop it. Take the uplink out, with the config (it
// holds the passphrase) and the marker, and put back the ports that a watcher
// has left out of the bridge.
const removeMesh = `rm -f /etc/unifi-openwrt/mesh.conf /etc/unifi-openwrt/mesh.disabled
[ "$(uci -q get wireless.unifi_mesh)" = wifi-iface ] && { uci delete wireless.unifi_mesh; uci commit wireless; wifi reload; }
` + meshRelease + `
true`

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
// Mesh Parent BSSID masks (MeshAccept); empty = any parent. helper: the
// daemon's binary on the AP, for the watcher's "uow wire-probe"; empty when
// the daemon runs elsewhere.
func (cl *Client) SyncMesh(enabled bool, ssid, psk, radio string, accept []string, helper string) error {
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
	if !meshSafe.MatchString(helper) {
		helper = "" // the watcher then keeps the cable only
	}
	conf := fmt.Sprintf("MESH_SSID='%s'\nMESH_PSK='%s'\nMESH_RADIO='%s'\nMESH_ACCEPT='%s'\nMESH_UOW='%s'\n", ssid, psk, radio, strings.Join(accept, " "), helper)
	out, err := cl.RunStdin("sh -c "+shQuote(syncMeshScript(true)), []byte(conf))
	if err != nil {
		return fmt.Errorf("mesh: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
