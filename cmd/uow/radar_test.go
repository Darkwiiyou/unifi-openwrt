// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"encoding/json"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/device"
	"github.com/antoniocosta/unifi-openwrt/internal/ftrelay"
	"github.com/antoniocosta/unifi-openwrt/internal/inform"
	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
)

const radarLine = "<3>DFS-RADAR-DETECTED freq=5260 ht_enabled=1 chan_offset=1 chan_width=3 cf1=5290 cf2=0"

func TestParseRadar(t *testing.T) {
	for _, c := range []struct {
		msg  string
		freq int
	}{
		{radarLine, 5260},
		{radarLine + "\n", 5260},
		{"<3>DFS-RADAR-DETECTED freq=5180 ht_enabled=1 chan_offset=1 chan_width=5 cf1=5250 cf2=0", 5180}, // 160 MHz from 36
		{"<3>DFS-NEW-CHANNEL freq=5180 chan=36 sec_chan=1", 0},
		{"<3>DFS-CAC-START freq=5260 chan=52 sec_chan=1, width=1, seg0=58, seg1=0, cac_time=60s", 0},
		{"<3>DFS-CAC-COMPLETED success=1 freq=5260 ht_enabled=1 chan_offset=1 chan_width=3 cf1=5290 cf2=0", 0},
		{"<3>DFS-NOP-FINISHED freq=5260 ht_enabled=1 chan_offset=1 chan_width=3 cf1=5290 cf2=0", 0},
		{"<3>AP-STA-CONNECTED 02:00:00:00:00:01 DFS-RADAR-DETECTED freq=5260", 0},
		{"DFS-RADAR-DETECTED freq=5260", 0},
		{"<3>DFS-RADAR-DETECTED", 0},
		{"<3>DFS-RADAR-DETECTED freq=x", 0},
		{"<3>DFS-RADAR-DETECTED freq=2412", 0},
		{"<3>DFS-RADAR-DETECTED freq=5260\n<3>x", 0},
		{"", 0},
	} {
		freq, ok := parseRadar(c.msg)
		if ok != (c.freq != 0) || ok && freq != c.freq {
			t.Errorf("%q: %d %v, want %d", c.msg, freq, ok, c.freq)
		}
	}
}

func TestRadarChannel(t *testing.T) {
	for _, c := range []struct {
		r    openwrt.Radio
		want bool
	}{
		{openwrt.Radio{Band: "na", Channel: 36, Width: 80}, false},
		{openwrt.Radio{Band: "na", Channel: 48, Width: 160}, true},
		{openwrt.Radio{Band: "na", Channel: 52, Width: 20}, true},
		{openwrt.Radio{Band: "na", Channel: 144, Width: 20}, true},
		{openwrt.Radio{Band: "na", Channel: 149, Width: 80}, false},
		{openwrt.Radio{Band: "na"}, true}, // automatic, still checking
		{openwrt.Radio{Band: "ng", Channel: 6}, false},
		{openwrt.Radio{Band: "ng"}, false},
		{openwrt.Radio{Band: "6e", Channel: 53, Width: 160}, false},
	} {
		if got := radarChannel(c.r); got != c.want {
			t.Errorf("%s channel %d, %d MHz: %v", c.r.Band, c.r.Channel, c.r.Width, got)
		}
	}
}

func radarSnapshot(channel int) *openwrt.Snapshot {
	return &openwrt.Snapshot{
		VAPNames: map[string]string{"phy0-ap0": "wifi0ap0", "phy1-ap0": "wifi1ap0", "phy1-ap1": "wifi1ap1"},
		Radios: []openwrt.Radio{
			{Section: "radio0", Band: "ng", Channel: 6, VAPs: []openwrt.Radio{{Iface: "phy0-ap0"}}},
			{Section: "radio1", Band: "na", Channel: channel, Width: 80, VAPs: []openwrt.Radio{{Iface: "phy1-ap0"}, {Iface: "phy1-ap1"}}},
		},
	}
}

func TestRadarOncePerDetection(t *testing.T) {
	w := newRadarWatch(t.TempDir()) // no sockets: only the events count here
	now := time.Unix(1_800_000_000, 0)
	w.now = func() time.Time { return now }
	w.follow(radarSnapshot(52))
	take := func() (out []radarFound) {
		for {
			select {
			case r := <-w.found():
				out = append(out, r)
			default:
				return out
			}
		}
	}
	w.detected("phy1-ap0", 5260)
	w.detected("phy1-ap1", 5260) // the same radio
	now = now.Add(5 * time.Second)
	w.detected("phy1-ap0", 5260) // the driver again
	got := take()
	want := map[string]string{"event_string": "EVT_AP_RadarDetected", "vap": "wifi1ap0", "channel": "52", "freq": "5260"}
	if len(got) != 1 || !maps.Equal(got[0].payload(), want) {
		t.Fatalf("got %v, want one %v", got, want)
	}
	w.detected("phy1-ap0", 5500) // the next channel has radar too
	if got := take(); len(got) != 1 || got[0].channel() != 100 {
		t.Errorf("second channel: %v", got)
	}
	now = now.Add(31 * time.Minute)
	w.detected("phy1-ap0", 5260)
	if got := take(); len(got) != 1 {
		t.Errorf("after the blocking time: %v", got)
	}
	w.detected("phy0-ap0", 5260) // not a radio with radar detection
	if got := take(); len(got) != 0 {
		t.Errorf("from 2.4 GHz: %v", got)
	}
}

func TestRadarNil(t *testing.T) {
	var w *radarWatch // -ap over SSH
	w.follow(radarSnapshot(52))
	w.close()
	if w.found() != nil {
		t.Error("a nil watch has events")
	}
}

// fakeHostapd is the control socket of one BSS.
func fakeHostapd(t *testing.T, path string) *net.UnixConn {
	t.Helper()
	s, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Net: "unixgram", Name: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func hostapdExpect(t *testing.T, s *net.UnixConn, want string) *net.UnixAddr {
	t.Helper()
	s.SetReadDeadline(time.Now().Add(3 * time.Second))
	var buf [64]byte
	n, addr, err := s.ReadFromUnix(buf[:])
	if err != nil || string(buf[:n]) != want {
		t.Fatalf("want %s: got %q (%v)", want, buf[:n], err)
	}
	return addr
}

func radarDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "uowdfs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	return dir
}

var radarBSSID = ftrelay.MAC{2, 0, 0, 0, 0, 0x10}

func radarAddr(iface string) ftrelay.MAC {
	if iface == "phy1-ap0" {
		return radarBSSID
	}
	return ftrelay.MAC{}
}

// hostapdAttach answers a subscription to the BSS with radarBSSID.
func hostapdAttach(t *testing.T, s *net.UnixConn) *net.UnixAddr {
	t.Helper()
	addr := hostapdExpect(t, s, "GET_CONFIG")
	s.WriteToUnix([]byte("bssid="+radarBSSID.String()+"\nssid=x\n"), addr)
	addr = hostapdExpect(t, s, "ATTACH")
	s.WriteToUnix([]byte("OK\n"), addr)
	return addr
}

// OpenWrt renamed the interface, hostapd's socket has the old name.
func TestRadarRenamedSocket(t *testing.T) {
	dir := radarDir(t)
	s := fakeHostapd(t, filepath.Join(dir, "phy1-ap1"))
	w := newRadarWatch(dir)
	w.addr = radarAddr
	defer w.close()
	snap := radarSnapshot(52)
	snap.Radios[1].VAPs = snap.Radios[1].VAPs[:1]
	w.follow(snap)
	addr := hostapdAttach(t, s)
	s.WriteToUnix([]byte(radarLine), addr)
	select {
	case r := <-w.found():
		if r.vap != "wifi1ap0" || r.channel() != 52 {
			t.Errorf("got %+v", r)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no radar event")
	}
	w.follow(snap) // the subscription stays
	s.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, _, err := s.ReadFromUnix(make([]byte, 64)); err == nil {
		t.Errorf("asked again (%d bytes)", n)
	}
}

func TestRadarFromHostapd(t *testing.T) {
	dir := radarDir(t)
	snap := func(channel int) *openwrt.Snapshot {
		s := radarSnapshot(channel)
		s.Radios[1].VAPs = s.Radios[1].VAPs[:1]
		return s
	}
	other := fakeHostapd(t, filepath.Join(dir, "phy0-ap0"))
	path := filepath.Join(dir, "phy1-ap0")
	s := fakeHostapd(t, path)
	w := newRadarWatch(dir)
	w.addr = radarAddr
	defer w.close()

	w.follow(snap(36)) // no radar detection there: hostapd is not asked
	s.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, _, err := s.ReadFromUnix(make([]byte, 64)); err == nil {
		t.Fatalf("asked hostapd on channel 36 (%d bytes)", n)
	}

	subscribe := func(s *net.UnixConn) *net.UnixAddr {
		t.Helper()
		w.follow(snap(52))
		return hostapdAttach(t, s)
	}
	radar := func(s *net.UnixConn, addr *net.UnixAddr, line string, channel int) {
		t.Helper()
		s.WriteToUnix([]byte("<3>AP-STA-CONNECTED 02:00:00:00:00:01"), addr)
		s.WriteToUnix([]byte(line), addr)
		s.WriteToUnix([]byte("<3>DFS-NEW-CHANNEL freq=5180 chan=36 sec_chan=1"), addr)
		select {
		case r := <-w.found():
			if r.vap != "wifi1ap0" || r.channel() != channel {
				t.Fatalf("got %+v", r)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no radar event")
		}
	}
	addr := subscribe(s)
	radar(s, addr, radarLine, 52)
	attached := func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		sub := w.subs["phy1-ap0"]
		return sub != nil && sub.conn != nil
	}
	if !attached() {
		t.Fatal("subscription not kept")
	}

	// hostapd restarts with a new socket
	s.Close()
	os.Remove(path)
	s = fakeHostapd(t, path)
	addr = subscribe(s)
	radar(s, addr, "<3>DFS-RADAR-DETECTED freq=5500 ht_enabled=1 chan_offset=1 chan_width=3 cf1=5530 cf2=0", 100)

	w.follow(snap(36)) // the radio has moved
	hostapdExpect(t, s, "DETACH")
	other.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, _, err := other.ReadFromUnix(make([]byte, 64)); err == nil {
		t.Errorf("the 2.4 GHz BSS was asked (%d bytes)", n)
	}
}

// The event goes out as an inform of its own, between two regular ones.
func TestRadarInform(t *testing.T) {
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	const key = "ffeeddccbbaa99887766554433221100"
	var got []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, js, err := inform.Decode(b, key)
		if err != nil {
			t.Error(err)
		}
		var m map[string]any
		json.Unmarshal(js, &m)
		got = append(got, m)
		pkt, _ := inform.Encode(mac, key, inform.CBC, []byte(`{"_type":"noop","interval":10}`), nil)
		w.Write(pkt)
	}))
	defer srv.Close()
	dir := t.TempDir()
	x := device.Session{S: device.NewState(srv.URL + "/inform"), StateDir: dir}
	x.Dev.MAC = mac
	x.S.Key, x.S.Adopted, x.S.MgmtCfg = key, true, "capability=notif,notif-assoc-stat\n"
	x.Notify(radarFound{vap: "wifi1ap0", freq: 5260}.payload(), time.Now())
	for i := 0; i < 3; i++ {
		if _, ok := informOnce(&x, srv.Client(), filepath.Join(dir, "state.json")); !ok {
			t.Fatal("inform failed")
		}
	}
	if len(got) != 3 || got[0]["notif_reason"] != nil || got[1]["notif_reason"] != "event" || got[2]["notif_reason"] != nil {
		t.Fatalf("informs: %v", got)
	}
	p, _ := got[1]["notif_payload"].(map[string]any)
	if p["event_string"] != "EVT_AP_RadarDetected" || p["channel"] != "52" || p["freq"] != "5260" || p["vap"] != "wifi1ap0" {
		t.Errorf("notif_payload %v", p)
	}
	if got[1]["radio_table"] != nil || got[2]["radio_table"] == nil {
		t.Error("radio_table belongs in the regular informs only")
	}
}

// The event names the VAP as vap_table does.
func TestRadarVAPName(t *testing.T) {
	s := &openwrt.Snapshot{Radios: []openwrt.Radio{
		{Section: "radio0", Band: "ng", Channel: 6, VAPs: []openwrt.Radio{{Iface: "phy0-ap0", SSID: "a"}}},
		{Section: "radio1", Band: "na", Channel: 52, Width: 80, VAPs: []openwrt.Radio{{Iface: "phy1-ap0", SSID: "a"}, {Iface: "phy1-ap1", SSID: "b"}}},
	}}
	f := s.Fields(nil, openwrt.CfgInfo{DevName: map[string]string{"a|wifi1": "wifi1ap0"}}, nil)
	var names []string
	for _, v := range f["vap_table"].([]map[string]any) {
		names = append(names, v["name"].(string))
	}
	got := []string{s.VAPNames["phy0-ap0"], s.VAPNames["phy1-ap0"], s.VAPNames["phy1-ap1"]}
	if !slices.Equal(got, names) || got[1] != "wifi1ap0" {
		t.Errorf("names %v, vap_table %v", got, names)
	}
}

// Each reading of the AP reaches the radar watch.
func TestRadarFollowsReadings(t *testing.T) {
	old := scans
	scans = &scanner{}
	defer func() { scans = old }()
	w := newRadarWatch(t.TempDir())
	apFields(radarSnapshot(52), nil, openwrt.CfgInfo{}, nil, w, nil)
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.vaps) != 2 {
		t.Errorf("watching %v, want both 5 GHz interfaces", w.vaps)
	}
}

// A detection ends the wait, and the event is the next inform.
func TestRadarEndsWait(t *testing.T) {
	x := device.Session{}
	x.S.Adopted, x.S.MgmtCfg = true, "capability=notif\n"
	x.InformDone(false, true)
	if got := informWait(&x, device.Outcome{}, 10*time.Second, 0); got != 10*time.Second {
		t.Errorf("wait %s without an event", got)
	}
	w := newRadarWatch(t.TempDir())
	w.events <- radarFound{vap: "wifi1ap0", freq: 5260}
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	if waitInform(&x, &guestRuntime{}, "", w, tick, nil, nil, nil, time.After(5*time.Second)) {
		t.Error("stopped")
	}
	if !x.EventReady(time.Now()) {
		t.Fatal("the event is not queued")
	}
	if got := informWait(&x, device.Outcome{}, 10*time.Second, 0); got != 500*time.Millisecond {
		t.Errorf("wait %s with an event ready", got)
	}
}

// The controller asked for an inform right away. An event sent first does not
// cancel that, and the regular inform after it ends it.
func TestEventKeepsImmediate(t *testing.T) {
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	const key = "ffeeddccbbaa99887766554433221100"
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := `{"_type":"noop","interval":10}`
		if n++; n == 1 {
			body = `{"_type":"noop","interval":10,"immediate":1}`
		}
		pkt, _ := inform.Encode(mac, key, inform.CBC, []byte(body), nil)
		w.Write(pkt)
	}))
	defer srv.Close()
	dir := t.TempDir()
	x := device.Session{S: device.NewState(srv.URL + "/inform"), StateDir: dir}
	x.Dev.MAC = mac
	x.S.Key, x.S.Adopted, x.S.MgmtCfg = key, true, "capability=notif\n"
	for i, want := range []time.Duration{500 * time.Millisecond, 500 * time.Millisecond, 10 * time.Second} {
		if i == 1 {
			x.Notify(radarFound{vap: "wifi1ap0", freq: 5260}.payload(), time.Now())
		}
		o, ok := informOnce(&x, srv.Client(), filepath.Join(dir, "state.json"))
		if !ok {
			t.Fatal("inform failed")
		}
		if got := informWait(&x, o, 10*time.Second, 0); got != want {
			t.Errorf("after inform %d: wait %s, want %s", i+1, got, want)
		}
	}
}
