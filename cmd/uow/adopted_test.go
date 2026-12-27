// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"cmp"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/antoniocosta/unifi-openwrt/internal/device"
	"github.com/antoniocosta/unifi-openwrt/internal/inform"
)

// An adopted AP takes replies under its own key only. The factory key is
// public: A reply under it may come from anyone who can answer in the
// controller's place.
func TestInformOnceKey(t *testing.T) {
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	const own, evil = "ffeeddccbbaa99887766554433221100", "00112233445566778899aabbccddeeff"
	for _, tc := range []struct {
		name, key, body string
		taken           bool
	}{
		{"not encrypted, new key and controller", "", `{"_type":"cmd","cmd":"set-adopt","key":"` + evil + `","uri":"http://192.0.2.66:8080/inform"}`, false},
		{"not encrypted, reboot", "", `{"_type":"reboot"}`, false},
		{"factory key, new key and controller", inform.DefaultKeyHex, `{"_type":"cmd","cmd":"set-adopt","key":"` + evil + `","uri":"http://192.0.2.66:8080/inform"}`, false},
		{"factory key, reboot", inform.DefaultKeyHex, `{"_type":"reboot"}`, false},
		{"factory key, configuration", inform.DefaultKeyHex, `{"_type":"setparam","mgmt_cfg":"cfgversion=ffff\n","system_cfg":"users.status=enabled\n"}`, false},
		{"factory key, noop", inform.DefaultKeyHex, `{"_type":"noop","interval":1}`, false},
		{"another key", evil, `{"_type":"reboot"}`, false},
		{"own key", own, `{"_type":"reboot"}`, true},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			pkt, err := inform.Encode(mac, cmp.Or(tc.key, own), inform.CBC, []byte(tc.body), nil)
			if err != nil {
				t.Error(err)
			}
			if tc.key == "" {
				pkt = plainPacket(mac, tc.body)
			}
			w.Write(pkt)
		}))
		dir := t.TempDir()
		x := device.Session{S: device.NewState(srv.URL + "/inform"), StateDir: dir}
		x.Dev.MAC = mac
		x.S.Key, x.S.Adopted = own, true
		url := x.S.InformURL
		o, ok := informOnce(&x, srv.Client(), filepath.Join(dir, "state.json"))
		srv.Close()
		_, err := os.Stat(filepath.Join(dir, "system_cfg.txt"))
		if tc.taken {
			saved, _, _ := device.Load(filepath.Join(dir, "state.json"))
			if !ok || len(o.Actions) != 1 || !x.S.Confirmed || !saved.Confirmed {
				t.Errorf("%s: not taken: ok=%v %+v confirmed=%v saved=%v", tc.name, ok, o, x.S.Confirmed, saved.Confirmed)
			}
			continue
		}
		if ok || len(o.Actions) != 0 || x.S.Key != own || x.S.InformURL != url || x.S.CfgVersion != "0" || x.S.Confirmed || err == nil {
			t.Errorf("%s: taken: ok=%v actions=%v key changed=%v url=%s cfgversion=%s", tc.name, ok, o.Actions, x.S.Key != own, x.S.InformURL, x.S.CfgVersion)
		}
	}
}

// The AP's own inform sent back to it decodes under its key, but it is no
// answer of the controller: It must not count as one.
func TestInformOnceReflected(t *testing.T) {
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	for _, gcm := range []bool{false, true} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			w.Write(b)
		}))
		dir := t.TempDir()
		x := device.Session{S: device.NewState(srv.URL + "/inform"), StateDir: dir}
		x.Dev.MAC = mac
		x.S.Key, x.S.Adopted, x.S.GCM = "ffeeddccbbaa99887766554433221100", true, gcm
		_, ok := informOnce(&x, srv.Client(), filepath.Join(dir, "state.json"))
		srv.Close()
		if ok || x.S.Confirmed {
			t.Errorf("gcm=%v: the AP's own inform counted as the controller's answer (ok=%v confirmed=%v)", gcm, ok, x.S.Confirmed)
		}
	}
}

// plainPacket is an inform packet whose flags say "not encrypted".
func plainPacket(mac net.HardwareAddr, body string) []byte {
	p := []byte("TNBU")
	p = binary.BigEndian.AppendUint32(p, 0)
	p = append(p, mac...)
	p = binary.BigEndian.AppendUint16(p, 0) // flags
	p = append(p, make([]byte, 16)...)      // IV
	p = binary.BigEndian.AppendUint32(p, 1)
	p = binary.BigEndian.AppendUint32(p, uint32(len(body)))
	return append(p, body...)
}

// Once the controller has switched AES-GCM on, a reply in CBC is not taken:
// CBC carries no integrity check.
func TestInformOnceGCMOnly(t *testing.T) {
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	const own = "ffeeddccbbaa99887766554433221100"
	for _, tc := range []struct {
		gcm   bool
		reply inform.Cipher
		taken bool
	}{{true, inform.CBC, false}, {true, inform.GCM, true}, {false, inform.CBC, true}, {false, inform.GCM, true}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			pkt, err := inform.Encode(mac, own, tc.reply, []byte(`{"_type":"reboot"}`), nil)
			if err != nil {
				t.Error(err)
			}
			w.Write(pkt)
		}))
		dir := t.TempDir()
		x := device.Session{S: device.NewState(srv.URL + "/inform"), StateDir: dir}
		x.Dev.MAC = mac
		x.S.Key, x.S.Adopted, x.S.GCM = own, true, tc.gcm
		o, ok := informOnce(&x, srv.Client(), filepath.Join(dir, "state.json"))
		srv.Close()
		if ok != tc.taken || (len(o.Actions) == 1) != tc.taken {
			t.Errorf("gcm=%v reply cipher %v: ok=%v actions=%v, want taken=%v", tc.gcm, tc.reply, ok, o.Actions, tc.taken)
		}
	}
}

// A stored inform URL that cannot be parsed must not take the daemon down.
func TestInformOnceBadURL(t *testing.T) {
	x := device.Session{S: device.NewState("http://[::1"), StateDir: t.TempDir()}
	x.Dev.MAC = net.HardwareAddr{2, 0, 0, 0, 0, 1}
	if _, ok := informOnce(&x, http.DefaultClient, filepath.Join(x.StateDir, "state.json")); ok {
		t.Error("an inform to a malformed URL counted as answered")
	}
}

// Before adoption the factory key is the only key there is.
func TestInformOnceAdoption(t *testing.T) {
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	const key = "ffeeddccbbaa99887766554433221100"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pkt, _ := inform.Encode(mac, inform.DefaultKeyHex, inform.CBC, []byte(`{"_type":"setparam","mgmt_cfg":"authkey=`+key+`\ncfgversion=1\n"}`), nil)
		w.Write(pkt)
	}))
	defer srv.Close()
	dir := t.TempDir()
	x := device.Session{S: device.NewState(srv.URL + "/inform"), StateDir: dir}
	x.Dev.MAC = mac
	if _, ok := informOnce(&x, srv.Client(), filepath.Join(dir, "state.json")); !ok || x.S.Key != key || !x.S.Adopted || x.S.Confirmed {
		t.Fatalf("adoption by inform reply: ok=%v %+v", ok, x.S)
	}
}

func TestDeviceLogin(t *testing.T) {
	p := filepath.Join(t.TempDir(), "system_cfg.txt")
	check := deviceLogin(p)
	if check("site", "Hello world!") {
		t.Error("a login was taken without a configuration")
	}
	const hash = "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
	os.WriteFile(p, []byte("users.status=enabled\nusers.1.status=enabled\nusers.1.name=site\nusers.1.password="+hash+"\nusers.1.shell=/bin/sh\n"), 0o600)
	if !check("site", "Hello world!") {
		t.Error("the device login was refused")
	}
	if check("site", "hello world!") || check("ubnt", "Hello world!") || check("", "Hello world!") || check("site", "") {
		t.Error("a wrong login was taken")
	}
	// names OpenWrt would not take as a local account are still the site's login
	for _, name := range []string{"7site", "Site.Admin", "root"} {
		os.WriteFile(p, []byte("users.status=enabled\nusers.1.status=enabled\nusers.1.name="+name+"\nusers.1.password="+hash+"\n"), 0o600)
		if !check(name, "Hello world!") {
			t.Errorf("the device login %q was refused", name)
		}
		if check(name, "hello world!") || check("site", "Hello world!") {
			t.Errorf("a wrong login was taken beside %q", name)
		}
	}
	// as a controller sends it: the site login, and root with no password and no shell
	os.WriteFile(p, []byte("users.status=enabled\nusers.1.status=enabled\nusers.1.name=7site\nusers.1.password="+hash+"\nusers.2.status=enabled\nusers.2.name=root\nusers.2.password=x\nusers.2.shell=/bin/false\n"), 0o600)
	if !check("7site", "Hello world!") {
		t.Error("the device login beside a root entry was refused")
	}
	if check("root", "x") || check("root", "") || check("root", "Hello world!") {
		t.Error("the root entry without a password was taken as a login")
	}
	os.WriteFile(p, []byte("users.status=enabled\nusers.1.status=enabled\nusers.1.name=site\nusers.1.shell=/bin/false\nusers.1.password="+hash+"\n"), 0o600)
	if check("site", "Hello world!") {
		t.Error("an entry without a shell was taken as a login")
	}
	os.WriteFile(p, []byte("users.status=enabled\nusers.1.status=disabled\nusers.1.name=site\nusers.1.password="+hash+"\n"), 0o600)
	if check("site", "Hello world!") {
		t.Error("a disabled login was taken")
	}
	os.WriteFile(p, []byte("users.status=disabled\nusers.1.status=enabled\nusers.1.name=site\nusers.1.password="+hash+"\n"), 0o600)
	if check("site", "Hello world!") {
		t.Error("a login was taken with device authentication off")
	}
}
