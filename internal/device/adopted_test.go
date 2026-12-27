// SPDX-License-Identifier: GPL-2.0-or-later

package device

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

const otherKey = "b177b177b177b177b177b177b177b177"

// The config version in a reply must not choose where the history copy of
// the configuration is written.
func TestHistoryNameFromVersion(t *testing.T) {
	for _, v := range []string{"/../../../../x", "../../x", "a/b", "..", "0123456789abcdef"} {
		x := newSession(t)
		// the state directory sits two levels down, so an escape stays in root
		root := x.StateDir
		x.StateDir = filepath.Join(root, "etc", "state")
		os.MkdirAll(x.StateDir, 0o700)
		handle(t, x, `{"_type":"setparam","mgmt_cfg":"cfgversion=`+v+`\n","system_cfg":"radio.1.name=wifi0\n"}`)
		var got []string
		filepath.WalkDir(root, func(p string, d os.DirEntry, _ error) error {
			if !d.IsDir() {
				rel, _ := filepath.Rel(x.StateDir, p)
				got = append(got, rel)
			}
			return nil
		})
		for _, f := range got {
			if f != "system_cfg.txt" && filepath.Dir(f) != "system_cfg.history" {
				t.Errorf("version %q wrote %s", v, f)
			}
		}
		if len(got) != 2 {
			t.Errorf("version %q: files %v", v, got)
		}
	}
	if got := safeName("/../ab-C_9" + strings.Repeat("z", 40)); got != "abC9"+strings.Repeat("z", 28) {
		t.Errorf("safeName: %q", got)
	}
}

// Who may give an AP a new key over SSH.
func TestApplyAdoptOnAdoptedAP(t *testing.T) {
	const url = "http://192.168.1.1:8080/inform"
	x := newSession(t)
	x.ApplyAdopt(AdoptRequest{URL: url, Key: newKey})
	if x.S.Key != newKey || x.S.Confirmed {
		t.Fatalf("first adoption: %+v", x.S)
	}
	// the controller tries again before it has answered once: taken
	x.ApplyAdopt(AdoptRequest{URL: url, Key: otherKey})
	if x.S.Key != otherKey {
		t.Fatal("a second adoption before the first answer was refused")
	}
	x.S.Confirmed = true // the controller has answered with otherKey
	o := x.ApplyAdopt(AdoptRequest{URL: "http://192.0.2.66:8080/inform", Key: newKey, Peer: "192.168.1.1"})
	if x.S.Key != otherKey || x.S.InformURL != url || o.Changed || len(o.Events) != 1 || !strings.Contains(o.Events[0], "refused") {
		t.Fatalf("a new key without the device login was taken: %+v %+v", x.S, o)
	}
	// the same key again is not a new key
	if o := x.ApplyAdopt(AdoptRequest{URL: url, Key: otherKey}); !o.Changed || !x.S.Confirmed {
		t.Errorf("the same key again: %+v", o)
	}
	// set-inform moves the AP, it does not replace the key
	x.ApplyAdopt(AdoptRequest{URL: "http://192.0.2.2:8080/inform"})
	if x.S.InformURL != "http://192.0.2.2:8080/inform" || x.S.Key != otherKey {
		t.Errorf("set-inform: %+v", x.S)
	}
	// with the device login a new key is taken, and waits for its answer
	x.ApplyAdopt(AdoptRequest{URL: url, Key: newKey, Verified: true})
	if x.S.Key != newKey || x.S.Confirmed {
		t.Errorf("a new key with the device login: %+v", x.S)
	}
	// Remove in the controller makes the AP new again
	x.S.Confirmed = true
	handle(t, x, `{"_type":"setdefault"}`)
	x.ApplyAdopt(AdoptRequest{URL: url, Key: otherKey})
	if x.S.Key != otherKey {
		t.Error("adoption after setdefault was refused")
	}
}

// A request with something that is no inform URL changes nothing: Stored, it
// would fail every inform from then on.
func TestApplyAdoptBadURL(t *testing.T) {
	for _, u := range []string{"http://[::1", "ftp://192.168.1.1/inform", "http://", "192.168.1.1:8080", "http://192.168.1.1:8080/in form"} {
		x := newSession(t)
		before := x.S
		for _, r := range []AdoptRequest{{URL: u}, {URL: u, Key: newKey}} {
			if o := x.ApplyAdopt(r); o.Changed || x.S.InformURL != before.InformURL || x.S.Key != before.Key {
				t.Errorf("%q was taken: %+v", u, x.S)
			}
		}
		handle(t, x, `{"_type":"cmd","cmd":"set-adopt","uri":"`+strings.ReplaceAll(u, `"`, ``)+`"}`)
		if x.S.InformURL != before.InformURL {
			t.Errorf("cmd set-adopt took %q", u)
		}
	}
}

// The login decides what a request carries, not who gets in.
func TestSSHDeviceLogin(t *testing.T) {
	s := &SSHAdopt{Listen: "127.0.0.1:0", AllowFrom: []string{"127.0.0.1"},
		HostKey: filepath.Join(t.TempDir(), "host.pem"), Requests: make(chan AdoptRequest, 4),
		Verify: func(u, p string) bool { return u == "site" && p == "secret" }}
	if err := s.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(s.Close)
	for _, tc := range []struct {
		user, pass string
		verified   bool
	}{{"ubnt", "ubnt", false}, {"site", "wrong", false}, {"site", "secret", true}} {
		c, err := ssh.Dial("tcp", s.ln.Addr().String(), &ssh.ClientConfig{User: tc.user, Auth: []ssh.AuthMethod{ssh.Password(tc.pass)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
		if err != nil {
			t.Fatalf("%s: dial: %v", tc.user, err)
		}
		run(t, c, "syswrapper.sh set-adopt http://192.168.1.1:8080/inform "+newKey)
		c.Close()
		select {
		case r := <-s.Requests:
			if r.Verified != tc.verified || r.Key != newKey {
				t.Errorf("%s/%s: %+v", tc.user, tc.pass, r)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: no request", tc.user)
		}
	}
}

// A state file written before "confirmed" existed belongs to an AP that was
// adopted and running: It must not come up open to a new key.
func TestLoadOldState(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	for _, tc := range []struct {
		js   string
		want bool
	}{
		{`{"key":"` + newKey + `","adopted":true,"gcm":true,"inform_url":"http://192.168.1.1:8080/inform"}`, true},
		{`{"key":"` + newKey + `","adopted":true,"confirmed":false,"inform_url":"http://192.168.1.1:8080/inform"}`, false},
		{`{"key":"` + newKey + `","adopted":true,"confirmed":true,"inform_url":"http://192.168.1.1:8080/inform"}`, true},
		{`{"key":"ba86f2bbe107c7c57eb5f2690775c712","adopted":false,"inform_url":"http://192.168.1.1:8080/inform"}`, false},
	} {
		os.WriteFile(p, []byte(tc.js), 0o600)
		s, ok, err := Load(p)
		if err != nil || !ok || s.Confirmed != tc.want {
			t.Errorf("%s: confirmed=%v, want %v (%v)", tc.js, s.Confirmed, tc.want, err)
		}
	}
	// what is saved says so either way
	x := newSession(t)
	x.S.Key, x.S.Adopted = newKey, true
	x.S.Save(p)
	if s, _, _ := Load(p); s.Confirmed {
		t.Error("an unconfirmed state was loaded as confirmed")
	}
}

// What the controller sends as a key must be one, and a new key under the
// old one waits for its own first answer.
func TestKeysFromReplies(t *testing.T) {
	x := newSession(t)
	handle(t, x, `{"_type":"setparam","mgmt_cfg":"authkey=nothex\n"}`)
	if x.S.Adopted || x.S.Key == "nothex" {
		t.Errorf("a key that is no key was stored: %+v", x.S)
	}
	x.S.Key, x.S.Adopted, x.S.Confirmed = newKey, true, true
	handle(t, x, `{"_type":"cmd","cmd":"set-adopt","key":"zz"}`)
	if x.S.Key != newKey || !x.S.Confirmed {
		t.Errorf("cmd set-adopt with a bad key: %+v", x.S)
	}
	handle(t, x, `{"_type":"cmd","cmd":"set-adopt","key":"`+otherKey+`"}`)
	if x.S.Key != otherKey || x.S.Confirmed {
		t.Errorf("cmd set-adopt with a new key: key=%s confirmed=%v", x.S.Key, x.S.Confirmed)
	}
	if _, err := x.Handle([]byte(`{"mac":"02:00:00:00:00:01","state":2}`), time.Now()); err == nil {
		t.Error("a reply without a type was taken")
	}
	if o := handle(t, x, `{"_type":"something-new"}`); !o.Unknown {
		t.Error("a reply of an unknown type was not marked so")
	}
}

// A new key starts without GCM, as a new AP does: Its controller switches
// GCM on again, and until then answers in CBC must count.
func TestNewKeyDropsGCM(t *testing.T) {
	x := newSession(t)
	x.S.Key, x.S.Adopted, x.S.Confirmed, x.S.GCM = newKey, true, true, true
	x.ApplyAdopt(AdoptRequest{URL: "http://192.168.1.1:8080/inform", Key: newKey, Verified: true})
	if !x.S.GCM || !x.S.Confirmed {
		t.Errorf("the same key again changed the state: %+v", x.S)
	}
	x.ApplyAdopt(AdoptRequest{URL: "http://192.168.1.1:8080/inform", Key: otherKey, Verified: true})
	if x.S.GCM || x.S.Confirmed || x.S.Key != otherKey {
		t.Errorf("a new key over SSH: %+v", x.S)
	}
	x.S.Confirmed, x.S.GCM = true, true
	handle(t, x, `{"_type":"cmd","cmd":"set-adopt","key":"`+newKey+`"}`)
	if x.S.GCM || x.S.Confirmed || x.S.Key != newKey {
		t.Errorf("a new key by cmd set-adopt: %+v", x.S)
	}
}
