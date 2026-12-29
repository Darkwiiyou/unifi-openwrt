// SPDX-License-Identifier: GPL-2.0-or-later

package device

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestPortalCookie(t *testing.T) {
	tok, err := NewGuestToken()
	if err != nil || len(tok) != 32 || strings.ToUpper(tok) != tok {
		t.Fatalf("token %q %v", tok, err)
	}
	now := int64(1794500000)
	ec, err := EncryptEC(tok, map[string]any{"mac": "02:00:00:00:00:a1", "ap": "08:55:66:77:00:01",
		"url": "http://example.com/", "ssid": "GuestWiFi", "expire": now + 3600, "kicks": 0})
	if err != nil {
		t.Fatal(err)
	}
	m, err := DecryptEC(tok, ec)
	if err != nil {
		t.Fatal(err)
	}
	g, err := ParsePortalGuest(m, "08:55:66:77:00:01", now)
	if err != nil || g.MAC != "02:00:00:00:00:a1" || g.Expire != now+3600 || g.URL != "http://example.com/" {
		t.Fatalf("guest %+v %v", g, err)
	}
	if _, err := ParsePortalGuest(m, "40:11:22:33:44:01", now); err == nil {
		t.Error("a cookie for another AP must be refused")
	}
	if _, err := ParsePortalGuest(m, "08:55:66:77:00:01", now+7200); err == nil {
		t.Error("an expired cookie must be refused")
	}
	other, _ := NewGuestToken()
	if _, err := DecryptEC(other, ec); err == nil {
		t.Error("a cookie under another token must not open")
	}
}

// The cookie's text must be one JSON object with the needed fields.
func TestPortalCookieStrict(t *testing.T) {
	const token, ap, now = "00112233445566778899AABBCCDDEEFF", "02:00:00:00:00:01", 1794500000
	open := func(text string) error {
		key, _ := hex.DecodeString(token)
		n := aes.BlockSize - len(text)%aes.BlockSize
		b := append([]byte(text), bytes.Repeat([]byte{byte(n)}, n)...)
		blk, _ := aes.NewCipher(key)
		cipher.NewCBCEncrypter(blk, key).CryptBlocks(b, b)
		m, err := DecryptEC(token, base64.RawURLEncoding.EncodeToString(b))
		if err == nil {
			_, err = ParsePortalGuest(m, ap, now)
		}
		return err
	}
	const mac, apf, exp = `"mac":"02:00:00:00:00:a1"`, `"ap":"02:00:00:00:00:01"`, `"expire":1794503600`
	all := mac + "," + apf + "," + exp
	for _, tc := range []struct {
		name, text string
		ok         bool
	}{
		{"as sent", "{" + all + "}\n", true},
		{"other fields", "{" + all + `,"ssid":"Café","kicks":0,"x":{"y":[1,null]},"url":null}` + "\n", true},
		{"expiry as text", "{" + mac + "," + apf + `,"expire":"1794503600"}`, true},
		{"expiry in ms", "{" + mac + "," + apf + `,"expire":1794503600000}`, true},
		{"not UTF-8", "{" + all + ",\"url\":\"http://\xff\xfe/\"}\n", false},
		{"key twice", "{" + all + "," + mac + "}\n", false},
		{"text after", "{" + all + "}\n{}", false},
		{"cut short", "{" + all, false},
		{"array", "[{" + all + "}]", false},
		{"null", "null", false},
		{"empty", "", false},
		{"MAC and more", `{"mac":"02:00:00:00:00:a1 x",` + apf + "," + exp + "}", false},
		{"MAC as list", `{"mac":["02:00:00:00:00:a1"],` + apf + "," + exp + "}", false},
		{"AP and more", "{" + mac + `,"ap":"02:00:00:00:00:01 x",` + exp + "}", false},
		{"expiry and more", "{" + mac + "," + apf + `,"expire":"1794503600x"}`, false},
		{"expiry with a sign", "{" + mac + "," + apf + `,"expire":"+1794503600"}`, false},
		{"expiry with a fraction", "{" + mac + "," + apf + `,"expire":1794503600.5}`, false},
		{"expiry beyond int64", "{" + mac + "," + apf + `,"expire":1e300}`, false},
		{"expiry number too large", "{" + mac + "," + apf + `,"expire":10000000000000000}`, false},
		{"expiry text too large", "{" + mac + "," + apf + `,"expire":"9223372036854775807"}`, false},
		{"expiry as bool", "{" + mac + "," + apf + `,"expire":true}`, false},
		{"no expiry", "{" + mac + "," + apf + "}", false},
	} {
		if err := open(tc.text); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// Whatever strictObject takes is valid UTF-8 and one JSON object, and
// encoding/json reads the same from it. What ParsePortalGuest then takes has
// the expected fields, each once.
func TestStrictObjectRandom(t *testing.T) {
	const ap, now = "02:00:00:00:00:01", 1794500000
	const valid = `{"mac":"02:00:00:00:00:a1","ap":"02:00:00:00:00:01","url":"http://example.com/a/long/path/for/a/few/blocks","ssid":"Guests","expire":1794503600,"kicks":0}` + "\n"
	r := rand.New(rand.NewPCG(1, 2))
	fill := func(b []byte) {
		for i := range b {
			b[i] = byte(r.Uint32())
		}
	}
	check := func(b []byte) (object, guest bool) {
		m, err := strictObject(b)
		if err != nil {
			return false, false
		}
		var plain map[string]any
		if !utf8.Valid(b) || json.Unmarshal(b, &plain) != nil || !reflect.DeepEqual(m, plain) {
			t.Fatalf("taken: %q", b)
		}
		g, err := ParsePortalGuest(m, ap, now)
		if err != nil {
			return true, false
		}
		mac, _ := plain["mac"].(string)
		if !strings.EqualFold(mac, g.MAC) || plain["ap"] != ap || g.Expire <= now ||
			bytes.Count(b, []byte(`"mac"`)) > 1 || bytes.Count(b, []byte(`"expire"`)) > 1 {
			t.Fatalf("guest %+v from %q", g, b)
		}
		return true, true
	}
	if _, ok := check([]byte(valid)); !ok {
		t.Fatal("the valid object is refused")
	}
	for range 50000 {
		b := make([]byte, r.IntN(64))
		fill(b)
		if _, ok := check(b); ok {
			t.Fatalf("random bytes are a guest: %q", b)
		}
		b = []byte(valid)
		at := r.IntN(len(b)/aes.BlockSize) * aes.BlockSize
		fill(b[at : at+aes.BlockSize])
		check(b)
	}
}
