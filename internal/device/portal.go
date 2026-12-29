// SPDX-License-Identifier: GPL-2.0-or-later

package device

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Guest portal on an AP (UniFi Network 10.6, guest manager): after a portal
// login the controller does not push authorize-guest; it sends the guest's
// browser to http://<AP>:8882/redirect?ec=<cookie>. The cookie is the guest
// context as JSON + "\n", AES-128-CBC/PKCS5 with key = IV = hex(guest_token),
// base64url without padding. The AP reports guest_token in its inform; the
// controller copies it to the device record. See docs/internals.md.

// PortalPort is where UniFi APs take the redirect ("portal.redirector.port.wired").
const PortalPort = 8882

// NewGuestToken returns a random token in the controller's format (16 bytes,
// 32 upper-case hex). Secret: it decrypts the portal cookies for this AP.
func NewGuestToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return strings.ToUpper(hex.EncodeToString(b)), nil
}

// DecryptEC opens an encrypted portal cookie. AES-CBC does not show that a
// cookie was altered, so its text is parsed strictly. The errors are for the
// log of the AP only, never for the sender.
func DecryptEC(token, ec string) (map[string]any, error) {
	if len(ec) == 0 || len(ec) > 4096 {
		return nil, errors.New("invalid cookie length")
	}
	key, err := hex.DecodeString(token)
	if err != nil || len(key) != 16 {
		return nil, errors.New("bad guest token")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(ec, "="))
	if err != nil {
		return nil, fmt.Errorf("ec: %w", err)
	}
	if len(raw) == 0 || len(raw)%aes.BlockSize != 0 {
		return nil, errors.New("ec: not whole AES blocks")
	}
	blk, _ := aes.NewCipher(key)
	out := make([]byte, len(raw))
	cipher.NewCBCDecrypter(blk, key).CryptBlocks(out, raw)
	n := int(out[len(out)-1])
	if n < 1 || n > aes.BlockSize || !bytes.Equal(out[len(out)-n:], bytes.Repeat([]byte{byte(n)}, n)) {
		return nil, errors.New("ec: bad padding (wrong token?)")
	}
	m, err := strictObject(out[:len(out)-n])
	if err != nil {
		return nil, fmt.Errorf("ec: %w", err)
	}
	return m, nil
}

// strictObject reads b as exactly one JSON object. Unlike json.Unmarshal it
// refuses bytes that are not UTF-8 and a key that comes twice: An altered
// cookie is likely to have them, the controller's never does.
func strictObject(b []byte) (map[string]any, error) {
	if !utf8.Valid(b) {
		return nil, errors.New("not UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	m := map[string]any{}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, errors.New("bad JSON")
		}
		k, _ := t.(string)
		if _, twice := m[k]; twice {
			return nil, errors.New("a JSON key comes twice")
		}
		var v any
		if err := d.Decode(&v); err != nil {
			return nil, errors.New("bad JSON")
		}
		m[k] = v
	}
	if _, err := d.Token(); err != nil {
		return nil, errors.New("bad JSON")
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("text after the JSON object")
	}
	return m, nil
}

// EncryptEC is the controller's side (for tests).
func EncryptEC(token string, m map[string]any) (string, error) {
	key, err := hex.DecodeString(token)
	if err != nil || len(key) != 16 {
		return "", errors.New("bad guest token")
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	b = append(b, '\n')
	n := aes.BlockSize - len(b)%aes.BlockSize
	b = append(b, bytes.Repeat([]byte{byte(n)}, n)...)
	blk, _ := aes.NewCipher(key)
	cipher.NewCBCEncrypter(blk, key).CryptBlocks(b, b)
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// PortalGuest is what the AP needs from a cookie.
type PortalGuest struct {
	MAC    string
	Expire int64  // unix seconds
	URL    string // where the guest wanted to go
}

// ParsePortalGuest validates a decrypted cookie: it must name this AP and a
// client MAC, and carry an expiry in the future.
func ParsePortalGuest(m map[string]any, apMAC string, now int64) (PortalGuest, error) {
	s := func(k string) string { v, _ := m[k].(string); return v }
	g := PortalGuest{URL: s("url")}
	if !macRe.MatchString(s("mac")) {
		return g, fmt.Errorf("cookie mac %.40q", s("mac"))
	}
	g.MAC = strings.ToLower(s("mac"))
	if !strings.EqualFold(s("ap"), apMAC) {
		return g, fmt.Errorf("cookie is for AP %.40q, not %s", s("ap"), apMAC)
	}
	switch v := m["expire"].(type) {
	case float64:
		// The conversion of a number that does not fit differs by CPU
		if v != math.Trunc(v) || math.Abs(v) > 1e15 {
			return g, fmt.Errorf("cookie expiry %v", v)
		}
		g.Expire = int64(v)
	case string:
		n, err := strconv.ParseUint(v, 10, 63)
		if err != nil || n > 1e15 {
			return g, fmt.Errorf("cookie expiry %.40q", v)
		}
		g.Expire = int64(n)
	default:
		return g, errors.New("cookie without expiry")
	}
	if g.Expire > 1e12 { // milliseconds
		g.Expire /= 1000
	}
	if g.Expire <= now {
		return g, fmt.Errorf("cookie expired (%d)", g.Expire)
	}
	return g, nil
}
