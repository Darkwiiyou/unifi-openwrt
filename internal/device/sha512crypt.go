// SPDX-License-Identifier: GPL-2.0-or-later

package device

import (
	"crypto/sha512"
	"crypto/subtle"
	"strconv"
	"strings"
)

// CheckSHA512Crypt reports whether password matches hash, a SHA-512 crypt
// string ("$6$salt$hash" or "$6$rounds=N$salt$hash"), the form in which the
// controller sends the site's device password. Any other form is refused.
func CheckSHA512Crypt(password, hash string) bool {
	rest, ok := strings.CutPrefix(hash, "$6$")
	if !ok {
		return false
	}
	rounds := 5000
	if r, after, ok := strings.Cut(rest, "$"); ok && strings.HasPrefix(r, "rounds=") {
		n, err := strconv.Atoi(strings.TrimPrefix(r, "rounds="))
		// a hash from the controller's config must not buy unlimited work
		if err != nil || n < 1000 || n > 1000000 {
			return false
		}
		rounds, rest = n, after
	}
	salt, want, ok := strings.Cut(rest, "$")
	if !ok || salt == "" || len(salt) > 16 || len(want) != 86 || len(password) > 256 {
		return false
	}
	got := sha512Crypt([]byte(password), []byte(salt), rounds)
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// sha512Crypt is the hash part of Ulrich Drepper's SHA-512 crypt
// ("Unix crypt using SHA-256 and SHA-512", public domain).
func sha512Crypt(key, salt []byte, rounds int) string {
	b := sha512.New()
	b.Write(key)
	b.Write(salt)
	b.Write(key)
	alt := b.Sum(nil)

	a := sha512.New()
	a.Write(key)
	a.Write(salt)
	n := len(key)
	for ; n > 64; n -= 64 {
		a.Write(alt)
	}
	a.Write(alt[:n])
	for n = len(key); n > 0; n >>= 1 {
		if n&1 != 0 {
			a.Write(alt)
		} else {
			a.Write(key)
		}
	}
	sum := a.Sum(nil)

	dp := sha512.New()
	for i := 0; i < len(key); i++ {
		dp.Write(key)
	}
	p := repeatTo(dp.Sum(nil), len(key))

	ds := sha512.New()
	for i := 0; i < 16+int(sum[0]); i++ {
		ds.Write(salt)
	}
	s := repeatTo(ds.Sum(nil), len(salt))

	for i := 0; i < rounds; i++ {
		c := sha512.New()
		if i&1 != 0 {
			c.Write(p)
		} else {
			c.Write(sum)
		}
		if i%3 != 0 {
			c.Write(s)
		}
		if i%7 != 0 {
			c.Write(p)
		}
		if i&1 != 0 {
			c.Write(sum)
		} else {
			c.Write(p)
		}
		sum = c.Sum(nil)
	}

	const alphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	out := make([]byte, 0, 86)
	emit := func(w uint32, n int) {
		for ; n > 0; n-- {
			out = append(out, alphabet[w&0x3f])
			w >>= 6
		}
	}
	x, y, z := 0, 21, 42
	for i := 0; i < 21; i++ {
		emit(uint32(sum[x])<<16|uint32(sum[y])<<8|uint32(sum[z]), 4)
		x, y, z = y+1, z+1, x+1
	}
	emit(uint32(sum[63]), 2)
	return string(out)
}

// repeatTo is the first n bytes of d repeated.
func repeatTo(d []byte, n int) []byte {
	out := make([]byte, 0, n)
	for len(out) < n {
		out = append(out, d[:min(len(d), n-len(out))]...)
	}
	return out
}
