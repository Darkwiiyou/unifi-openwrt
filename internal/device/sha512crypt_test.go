// SPDX-License-Identifier: GPL-2.0-or-later

package device

import "testing"

// The vectors are those of the specification (Drepper, "Unix crypt using
// SHA-256 and SHA-512"); the first two were checked against openssl passwd -6.
func TestCheckSHA512Crypt(t *testing.T) {
	for _, tc := range []struct{ pass, hash string }{
		{"Hello world!", "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"},
		{"Hello world!", "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v."},
		{"This is just a test", "$6$rounds=5000$toolongsaltstrin$lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQzQ3glMhwllF7oGDZxUhx1yxdYcz/e1JSbq3y6JMxxl8audkUEm0"},
		{"a very much longer text to encrypt.  This one even stretches over morethan one line.", "$6$rounds=1400$anotherlongsalts$POfYwTEok97VWcjxIiSOjiykti.o/pQs.wPvMxQ6Fm7I6IoYN3CmLs66x9t0oSwbtEW7o7UmJEiDwGqd8p4ur1"},
	} {
		if !CheckSHA512Crypt(tc.pass, tc.hash) {
			t.Errorf("%q does not match %s", tc.pass, tc.hash)
		}
		if CheckSHA512Crypt(tc.pass+"x", tc.hash) || CheckSHA512Crypt("", tc.hash) {
			t.Errorf("a wrong password matches %s", tc.hash)
		}
	}
	for _, bad := range []string{"", "x", "$1$salt$hash", "$6$$", "$6$salt$short", "$6$rounds=99999999$salt$" + string(make([]byte, 86)), "$6$rounds=1$salt$" + string(make([]byte, 86))} {
		if CheckSHA512Crypt("x", bad) {
			t.Errorf("%q was accepted", bad)
		}
	}
}
