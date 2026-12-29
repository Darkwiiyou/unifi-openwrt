// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"encoding/binary"
	"errors"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/antoniocosta/unifi-openwrt/internal/translate"
)

// The marker must not change for the DNS servers of an ordinary LAN, in the
// order the AP learnt them: A new one clears all bindings once.
func TestGuestMarkerDNS(t *testing.T) {
	for servers, want := range map[string]string{
		"192.0.2.53":                        "04cd3e176f7a70361aaf174b8c5b11cc2e41a81f8341d9c09fed69376a47ab33",
		"192.0.2.53 192.0.2.9":              "b790c1d74747771d49d0e2d73c5eb06cd20dfd9fb467539ddec96fbcac170207",
		"192.0.2.53 198.51.100.7 192.0.2.9": "d0095ad3bde3e09abca986df157f38308e03a32408331ea2fd84de81f25fb60d",
	} {
		native := "dns " + strings.ReplaceAll(servers, " ", "\ndns ") + "\n"
		ap := &markerAP{fakeRunner{lan: strings.Replace(nativeGuestLAN, "dns 192.0.2.53\ndns 192.0.2.53\n", native, 1)}}
		if _, err := setGuest(ap, guestAP2, translate.Guest{Restricted: []string{"10.0.0.0/8"}}); err != nil {
			t.Fatal(err)
		}
		if got := markerChain.FindStringSubmatch(ap.rules); got == nil || got[1] != "guest_policy_"+want {
			t.Errorf("%s: marker %v, want %s", servers, got, want)
		}
		if line := "set dns { type ipv4_addr; flags interval; elements = { " + strings.ReplaceAll(servers, " ", ", ") + ", 192.0.2.1 }; }"; !strings.Contains(ap.rules, line) {
			t.Errorf("missing %q", line)
		}
	}
}

func rangesOf(t *testing.T, vs ...string) []netip.Prefix {
	t.Helper()
	ps, err := parseRanges(vs)
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

func TestDisjointRanges(t *testing.T) {
	for in, want := range map[string]string{
		"":                              "",
		"192.168.0.0/16 192.168.5.0/24": "192.168.0.0/16",
		"192.168.5.0/24 192.168.0.0/16": "192.168.0.0/16",
		"192.0.2.0/24 192.0.2.1":        "192.0.2.0/24",
		"192.0.2.0 192.0.2.0/24":        "192.0.2.0/24",
		"192.0.2.1 192.0.2.1/32":        "192.0.2.1",
		"192.0.2.0/24 192.0.2.0/24":     "192.0.2.0/24",
		"192.168.5.7/24":                "192.168.5.0/24",
		"192.168.5.7/24 192.168.5.9":    "192.168.5.0/24",
		// a chain, with others between the two that nest
		"10.0.0.0/8 10.1.0.0/16 10.1.2.0/24 10.200.0.1 11.0.0.0/8": "10.0.0.0/8, 11.0.0.0/8",
		// neighbours are not merged
		"192.0.2.128/25 192.0.2.0/25":                 "192.0.2.0/25, 192.0.2.128/25",
		"203.0.113.6 203.0.113.5":                     "203.0.113.5, 203.0.113.6",
		"10.0.0.0/8 0.0.0.0/0 255.255.255.255":        "0.0.0.0/0",
		"0.0.0.0 255.255.255.255":                     "0.0.0.0, 255.255.255.255",
		"100.64.0.0/10 9.0.0.0/8 224.0.0.0/4 1.1.1.1": "1.1.1.1, 9.0.0.0/8, 100.64.0.0/10, 224.0.0.0/4",
	} {
		if got := nftRanges(disjointRanges(rangesOf(t, strings.Fields(in)...))); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	for _, bad := range []string{"", "bad", "192.0.2.1/33", "192.0.2.1/", "192.0.2.01", "2001:db8::/32", "::ffff:192.0.2.1", "::ffff:192.0.2.0/120", "192.0.2.1-192.0.2.9", "192.0.2.1 }"} {
		if _, err := parseRanges([]string{"192.0.2.0/24", bad}); err == nil {
			t.Errorf("%q was taken", bad)
		}
		if _, err := guestRuleset(guestAP2, translate.Guest{}, []string{"192.0.2.53", bad}, guestLAN{}); err == nil {
			t.Errorf("DNS server %q was taken", bad)
		}
	}
}

// bounds are the first and the last address of p, as numbers.
func bounds(p netip.Prefix) (first, last uint64) {
	a := p.Addr().As4()
	size := uint64(1) << (32 - p.Bits())
	first = uint64(binary.BigEndian.Uint32(a[:])) &^ (size - 1)
	return first, first + size - 1
}

// The reduced list holds the same addresses, sorted and without an overlap.
func TestDisjointRangesProperty(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	for n := range 100000 {
		var in []string
		var orig []netip.Prefix
		for range rnd.Intn(9) {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], rnd.Uint32())
			bits := rnd.Intn(33)
			if len(orig) > 0 {
				p := orig[rnd.Intn(len(orig))]
				switch rnd.Intn(4) {
				case 0: // the same again
					b, bits = p.Addr().As4(), p.Bits()
				case 1: // around it or inside it, with its host bits
					b = p.Addr().As4()
				case 2: // a neighbour
					_, last := bounds(p)
					binary.BigEndian.PutUint32(b[:], uint32(last+1))
					bits = p.Bits()
				}
			}
			p := netip.PrefixFrom(netip.AddrFrom4(b), bits)
			orig = append(orig, p)
			if bits == 32 && rnd.Intn(2) == 0 {
				in = append(in, p.Addr().String())
			} else {
				in = append(in, p.String())
			}
		}
		got := disjointRanges(rangesOf(t, in...))
		if (len(got) == 0) != (len(in) == 0) {
			t.Fatalf("%d: %v became %v", n, in, got)
		}
		probes := []uint64{0, 1<<32 - 1}
		for i, p := range got {
			first, last := bounds(p)
			if p != p.Masked() || !slices.Contains(orig, p) && !slices.ContainsFunc(orig, func(o netip.Prefix) bool { return o.Masked() == p }) {
				t.Fatalf("%d: %v is not a range of %v", n, p, in)
			}
			if i > 0 {
				if _, before := bounds(got[i-1]); before >= first {
					t.Fatalf("%d: %v overlaps or is not sorted: %v", n, in, got)
				}
			}
			probes = append(probes, first, last, first+1<<32-1, last+1)
		}
		for _, p := range orig {
			first, last := bounds(p)
			probes = append(probes, first, last, first+1<<32-1, last+1, first+uint64(rnd.Int63n(int64(last-first+1))))
		}
		for range 4 {
			probes = append(probes, uint64(rnd.Uint32()))
		}
		for _, v := range probes {
			v %= 1 << 32
			in4 := func(p netip.Prefix) bool { first, last := bounds(p); return first <= v && v <= last }
			if slices.ContainsFunc(orig, in4) != slices.ContainsFunc(got, in4) {
				t.Fatalf("%d: %v and %v differ on %#x", n, in, got, v)
			}
		}
	}
}

// overlapAP refuses, like nft, a ruleset with an interval set of which two
// elements that are not the same overlap.
type overlapAP struct{ fakeRunner }

func (o *overlapAP) Run(cmd string) ([]byte, error) {
	if cmd == guestLANScript {
		return o.fakeRunner.Run(cmd)
	}
	for _, line := range strings.Split(o.rules, "\n") {
		_, list, ok := strings.Cut(line, "flags interval; elements = { ")
		if !ok {
			continue
		}
		ps, err := parseRanges(strings.Split(strings.TrimSuffix(list, " }; }"), ", "))
		if err != nil {
			return nil, err
		}
		for i, p := range ps {
			for _, q := range ps[:i] {
				if p != q && p.Overlaps(q) {
					return []byte("conflicting intervals specified"), errors.New("exit status 1")
				}
			}
		}
	}
	return o.fakeRunner.Run(cmd)
}

// Ranges that lie inside others do not keep the guest rules from loading.
func TestSetGuestOverlap(t *testing.T) {
	for name, tc := range map[string]struct {
		g    translate.Guest
		want string
	}{
		"restricted": {translate.Guest{Restricted: []string{"192.168.0.0/16", "192.168.5.0/24"}},
			"set restricted { type ipv4_addr; flags interval; elements = { 192.168.0.0/16 }; }"},
		"restricted host": {translate.Guest{Restricted: []string{"192.0.2.1", "192.0.2.0/24", "192.0.2.0/24"}},
			"set restricted { type ipv4_addr; flags interval; elements = { 192.0.2.0/24 }; }"},
		"pre-allow": {translate.Guest{PreAllow: []string{"192.0.2.0/24", "192.0.2.1"}},
			"set pre_allow { type ipv4_addr; flags interval; elements = { 192.0.2.0/24 }; }"},
		// one range in both sets is no overlap
		"both": {translate.Guest{Restricted: []string{"192.0.2.0/24"}, PreAllow: []string{"192.0.2.1"}},
			"set pre_allow { type ipv4_addr; flags interval; elements = { 192.0.2.1 }; }"},
	} {
		ap := &overlapAP{fakeRunner{lan: nativeGuestLAN}}
		cleared, err := setGuest(ap, guestAP2, tc.g)
		if err != nil || !cleared {
			t.Errorf("%s: cleared = %v, %v", name, cleared, err)
		}
		if !strings.Contains(ap.rules, "\n\t"+tc.want+"\n") || !strings.Contains(ap.rules, "chain guest_policy_") {
			t.Errorf("%s: missing %q in\n%s", name, tc.want, ap.rules)
		}
	}
}
