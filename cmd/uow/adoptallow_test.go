// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"flag"
	"slices"
	"testing"
)

// Who may always log in on the adoption port. The default of -console must
// not let 192.168.1.1 in on a network whose controller is elsewhere.
func TestAdoptAllow(t *testing.T) {
	const (
		defConsole = "192.168.1.1"
		defURL     = "http://192.168.1.1:8080/inform"
		customURL  = "http://192.0.2.10:8080/inform"
		apIP       = "192.0.2.50"
	)
	for _, tc := range []struct {
		name            string
		args            []string
		informURL, apIP string
		want            []string
	}{
		{"default console, default inform URL", nil, defURL, apIP, []string{defConsole, apIP}},
		{"default console, custom inform URL", nil, customURL, apIP, []string{"192.0.2.10", apIP}},
		{"console given", []string{"-console", "198.51.100.7"}, customURL, apIP, []string{"198.51.100.7", "192.0.2.10", apIP}},
		{"console given as its default", []string{"-console", defConsole}, customURL, apIP, []string{defConsole, "192.0.2.10", apIP}},
		{"console given, same as the inform host", []string{"-console", "192.0.2.10"}, customURL, apIP, []string{"192.0.2.10", apIP}},
		{"console and another flag given", []string{"-console", "198.51.100.7", "-other", "x"}, customURL, apIP, []string{"198.51.100.7", "192.0.2.10", apIP}},
		{"another flag given", []string{"-other", "x"}, customURL, apIP, []string{"192.0.2.10", apIP}},
		{"inform URL with a host name", nil, "http://unifi.example:8080/inform", apIP, []string{"unifi.example", apIP}},
		{"inform URL without a host", nil, "/inform", apIP, []string{apIP}},
		{"bad inform URL", nil, "http://[::1", apIP, []string{apIP}},
		{"no snapshot", nil, customURL, "", []string{"192.0.2.10"}},
	} {
		fs := flag.NewFlagSet("uow", flag.ContinueOnError)
		console := fs.String("console", defConsole, "")
		fs.String("other", "", "")
		if err := fs.Parse(tc.args); err != nil {
			t.Fatal(err)
		}
		if got := adoptAllow(flagGiven(fs, "console"), *console, tc.informURL, tc.apIP); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
