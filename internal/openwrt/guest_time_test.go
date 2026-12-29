// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"testing"
	"time"
)

func TestGuestSeconds(t *testing.T) {
	for _, tc := range []struct {
		ttl  time.Duration
		want int64
	}{
		{-time.Second, 0}, {0, 0}, {999 * time.Millisecond, 0}, {time.Second, 1}, {59500 * time.Millisecond, 59}, {time.Minute, 60}, {time.Hour, 3600},
	} {
		got, err := guestSeconds(tc.ttl)
		if got != tc.want || (err != nil) != (tc.want == 0) {
			t.Errorf("%v gave %d, %v", tc.ttl, got, err)
		}
	}
}
