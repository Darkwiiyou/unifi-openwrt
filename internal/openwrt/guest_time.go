// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"errors"
	"time"
)

// Only issue whole seconds that still fit in the controller's grant.
func guestSeconds(ttl time.Duration) (int64, error) {
	if ttl < time.Second {
		return 0, errors.New("guest grant expired or too short")
	}
	return int64(ttl / time.Second), nil
}
