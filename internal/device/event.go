// SPDX-License-Identifier: GPL-2.0-or-later

package device

import (
	"encoding/json"
	"maps"
	"strings"
	"time"
)

// Event notifications: an inform of its own, outside the regular ones, with
// inform_as_notif, notif_reason "event" and the event in notif_payload
// (docs/internals.md, "Events").

const (
	maxEvents  = 16
	eventAge   = 10 * time.Minute // an older event is dropped: the inform carries no time for it
	eventTries = 3
)

type event struct {
	payload map[string]string
	at      time.Time
	tries   int
}

// eventFields are the fields of a regular inform that a UniFi AP repeats in
// an event inform. The radio, VAP, port and capability fields are not
// among them.
var eventFields = []string{
	"mac", "serial", "model", "model_display", "board_rev", "hash_id",
	"hostname", "bootrom_version", "version", "uptime", "time",
	"inform_url", "inform_ip", "ip", "netmask", "state", "cfgversion", "default",
	"locating", "isolated", "selfrun_beacon", "guest_token", "guest_kicks",
	"inform_min_interval",
}

// Notify queues an event for the controller. Its values are strings, as a
// UniFi AP sends them.
func (x *Session) Notify(payload map[string]string, now time.Time) {
	if len(x.events) < maxEvents {
		x.events = append(x.events, &event{payload: payload, at: now})
	}
}

// takesEvents: the controller's mgmt_cfg names the notif capability.
func (x *Session) takesEvents() bool {
	for _, line := range strings.Split(x.S.MgmtCfg, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "capability="); ok {
			for _, c := range strings.Split(v, ",") {
				if c == "notif" {
					return true
				}
			}
		}
	}
	return false
}

// EventReady reports whether the next inform should be an event. After a
// start and after an event that failed, a regular inform must succeed first,
// so an event the controller refuses never holds up the regular informs.
func (x *Session) EventReady(now time.Time) bool {
	if !x.S.Adopted || !x.takesEvents() {
		x.events = nil
	}
	for len(x.events) > 0 && now.Sub(x.events[0].at) > eventAge {
		x.events = x.events[1:]
	}
	return len(x.events) > 0 && x.eventsOpen
}

// EventPayload builds the inform for the oldest queued event.
func (x *Session) EventPayload(now time.Time) ([]byte, error) {
	extra := maps.Clone(x.lastExtra)
	if up, ok := extra["uptime"].(int64); ok {
		extra["uptime"] = up + int64(now.Sub(x.lastExtraAt).Seconds())
	}
	full, err := x.fields(now, extra)
	if err != nil {
		return nil, err
	}
	m := map[string]any{
		"inform_as_notif": true,
		"notif_reason":    "event",
		"notif_payload":   x.events[0].payload,
	}
	for _, k := range eventFields {
		if v, ok := full[k]; ok {
			m[k] = v
		}
	}
	return json.Marshal(m)
}

// InformDone records whether the controller answered an inform.
func (x *Session) InformDone(wasEvent, ok bool) {
	switch {
	case !wasEvent:
		x.eventsOpen = x.eventsOpen || ok
	case len(x.events) == 0:
		// removed from the controller meanwhile
	case ok:
		x.events = x.events[1:]
	default:
		x.eventsOpen = false
		if x.events[0].tries++; x.events[0].tries >= eventTries {
			x.events = x.events[1:]
		}
	}
}

// KeepImmediate returns whether to inform again right away. The answer to an
// event does not cancel what the regular reply before it asked for.
func (x *Session) KeepImmediate(wasEvent, immediate bool) bool {
	if !wasEvent {
		x.hurry = immediate
	}
	return immediate || x.hurry
}
