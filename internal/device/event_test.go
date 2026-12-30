// SPDX-License-Identifier: GPL-2.0-or-later

package device

import (
	"encoding/json"
	"maps"
	"slices"
	"testing"
	"time"
)

func radarEvent(channel string) map[string]string {
	return map[string]string{"event_string": "EVT_AP_RadarDetected", "vap": "ath1", "channel": channel, "freq": "5260"}
}

func eventSession(t *testing.T) *Session {
	x := newSession(t)
	x.S.Adopted, x.S.Key = true, newKey
	x.S.MgmtCfg = "capability=notif,notif-assoc-stat\ncfgversion=1111222233334444\n"
	x.S.CfgVersion, x.S.HashID, x.S.GuestToken = "1111222233334444", "0123456789abcdef", "AB"
	x.WifiCaps, x.FWCaps = 1, 1
	return x
}

func TestEventPayload(t *testing.T) {
	x := eventSession(t)
	reads := 0
	x.Extra = func() map[string]any {
		reads++
		return map[string]any{"uptime": int64(5000), "ip": "192.0.2.7", "netmask": "255.255.255.0",
			"radio_table": []any{1}, "radio_table_stats": []any{1}, "vap_table": []any{1}, "sys_stats": 1, "num_sta": 3}
	}
	now := time.Unix(1_800_000_000, 0)
	x.Boot = now
	x.Notify(radarEvent("52"), now)
	if x.EventReady(now) {
		t.Fatal("event before the first regular inform")
	}
	if _, err := x.Payload(now); err != nil {
		t.Fatal(err)
	}
	x.InformDone(false, true)
	now = now.Add(4 * time.Second)
	if !x.EventReady(now) {
		t.Fatal("event not ready")
	}
	x.S.CfgVersion = "5555" // a reply in between
	js, err := x.EventPayload(now)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(js, &m); err != nil {
		t.Fatal(err)
	}
	if m["inform_as_notif"] != true || m["notif_reason"] != "event" {
		t.Errorf("not marked as an event: %s", js)
	}
	got, _ := m["notif_payload"].(map[string]any)
	if want := map[string]any{"event_string": "EVT_AP_RadarDetected", "vap": "ath1", "channel": "52", "freq": "5260"}; !maps.Equal(got, want) {
		t.Errorf("notif_payload %v, want %v", got, want)
	}
	if m["uptime"] != 5004.0 || m["ip"] != "192.0.2.7" || m["cfgversion"] != "5555" || m["default"] != false {
		t.Errorf("uptime=%v ip=%v cfgversion=%v default=%v", m["uptime"], m["ip"], m["cfgversion"], m["default"])
	}
	for k := range m {
		if !slices.Contains(eventFields, k) && k != "inform_as_notif" && k != "notif_reason" && k != "notif_payload" {
			t.Errorf("field %q does not belong in an event", k)
		}
	}
	if reads != 1 {
		t.Errorf("the AP was read %d times, want 1", reads)
	}
	x.InformDone(true, true)
	if x.EventReady(now) {
		t.Error("sent twice")
	}
	js, _ = x.Payload(now)
	m = nil
	json.Unmarshal(js, &m)
	if _, ok := m["inform_as_notif"]; ok || m["vap_table"] == nil {
		t.Errorf("the next regular inform: %s", js)
	}
}

// A controller that refuses the event still gets every regular inform.
func TestEventRetries(t *testing.T) {
	x := eventSession(t)
	now := time.Unix(1_800_000_000, 0)
	x.InformDone(false, true)
	x.Notify(radarEvent("52"), now)
	sent := 0
	for i := 0; i < 10; i++ {
		if !x.EventReady(now) {
			x.InformDone(false, true)
			continue
		}
		sent++
		x.InformDone(true, false)
		if x.EventReady(now) {
			t.Fatal("two events in a row after a failure")
		}
	}
	if sent != eventTries {
		t.Errorf("sent %d times, want %d", sent, eventTries)
	}
}

func TestEventDropped(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for name, change := range map[string]func(x *Session, now *time.Time){
		"not adopted":               func(x *Session, _ *time.Time) { x.S.Adopted = false },
		"no notif capability":       func(x *Session, _ *time.Time) { x.S.MgmtCfg = "capability=notif-assoc-stat\n" },
		"older than eventAge":       func(_ *Session, now *time.Time) { *now = now.Add(eventAge + time.Second) },
		"no mgmt_cfg from UniFi":    func(x *Session, _ *time.Time) { x.S.MgmtCfg = "" },
		"no answer since the start": func(x *Session, _ *time.Time) { x.eventsOpen = false },
	} {
		x, at := eventSession(t), now
		x.InformDone(false, true)
		x.Notify(radarEvent("52"), at)
		if !x.EventReady(at) {
			t.Fatalf("%s: not ready before the change", name)
		}
		change(x, &at)
		if x.EventReady(at) {
			t.Errorf("%s: still sent", name)
		}
	}
	x := eventSession(t)
	for i := 0; i < maxEvents+5; i++ {
		x.Notify(radarEvent("52"), now)
	}
	if len(x.events) != maxEvents {
		t.Errorf("%d events queued", len(x.events))
	}
}
