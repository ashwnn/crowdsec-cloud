package control

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

func TestAlertNotificationDelivery(t *testing.T) {
	s := newTestStore(t)
	h := newTestHandler(t, s, Config{AlertContextKeys: []string{"target_user"}})
	token := testAgent(t, s, h, "edge")
	now := time.Now()
	body := json.RawMessage(`[{"uuid":"one","scenario":"ssh","source":{"value":"192.0.2.1"},"context":[{"key":"target_user","value":"root"}]}]`)
	if w := request(t, h, http.MethodPost, "/v3/signals", token, body); w.Code != 200 {
		t.Fatalf("signal: %d", w.Code)
	}
	rule := notificationRule{ID: "rule", Events: "alert.new", Destinations: "a,b", Filter: "ssh", Created: now.Add(-time.Minute).Unix()}
	targets := NotificationDestinations{"a": {Kind: "discord"}, "b": {Kind: "slack"}}
	calls := 0
	deliver := func(_ context.Context, _ notificationDestination, e notificationEvent) error {
		calls++
		if e.IP != "192.0.2.1" || e.AlertID != "one" || len(e.Context) != 1 || e.Context[0] != "target_user: root" {
			t.Fatalf("event: %#v", e)
		}
		return nil
	}
	for range 2 {
		if err := s.runEventRule(t.Context(), now, rule, surgeReading{}, targets, deliver); err != nil {
			t.Fatal(err)
		}
	}
	history, err := s.notificationHistory(t.Context())
	if err != nil || calls != 2 || len(history) != 2 || history[0].Status != "sent" {
		t.Fatalf("calls=%d history=%v err=%v", calls, history, err)
	}
}
