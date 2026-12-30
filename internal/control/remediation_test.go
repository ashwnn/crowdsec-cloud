package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestRemediationTrend(t *testing.T) {
	s := newTestStore(t)
	h := newTestHandler(t, s, Config{ConsolePassword: "test-console-passphrase"})
	testAgent(t, s, h, "gateway")
	admin := browserLogin(t, h, "admin", "test-console-passphrase")
	start := time.Now().UTC().Truncate(24 * time.Hour).Add(-24 * time.Hour).Unix()
	if _, err := s.db.Exec(`INSERT INTO engine_tags(machine, tag) VALUES ('gateway','home')`); err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int64{60, 360, 3600} {
		if _, err := s.db.Exec(`INSERT INTO remediation_windows VALUES ('gateway','fw',?,300,'local','packet',7,80)`, start+offset); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		span, step int64
		scope      string
		buckets    int
		total      float64
	}{
		{3600, 300, "&tag=home", 2, 14},
		{86400, 3600, "&machine=gateway", 2, 21},
		{7 * 86400, 86400, "", 1, 21},
		{86400, 3600, "&tag=unknown", 0, 0},
	} {
		path := fmt.Sprintf("/api/console/remediation?from=%d&to=%d%s", start, start+tc.span, tc.scope)
		w := consoleGet(h, path, admin)
		var result struct {
			Range        consoleRange
			Tags         []string
			Trend, Daily []struct {
				Day   int64
				Value float64
			}
		}
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		var total float64
		for i, p := range result.Trend {
			if p.Day != start+int64(i)*tc.step {
				t.Fatalf("%s: unexpected bucket %d", path, p.Day)
			}
			total += p.Value
		}
		if result.Range.Step != tc.step || len(result.Trend) != tc.buckets || total != tc.total ||
			len(result.Tags) != 1 || result.Tags[0] != "home" ||
			(tc.total > 0 && (len(result.Daily) != 1 || result.Daily[0].Value != tc.total)) {
			t.Fatalf("%s: %+v", path, result)
		}
	}
}

func TestRemediationAnalyticsAndNotificationRules(t *testing.T) {
	s := newTestStore(t)
	d, err := ParseNotificationDestinations(`{"ops":{"kind":"webhook","url":"https://example.net/surge"}}`)
	if err != nil {
		t.Fatal(err)
	}
	h := newTestHandler(t, s, Config{ConsolePassword: "test-console-passphrase", Notifications: d})
	engine := testAgent(t, s, h, "edge")
	admin := browserLogin(t, h, "admin", "test-console-passphrase")
	now := time.Now()
	bucket := now.Add(-5 * time.Minute).Truncate(time.Hour).Add(-time.Hour)
	for hour := -6; hour <= 0; hour++ {
		blocked := 10
		if hour == 0 {
			blocked = 100
		}
		body := fmt.Sprintf(`{"remediation_components":[{"name":"fw","metrics":[{"meta":{"utc_now_timestamp":%d,"window_size_seconds":300},"items":[{"name":"dropped","unit":"packet","value":%d,"labels":{"origin":"CAPI"}},{"name":"processed","unit":"packet","value":400}]}]}]}`, bucket.Add(time.Duration(hour)*time.Hour+time.Minute).Unix(), blocked)
		for range 2 {
			w := request(t, h, http.MethodPost, "/v3/usage-metrics", engine, json.RawMessage(body))
			if w.Code != 200 {
				t.Fatalf("usage metrics: %d %s", w.Code, w.Body)
			}
		}
	}
	w := consoleGet(h, "/api/console/remediation", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"Origin":"CAPI","Unit":"packet","Dropped":160`) ||
		!strings.Contains(w.Body.String(), `"Processed":2800`) || !strings.Contains(w.Body.String(), `"surging":true`) ||
		!strings.Contains(w.Body.String(), `"Label":"packet","Value":`) {
		t.Fatalf("remediation: %d %s", w.Code, w.Body)
	}
	w = consoleGet(h, "/api/console/remediation?tag=not-assigned", admin)
	if w.Code != 200 || strings.Contains(w.Body.String(), `"Label":"packet"`) {
		t.Fatalf("tag filter: %d %s", w.Code, w.Body)
	}
	w = consoleGet(h, "/api/console/stack-health", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"Name":"fw"`) || !strings.Contains(w.Body.String(), `"Engine":"edge"`) {
		t.Fatalf("stack health: %d %s", w.Code, w.Body)
	}
	w = consolePost(h, "/api/console/notifications", admin, url.Values{"csrf": {consoleCSRF(admin.Value)},
		"operation": {"add"}, "name": {"Network surge"}, "destination": {"ops"}, "minimum": {"50"}})
	if w.Code != 204 {
		t.Fatalf("new notification rule: %d %s", w.Code, w.Body)
	}
	w = consoleGet(h, "/api/console/notifications", admin)
	if w.Code != 200 || strings.Contains(w.Body.String(), "example.net") || !strings.Contains(w.Body.String(), "Network surge") {
		t.Fatalf("public rule metadata: %d %s", w.Code, w.Body)
	}
	calls := 0
	for range 3 {
		err := s.runNotifications(t.Context(), now, d, func(_ context.Context, destination notificationDestination, event surgeReading) error {
			calls++
			if event.Baseline != 10 || event.Hours != 6 || event.Blocked != 100 || destination.Kind != "webhook" {
				t.Fatalf("unexpected event: %+v, destination kind %q", event, destination.Kind)
			}
			if calls == 1 {
				return errors.New("temporary error")
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 {
		t.Fatalf("deliveries: %d; want one retry and no repeat after success", calls)
	}
}

type notificationTransport func(*http.Request) (*http.Response, error)

func (f notificationTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNotificationDestinationAdapters(t *testing.T) {
	config, err := ParseNotificationDestinations(`{
		"slack":{"kind":"slack","url":"https://hooks.slack.com/services/test"},
		"discord":{"kind":"discord","url":"https://discord.com/api/webhooks/test"},
		"webhook":{"kind":"webhook","url":"https://example.net/test"},
		"smtp":{"kind":"smtp","address":"smtp.example.net:465","from":"cloud@example.net","to":"ops@example.net"}}
	`)
	if err != nil {
		t.Fatal(err)
	}
	for kind, destination := range config {
		t.Run(kind, func(t *testing.T) {
			called := false
			client := &http.Client{Transport: notificationTransport(func(r *http.Request) (*http.Response, error) {
				called = true
				var payload map[string]any
				if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" ||
					json.NewDecoder(r.Body).Decode(&payload) != nil {
					t.Fatal("invalid HTTP payload")
				}
				key := map[string]string{"slack": "text", "discord": "embeds", "webhook": "event"}[kind]
				if len(key) == 0 || payload[key] == nil {
					t.Fatalf("missing notification field %q", key)
				}
				return &http.Response{StatusCode: 204, Body: io.NopCloser(strings.NewReader(""))}, nil
			})}
			err := deliverNotification(t.Context(), destination, surgeReading{Blocked: 100}, client, func(_ context.Context, d notificationDestination, message string) error {
				called = true
				if kind != "smtp" || d.To != "ops@example.net" || !strings.Contains(message, "100 packets blocked") {
					t.Fatal("invalid SMTP notification")
				}
				return nil
			})
			if !called || err != nil {
				t.Fatalf("delivery: called=%v, error=%v", called, err)
			}
		})
	}
	for _, value := range []string{"127.0.0.1", "169.254.169.254", "100.64.1.1", "::ffff:10.1.1.1", "64:ff9b::a00:1"} {
		if notificationPublicIP(netip.MustParseAddr(value)) {
			t.Fatalf("allowed nonpublic address %s", value)
		}
	}
}
