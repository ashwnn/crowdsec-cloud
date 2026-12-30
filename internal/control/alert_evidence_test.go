package control

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestAlertEvidence(t *testing.T) {
	s := newTestStore(t)
	h := newTestHandler(t, s, Config{ConsolePassword: "test-console-passphrase", AlertContextKeys: []string{"path"}})
	token := testAgent(t, s, h, "edge")
	body := json.RawMessage(`[
		{"uuid":"detail","scenario":"ssh","scenario_version":"1.2","scenario_hash":"abc",
		"simulated":false,"events_count":4,"capacity":3,"leakspeed":"1s","start_at":"2026-01-01T00:00:00Z",
		"source":{"scope":"Ip","value":"192.0.2.1","cn":"US","as_number":"AS64500","as_name":"Example"},
		"context":[{"key":"path","value":"/login"},{"key":"secret","value":"discard"}],
		"labels":{"service":"ssh"},"decisions":[{"origin":"crowdsec","type":"ban","duration":"1h"}]},
		{"uuid":"related","scenario":"ssh","source":{"value":"192.0.2.0/24"}}]`)
	if w := request(t, h, http.MethodPost, "/v3/signals", token, body); w.Code != 200 {
		t.Fatalf("ingest: %d %s", w.Code, w.Body)
	}
	admin := browserLogin(t, h, "admin", "test-console-passphrase")
	if w := consoleGet(h, "/api/console/alerts", admin); w.Code != 200 || strings.Count(w.Body.String(), `"Country":"US"`) != 1 {
		t.Fatalf("expected one signal with a country: %s", w.Body)
	}
	w := consoleGet(h, "/api/console/alerts/detail?machine=edge&id=detail", admin)
	for _, part := range []string{`"country":"US"`, `"asn":64500`, `"scenario_version":"1.2"`, `"simulated":false`,
		`"events_count":4`, `"origin":"crowdsec"`, `"path":["/login"]`, `"ID":"related"`, `"service":"ssh"`} {
		if w.Code != 200 || !strings.Contains(w.Body.String(), part) || strings.Contains(w.Body.String(), "discard") {
			t.Fatalf("missing %s or leaked unselected context: %d %s", part, w.Code, w.Body)
		}
	}
	w = consoleGet(h, "/api/console/alerts/scenario?scenario=ssh", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"value":"edge","count":2`) {
		t.Fatalf("scenario: %d %s", w.Code, w.Body)
	}
	w = consoleGet(h, "/api/console/alerts/groups?sort=scenario", admin)
	for _, part := range []string{`"Value":"192.0.2.1"`, `"ASName":"Example"`, `"value":"path: /login","count":1`, `"Reputation":"Suspicious"`} {
		if w.Code != 200 || !strings.Contains(w.Body.String(), part) || strings.Contains(w.Body.String(), "discard") {
			t.Fatalf("groups missing %s or leaked context: %d %s", part, w.Code, w.Body)
		}
	}
}
