package control

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAlertInvestigation(t *testing.T) {
	s := newTestStore(t)
	h := newTestHandler(t, s, Config{ConsolePassword: "test-console-passphrase", AlertContextKeys: []string{"method"}})
	watcher := testAgent(t, s, h, "edge-01")
	admin := browserLogin(t, h, "admin", "test-console-passphrase")
	batch := make([]map[string]any, 0, 52)
	for i := range 52 {
		batch = append(batch, map[string]any{"uuid": fmt.Sprint(i), "scenario": "=diagnostic", "source": map[string]string{"ip": "192.0.2.5"},
			"context": []map[string]string{{"key": "method", "value": "GET"}, {"key": "secret", "value": "excluded"}}})
	}
	if w := request(t, h, http.MethodPost, "/v3/signals", watcher, batch); w.Code != http.StatusOK {
		t.Fatalf("ingest: %d", w.Code)
	}
	now := time.Now()
	mustExec(t, s, "INSERT INTO feed_entries VALUES ('tor-exits', '192.0.2.5', ?), ('local.fixture', '192.0.2.0/24', ?)", now.Unix()+60, now.Unix()+60)
	mustExec(t, s, "INSERT INTO policy VALUES ('ban', '192.0.2.0/24', ?, 'test')", now.Unix()+60)
	for _, tc := range []struct {
		path string
		size int
		next bool
	}{
		{"alerts?source=192.0.2.0/24", 50, true},
		{"alerts?source=192.0.2.0/24&page=2", 2, false},
		{"alerts?source=198.51.100.0/24", 0, false},
		{"alerts/ip/192.0.2.5", 50, true},
	} {
		w := consoleGet(h, "/api/console/"+tc.path, admin)
		var got struct {
			Alerts           []investigatedAlert
			HasNext, TorExit bool
			Facets           map[string][]alertFacet
			Decisions        []policyRow
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK || len(got.Alerts) != tc.size || got.HasNext != tc.next {
			t.Fatalf("%s: status=%d rows=%d next=%v error=%v", tc.path, w.Code, len(got.Alerts), got.HasNext, err)
		}
		if tc.size > 0 && (len(got.Facets["scenario"]) != 1 || got.Facets["scenario"][0].Count != 52 ||
			len(got.Alerts[0].Context["method"]) != 1 || strings.Contains(w.Body.String(), "excluded")) {
			t.Fatalf("%s: missing facet or unexpected context", tc.path)
		}
		if strings.Contains(tc.path, "/ip/") && (!got.TorExit || len(got.Decisions) == 0 || !strings.Contains(w.Body.String(), "local.fixture")) {
			t.Fatal("IP lookup missing feed membership or decision")
		}
	}
	if w := consoleGet(h, "/api/console/alerts?source=invalid", admin); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid filter: %d", w.Code)
	}
	w := consoleGet(h, "/api/console/alerts/export.csv?source=192.0.2.0/24&page=2", admin)
	if w.Code != http.StatusOK || strings.Count(w.Body.String(), "'=diagnostic") != 52 || strings.Contains(w.Body.String(), "method") {
		t.Fatalf("CSV status=%d, expected all matching rows with formula-safe values and no context", w.Code)
	}
	if err := s.PruneAlerts(t.Context(), now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM signal_context").Scan(&count); err != nil || count != 0 {
		t.Fatalf("pruned context: %d, %v", count, err)
	}
}
