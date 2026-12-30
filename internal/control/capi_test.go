package control

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func testAgent(t *testing.T, s *Store, h http.Handler, name string) string {
	t.Helper()
	password, err := s.Provision(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	return loginToken(t, h, name, password)
}

func mustExec(t *testing.T, s *Store, q string, args ...any) {
	t.Helper()
	if _, err := s.db.ExecContext(t.Context(), q, args...); err != nil {
		t.Fatal(err)
	}
}

func TestIngestCAPI(t *testing.T) {
	s := newTestStore(t)
	h := newTestHandler(t, s, Config{})
	token := testAgent(t, s, h, "edge-01")
	var body bytes.Buffer
	zip := gzip.NewWriter(&body)
	_, _ = zip.Write([]byte(`[{"uuid":"one","machine_id":"untrusted","scenario":"test","source":{"ip":"::ffff:192.0.2.7"},"context":[{"key":"ignored","value":"private"}]}]`))
	if err := zip.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		r := httptest.NewRequest(http.MethodPost, "/v3/signals", bytes.NewReader(body.Bytes()))
		r.Header.Set("Content-Encoding", "gzip")
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("signal: %d %s", w.Code, w.Body)
		}
	}
	var count int
	var machine, value string
	err := s.db.QueryRow("SELECT COUNT(*), machine, value FROM signals").Scan(&count, &machine, &value)
	if err != nil || count != 1 || machine != "edge-01" || value != "192.0.2.7" {
		t.Fatalf("stored signal: count=%d, machine=%q, value=%q, err=%v", count, machine, value, err)
	}
	for _, path := range []string{"/v3/metrics/", "/v3/usage-metrics"} {
		if w := request(t, h, http.MethodPost, path, "", map[string]any{}); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s: unauthenticated status %d", path, w.Code)
		}
		if w := request(t, h, http.MethodPost, path, token, map[string]string{"protocol": "test"}); w.Code != http.StatusOK {
			t.Fatalf("%s: authenticated status %d", path, w.Code)
		}
	}
	if err := s.db.QueryRow("SELECT COUNT(*) FROM metrics WHERE machine = ?", machine).Scan(&count); err != nil || count != 2 {
		t.Fatalf("stored metrics: %d %v", count, err)
	}
}

func readStream(t *testing.T, h http.Handler, token, query string) streamResponse {
	t.Helper()
	w := request(t, h, http.MethodGet, "/v3/decisions/stream"+query, token, nil)
	var got streamResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
		t.Fatalf("stream: %d %s", w.Code, w.Body)
	}
	return got
}

func TestStreamSnapshotsAndLists(t *testing.T) {
	s := newTestStore(t)
	base, err := ParseBaseURL("https://capi.example.test")
	if err != nil {
		t.Fatal(err)
	}
	h := newTestHandler(t, s, Config{PublicURL: base})
	token := testAgent(t, s, h, "edge-01")
	expiry := time.Now().Add(time.Hour).Unix()
	mustExec(t, s, "INSERT INTO policy VALUES ('ban', '192.0.2.7', ?, 'test')", expiry)
	mustExec(t, s, "INSERT INTO policy VALUES ('allow', '192.0.2.8', ?, 'test')", expiry)
	mustExec(t, s, "INSERT INTO feed_entries VALUES ('spamhaus-drop', '198.51.100.0/24', ?), ('tor-exits', '203.0.113.5', ?)", expiry, expiry)
	start := readStream(t, h, token, "?startup=true")
	if len(start.New) != 1 || start.New[0].Decisions[0].Value != "192.0.2.7" {
		t.Fatalf("unexpected snapshot: %+v", start.New)
	}
	if _, err := time.ParseDuration(start.New[0].Decisions[0].Duration); err != nil {
		t.Fatal(err)
	}
	checkLinks(t, h, token, start.Links)
	if delta := readStream(t, h, token, ""); len(delta.New) != 0 || len(delta.Deleted) != 0 {
		t.Fatalf("unexpected delta: %+v %+v", delta.New, delta.Deleted)
	}
	if delta := readStream(t, h, token, "?community_pull=false&additional_pull=false"); len(delta.Deleted) != 1 || len(delta.Links.Blocklists) != 0 {
		t.Fatalf("opt-out ignored")
	}
	if delta := readStream(t, h, token, ""); len(delta.New) != 1 {
		t.Fatalf("re-enabled decision not delivered")
	}
	mustExec(t, s, "DELETE FROM policy WHERE action = 'ban'")
	for range 2 {
		delta := readStream(t, h, token, "")
		if len(delta.Deleted) != 1 || delta.Deleted[0].Decisions[0] != "192.0.2.7" {
			t.Fatalf("missing deletion: %+v", delta.Deleted)
		}
	}
	other := testAgent(t, s, h, "edge-02")
	if delta := readStream(t, h, other, ""); len(delta.Deleted) != 0 {
		t.Fatalf("other watcher received a machine-specific deletion")
	}
}

func checkLinks(t *testing.T, h http.Handler, token string, links listLinks) {
	t.Helper()
	if len(links.Blocklists) != 2 || len(links.Allowlists) != 1 {
		t.Fatalf("wrong link counts: %d %d", len(links.Blocklists), len(links.Allowlists))
	}
	for _, tc := range []struct{ raw, contains string }{
		{links.Blocklists[0].URL, ""},
		{links.Blocklists[1].URL, "198.51.100.0/24\n"},
		{links.Allowlists[0].URL, `"value":"192.0.2.8"`},
	} {
		w := request(t, h, http.MethodGet, tc.raw, "", nil)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), tc.contains) || strings.Contains(w.Body.String(), "203.0.113.5") {
			t.Fatalf("unexpected list: %d %q", w.Code, w.Body)
		}
	}
	u, err := url.Parse(links.Allowlists[0].URL)
	if err != nil {
		t.Fatal(err)
	}
	if w := request(t, h, http.MethodGet, "/v3/decisions/stream", u.Query().Get("key"), nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("list credential accepted as watcher token")
	}
	if w := request(t, h, http.MethodGet, "/v3/lists/allow", token, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned link accepted")
	}
}
