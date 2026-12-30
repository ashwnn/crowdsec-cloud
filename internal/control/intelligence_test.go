package control

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestIPIntelligence(t *testing.T) {
	s := newTestStore(t)
	h := newTestHandler(t, s, Config{ConsolePassword: "test-console-passphrase"})
	browser := browserLogin(t, h, "admin", "test-console-passphrase")
	watcher := testAgent(t, s, h, "edge-01")
	w := request(t, h, http.MethodPost, "/v3/signals", watcher, []map[string]any{
		{"uuid": "one", "scenario": "fixture", "source": map[string]string{"ip": "192.0.2.5"}},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("ingest: %d", w.Code)
	}
	stamp := time.Now().Add(time.Hour).Unix()
	mustExec(t, s, "INSERT INTO feed_entries VALUES ('tor-exits', '192.0.2.5', ?)", stamp)
	mustExec(t, s, "INSERT INTO policy VALUES ('ban', '192.0.2.0/24', ?, 'fixture')", stamp)
	path := "/api/console/intelligence/ip/192.0.2.5"
	w = request(t, h, http.MethodGet, path, "", nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous lookup: %d", w.Code)
	}
	w = consoleGet(h, path, browser)
	var got ipIntelligence
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK ||
		got.IP != "192.0.2.5" || got.AlertCount != 1 || got.EngineCount != 1 || got.LastAlert == nil ||
		!got.TorExit || len(got.Feeds) != 1 || len(got.Decisions) != 1 || len(got.Sources) != 0 {
		t.Fatalf("lookup: %d %s (%v)", w.Code, w.Body, err)
	}
	if w := consoleGet(h, "/api/console/intelligence/ip/not-an-ip", browser); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid lookup: %d", w.Code)
	}
}

func TestFeodoIntelligenceSnapshot(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.String() != "/" {
			t.Errorf("snapshot request must not contain the queried address: %s", r.URL)
		}
		if calls.Add(1) == 1 {
			_, _ = w.Write([]byte("# Recommended feed\r\n192.0.2.5\r\n# END 1 entries"))
		} else {
			_, _ = w.Write([]byte("<html>Unexpected HTTP 200</html>"))
		}
	}))
	defer server.Close()
	var cache feodoSnapshot
	now, ip := time.Now(), netip.MustParseAddr("192.0.2.5")
	if got := cache.lookup(ip, now); got.Status != "Unavailable" {
		t.Fatalf("initial: %+v", got)
	}
	cache.refresh(t.Context(), now, server.Client(), server.URL)
	cache.refresh(t.Context(), now.Add(time.Minute), server.Client(), server.URL)
	if got := cache.lookup(ip, now); calls.Load() != 1 || got.Status != "Matched" || got.FetchedAt == nil || got.License != "CC0" {
		t.Fatalf("cached match (%d downloads): %+v", calls.Load(), got)
	}
	later := now.Add(15 * time.Minute)
	cache.refresh(t.Context(), later, server.Client(), server.URL)
	if got := cache.lookup(ip, later); calls.Load() != 2 || got.Status != "Matched" || !got.FetchedAt.Equal(now) {
		t.Fatalf("invalid snapshot replaced last good snapshot: %+v", got)
	}
	if got := cache.lookup(netip.MustParseAddr("192.0.2.6"), later); got.Status != "No Match" {
		t.Fatalf("non-match: %+v", got)
	}
	if got := cache.lookup(ip, now.Add(2*time.Hour)); got.Status != "Stale" {
		t.Fatalf("stale match: %+v", got)
	}
}
