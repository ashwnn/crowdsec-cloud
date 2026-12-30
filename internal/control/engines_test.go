package control

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestEngineLifecycleAndDelivery(t *testing.T) {
	s := newTestStore(t)
	base, _ := ParseBaseURL("https://cloud.example.test")
	h := newTestHandler(t, s, Config{PublicURL: base, ConsolePassword: "test-console-passphrase"})
	first := testAgent(t, s, h, "edge-01")
	second := testAgent(t, s, h, "edge-02")
	admin := browserLogin(t, h, "admin", "test-console-passphrase")
	update := func(op string, form url.Values, status int) map[string]string {
		t.Helper()
		form.Set("csrf", consoleCSRF(admin.Value))
		form.Set("operation", op)
		w := consolePost(h, "/api/console/fleet/edge-01", admin, form)
		if w.Code != status {
			t.Fatalf("%s: %d want %d: %s", op, w.Code, status, w.Body)
		}
		if status == http.StatusOK {
			return consoleAPIFields(t, w)
		}
		return nil
	}
	update("edit", url.Values{"name": {"Edge"}, "tags": {"office"}}, 200)
	update("ban.save", url.Values{"tag": {"office"}, "value": {"192.0.2.50"}, "duration": {"1h"}, "reason": {"test"}}, 200)
	now := time.Now().Unix()
	mustExec(t, s, "INSERT INTO feed_snapshots VALUES ('local.fixture', ?, '{}')", now)
	mustExec(t, s, "INSERT INTO feed_entries VALUES ('local.fixture', '198.51.100.0/24', ?)", now+3600)
	update("feed.add", url.Values{"value": {"local.fixture"}}, 200)
	check := func(token string, targeted bool) string {
		t.Helper()
		res := request(t, h, http.MethodGet, "/v3/decisions/stream?startup=true", token, nil)
		if res.Code != 200 || strings.Contains(res.Body.String(), "192.0.2.50") != targeted {
			t.Fatalf("targeted stream: status %d, expected targeted=%v", res.Code, targeted)
		}
		var stream streamResponse
		if err := json.Unmarshal(res.Body.Bytes(), &stream); err != nil {
			t.Fatal(err)
		}
		for _, link := range stream.Links.Blocklists {
			if link.Scope != "range" {
				continue
			}
			u, _ := url.Parse(link.URL)
			w := request(t, h, http.MethodGet, u.RequestURI(), "", nil)
			if w.Code != 200 || strings.Contains(w.Body.String(), "198.51.100.0/24") != targeted {
				t.Fatalf("targeted feed: status %d, expected targeted=%v", w.Code, targeted)
			}
			return u.RequestURI()
		}
		t.Fatal("missing range list")
		return ""
	}
	staleLink := check(first, true)
	check(second, false)
	update("feed.remove", url.Values{"value": {"local.fixture"}}, 200)
	if w := request(t, h, http.MethodGet, staleLink, "", nil); w.Code != 200 || w.Body.Len() != 0 {
		t.Fatalf("a removed subscription did not stop distribution: %d", w.Code)
	}
	check(second, false)
	update("delete", url.Values{}, 400)
	update("revoke", url.Values{}, 200)
	if w := request(t, h, http.MethodGet, "/v3/decisions/stream", first, nil); w.Code != 401 {
		t.Fatalf("revoked bearer: %d", w.Code)
	}
	if w := request(t, h, http.MethodGet, staleLink, "", nil); w.Code != 401 {
		t.Fatalf("revoked list link: %d", w.Code)
	}
	yaml := update("rotate", url.Values{}, 200)["credentials"]
	password := strings.Trim(strings.TrimSpace(strings.Split(yaml, "password: ")[1]), `"`)
	if w := request(t, h, http.MethodPost, "/v3/watchers/login", "", watcherRequest{MachineID: "edge-01", Password: password}); w.Code != 200 {
		t.Fatalf("rotated credential: %d", w.Code)
	}
	update("archive", url.Values{}, 200)
	update("delete", url.Values{}, 200)
	if w := consoleGet(h, "/api/console/fleet/edge-01", admin); w.Code != 404 {
		t.Fatalf("deleted detail: %d", w.Code)
	}
}
