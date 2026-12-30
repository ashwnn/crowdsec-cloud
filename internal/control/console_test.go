package control

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestConsoleAnalytics(t *testing.T) {
	s := newTestStore(t)
	h := newTestHandler(t, s, Config{ConsolePassword: "test-console-passphrase"})
	watcher := testAgent(t, s, h, "edge-01")
	now := time.Now().UTC()
	pull := now.Add(-time.Minute)
	for _, m := range []struct {
		path    string
		payload map[string]any
	}{
		{"/v3/metrics", map[string]any{"bouncers": []map[string]string{{"custom_name": "edge-fw", "name": "firewall", "last_pull": pull.Format(time.RFC3339)}}}},
		{"/v3/usage-metrics", map[string]any{"remediation_components": []map[string]any{{"name": "edge-fw", "type": "firewall", "last_pull": pull.Unix()}}}},
	} {
		if w := request(t, h, http.MethodPost, m.path, watcher, m.payload); w.Code != http.StatusOK {
			t.Fatalf("metrics %s: %d", m.path, w.Code)
		}
	}
	mustExec(t, s, "INSERT INTO signals VALUES ('edge-01', 'alert', '192.0.2.1', 'ssh-bf', ?)", now.Unix())
	mustExec(t, s, "INSERT INTO signal_source_metadata VALUES ('edge-01', 'alert', 'US', 13335)")
	mustExec(t, s, "INSERT INTO policy VALUES ('ban', '192.0.2.1', ?, 'manual')", now.Unix()+3600)
	var snapshot feedSnapshot
	for i := range 28 {
		snapshot.values = append(snapshot.values, fmt.Sprintf("198.51.100.%02d", i+10))
	}
	if _, err := s.replaceFeed(t.Context(), "local.lab", snapshot, now.AddDate(0, 0, -1), 48*time.Hour); err != nil {
		t.Fatal(err)
	}
	snapshot.values = append(snapshot.values, "192.0.2.1")
	if _, err := s.replaceFeed(t.Context(), "local.lab", snapshot, now, 48*time.Hour); err != nil {
		t.Fatal(err)
	}
	stats, err := s.overviewWindow(t.Context(), now, now.Unix()-86400, now.Unix()+1)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Signals != 1 || stats.Origins.Total != 29 || stats.Origins.Parts[0].Count != 1 || stats.Origins.Parts[2].Count != 28 {
		t.Fatalf("unexpected volume or origin totals: %d %+v", stats.Signals, stats.Origins)
	}
	for _, route := range []struct {
		path string
		want []string
	}{
		{"/api/console/overview", []string{`"scenario":"ssh-bf","count":1`, "United States of America", `"Name":"Feed","Count":28`}},
		{"/api/console/fleet", []string{`"Age":"fresh"`, `"Trend":"2,`}},
		{"/api/console/topology", []string{`"Bouncers":1`, "edge-fw · firewall", `M690`}},
		{"/api/console/feeds?feed=local.lab&q=198.51.100.&page=2", []string{`"Number":2`, `"Previous":1`, "198.51.100.37"}},
	} {
		admin := browserLogin(t, h, "admin", "test-console-passphrase")
		r := httptest.NewRequest(http.MethodGet, route.path, nil)
		r.AddCookie(admin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Errorf("%s: status %d", route.path, w.Code)
		}
		if !json.Valid(w.Body.Bytes()) {
			t.Errorf("%s did not return valid JSON", route.path)
		}
		for _, want := range route.want {
			if !strings.Contains(w.Body.String(), want) {
				t.Errorf("%s missing %q", route.path, want)
			}
		}
	}
}

func TestConsole(t *testing.T) {
	s := newTestStore(t)
	if w := request(t, newTestHandler(t, s, Config{}), http.MethodGet, "/console/", "", nil); w.Code != http.StatusNotFound {
		t.Fatalf("disabled console: %d", w.Code)
	}
	h := newTestHandler(t, s, Config{ConsolePassword: "test-console-passphrase"})
	watcher := testAgent(t, s, h, "edge-01")
	if w := request(t, h, http.MethodGet, "/api/console/overview", watcher, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("console accepted watcher credentials: %d", w.Code)
	}
	if w := request(t, h, http.MethodPost, "/v3/metrics/", watcher, map[string]any{}); w.Code != http.StatusOK {
		t.Fatalf("metrics: %d", w.Code)
	}
	now := time.Now().Unix()
	mustExec(t, s, "INSERT INTO signals VALUES ('edge-01', 'one', '192.0.2.7', '<script>', ?)", now)
	mustExec(t, s, "INSERT INTO feed_entries VALUES ('tor-exits', '192.0.2.7', ?)", now+60)
	r := httptest.NewRequest(http.MethodGet, "/api/console/overview", nil)
	r.AddCookie(browserLogin(t, h, "admin", "test-console-passphrase"))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("console: %d", w.Code)
	}
	for _, expected := range []string{"Reporting", "edge-01", "192.0.2.7", `\u003cscript\u003e`, `"Exit":true`} {
		if !strings.Contains(w.Body.String(), expected) {
			t.Errorf("console missing %q", expected)
		}
	}
}

func consolePost(h http.Handler, path string, cookie *http.Cookie, form url.Values) *httptest.ResponseRecorder {
	fields := make(map[string]string)
	for key := range form {
		if key != "csrf" {
			fields[key] = form.Get(key)
		}
	}
	body, err := json.Marshal(fields)
	if err != nil {
		panic(err)
	}
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", form.Get("csrf"))
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func browserLogin(t *testing.T, h http.Handler, username, password string) *http.Cookie {
	t.Helper()
	page := request(t, h, http.MethodGet, "/api/console/login", "", nil)
	if got := page.Header().Get("Referrer-Policy"); got != "same-origin" {
		t.Fatalf("login referrer policy: %q", got)
	}
	if cookies := page.Result().Cookies(); len(cookies) == 1 {
		login := cookies[0]
		w := consolePost(h, "/api/console/login", login, url.Values{"csrf": {consoleCSRF(login.Value)}, "username": {username}, "password": {password}})
		if w.Code == http.StatusNoContent {
			for _, c := range w.Result().Cookies() {
				if c.Name == "__Host-cc_session" && c.Secure && c.HttpOnly && c.SameSite == http.SameSiteStrictMode {
					return c
				}
			}
		}
		t.Fatalf("sign-in: status %d", w.Code)
	}
	t.Fatalf("no login cookie, status %d", page.Code)
	return nil
}

func TestConsolePrivileges(t *testing.T) {
	s := newTestStore(t)
	h := newTestHandler(t, s, Config{ConsolePassword: "test-console-passphrase"})
	admin := browserLogin(t, h, "admin", "test-console-passphrase")
	form := url.Values{"operation": {"user.create"}, "username": {"observer"}, "role": {"viewer"}, "password": {"test-viewer-passphrase"}}
	if w := consolePost(h, "/api/console/settings", admin, form); w.Code != http.StatusForbidden {
		t.Fatalf("admin write without csrf: %d", w.Code)
	}
	form.Set("csrf", consoleCSRF(admin.Value))
	if w := consolePost(h, "/api/console/settings", admin, form); w.Code != http.StatusOK {
		t.Fatalf("admin write: %d", w.Code)
	}
	viewer := browserLogin(t, h, "observer", "test-viewer-passphrase")
	form.Set("csrf", consoleCSRF(viewer.Value))
	if w := consolePost(h, "/api/console/settings", viewer, form); w.Code != http.StatusForbidden {
		t.Fatalf("viewer write: %d", w.Code)
	}
	token, err := s.createAutomationToken(t.Context(), "admin", "health check")
	if err != nil {
		t.Fatal(err)
	}
	if w := request(t, h, http.MethodGet, "/api/v1/automation/status", token, nil); w.Code != http.StatusOK {
		t.Fatalf("automation auth: %d", w.Code)
	}
	if w := request(t, h, http.MethodGet, "/v3/decisions/stream", token, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("automation token accepted by CAPI: %d", w.Code)
	}
	form = url.Values{"csrf": {consoleCSRF(viewer.Value)}}
	if w := consolePost(h, "/api/console/logout", viewer, form); w.Code != http.StatusNoContent {
		t.Fatalf("viewer logout: %d", w.Code)
	}
	r := httptest.NewRequest(http.MethodGet, "/api/console/session", nil)
	r.AddCookie(viewer)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("logged-out session reused: %d", w.Code)
	}
}

func TestConsoleRoutesAndPolicy(t *testing.T) {
	s := newTestStore(t)
	h := newTestHandler(t, s, Config{ConsolePassword: "test-console-passphrase"})
	admin := browserLogin(t, h, "admin", "test-console-passphrase")
	csrf := consoleCSRF(admin.Value)
	for _, entry := range []struct{ page, key string }{
		{"fleet", "watchers"}, {"alerts?scenario=test", "alerts"}, {"decisions", "policies"},
		{"feeds", "feeds"}, {"allowlists", "policies"}, {"topology", "topology"}, {"settings", "Users"},
		{"totp", "enabled"},
	} {
		r := httptest.NewRequest(http.MethodGet, "/api/console/"+entry.page, nil)
		r.AddCookie(admin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"`+entry.key+`":`) {
			t.Errorf("%s: status %d, missing key %s", entry.page, w.Code, entry.key)
		}
	}
	form := url.Values{"csrf": {csrf}, "operation": {"save"}, "value": {"192.0.2.8"}, "reason": {"incident 7"}, "duration": {"2h"}}
	if w := consolePost(h, "/api/console/decisions", admin, form); w.Code != http.StatusNoContent {
		t.Fatalf("create ban: %d", w.Code)
	}
	form = url.Values{"csrf": {csrf}, "operation": {"custom"}, "source": {"lab"}, "entries": {"198.51.100.0/24"}}
	if w := consolePost(h, "/api/console/feeds", admin, form); w.Code != http.StatusNoContent {
		t.Fatalf("create custom feed: %d", w.Code)
	}
	list, err := s.listEntries(t.Context(), "range", time.Now().Unix())
	if err != nil || list["198.51.100.0/24"] == 0 {
		t.Fatalf("missing distributed range: %v %v", list, err)
	}
	form.Set("operation", "disable")
	form.Set("source", "local.lab")
	if w := consolePost(h, "/api/console/feeds", admin, form); w.Code != http.StatusNoContent {
		t.Fatalf("disable custom feed: %d", w.Code)
	}
	if list, err := s.listEntries(t.Context(), "range", time.Now().Unix()); err != nil || len(list) != 0 {
		t.Fatalf("disabled feed still distributed: %v %v", list, err)
	}
}

func TestConsoleTOTP(t *testing.T) {
	s := newTestStore(t)
	h := newTestHandler(t, s, Config{ConsolePassword: "test-console-passphrase"})
	admin := browserLogin(t, h, "admin", "test-console-passphrase")
	seed := []byte("12345678901234567890")
	if code := totpAt(seed, 1); code != "287082" {
		t.Fatalf("RFC 6238 vector: got %s", code)
	}
	counter := time.Now().Unix() / 30
	form := url.Values{"csrf": {consoleCSRF(admin.Value)}, "operation": {"enable"},
		"password": {"test-console-passphrase"}, "seed": {totpEncoding.EncodeToString(seed)}, "code": {totpAt(seed, counter-1)}}
	if w := consolePost(h, "/api/console/totp", admin, form); w.Code != http.StatusOK {
		t.Fatalf("TOTP enrollment: %d", w.Code)
	}
	for _, item := range []struct {
		code   string
		status int
	}{
		{"", http.StatusUnauthorized}, {totpAt(seed, counter), http.StatusNoContent}, {totpAt(seed, counter), http.StatusUnauthorized},
	} {
		page := request(t, h, http.MethodGet, "/api/console/login", "", nil)
		c := page.Result().Cookies()[0]
		w := consolePost(h, "/api/console/login", c, url.Values{"csrf": {consoleCSRF(c.Value)}, "username": {"admin"}, "password": {"test-console-passphrase"}, "code": {item.code}})
		if w.Code != item.status {
			t.Fatalf("TOTP sign-in: %d want %d", w.Code, item.status)
		}
	}
}
