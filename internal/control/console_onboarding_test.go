package control

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func consoleGet(h http.Handler, path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func consoleNoticeCookie(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, cookie := range w.Result().Cookies() {
		if strings.HasSuffix(cookie.Name, "_notice") {
			return cookie
		}
	}
	t.Fatal("no console notice cookie")
	return nil
}

func TestConsoleUnbanNotice(t *testing.T) {
	s := newTestStore(t)
	h := newTestHandler(t, s, Config{ConsolePassword: "test-console-passphrase"})
	admin := browserLogin(t, h, "admin", "test-console-passphrase")
	form := url.Values{"csrf": {consoleCSRF(admin.Value)}, "value": {"192.0.2.8"}, "operation": {"save"}, "reason": {"incident"}, "duration": {"1h"}}
	if w := consolePost(h, "/console/decisions", admin, form); w.Code != http.StatusSeeOther {
		t.Fatalf("create: status %d", w.Code)
	}
	if w := consoleGet(h, "/console/decisions", admin); !strings.Contains(w.Body.String(), `aria-label="Unban 192.0.2.8"`) {
		t.Fatal("missing per-row unban")
	}
	form = url.Values{"csrf": {consoleCSRF(admin.Value)}, "value": {"192.0.2.8"}, "operation": {"remove"}}
	w := consolePost(h, "/console/decisions", admin, form)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("remove: status %d", w.Code)
	}
	w = consoleGet(h, "/console/decisions", admin, consoleNoticeCookie(t, w))
	if !strings.Contains(w.Body.String(), "Policy entry removed.") || strings.Contains(w.Body.String(), "Unban 192.0.2.8") || consoleNoticeCookie(t, w).MaxAge >= 0 {
		t.Fatal("the policy row was not removed or the notice was not consumed")
	}
	if w := consolePost(h, "/console/decisions", admin, form); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `role="alert"`) {
		t.Fatalf("remove missing policy: status %d", w.Code)
	}
}

func TestConsoleUserActions(t *testing.T) {
	s := newTestStore(t)
	h := newTestHandler(t, s, Config{ConsolePassword: "test-console-passphrase"})
	admin := browserLogin(t, h, "admin", "test-console-passphrase")
	form := url.Values{"csrf": {consoleCSRF(admin.Value)}, "username": {"admin"}, "role": {"viewer"}}
	for _, op := range []string{"user.delete", "user.role", "user.disable"} {
		form.Set("operation", op)
		if w := consolePost(h, "/console/settings", admin, form); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), errLastConsoleAdmin.Error()) {
			t.Fatalf("%s last admin: status %d", op, w.Code)
		}
	}
	form.Set("username", "observer")
	form.Set("password", "test-viewer-passphrase")
	form.Set("operation", "user.create")
	if w := consolePost(h, "/console/settings", admin, form); w.Code != http.StatusSeeOther {
		t.Fatalf("create: status %d", w.Code)
	}
	viewer := browserLogin(t, h, "observer", "test-viewer-passphrase")
	form.Set("role", "admin")
	form.Set("operation", "user.role")
	if w := consolePost(h, "/console/settings", admin, form); w.Code != http.StatusSeeOther {
		t.Fatalf("promote: status %d", w.Code)
	}
	if w := consoleGet(h, "/console/settings", viewer); w.Code != http.StatusSeeOther {
		t.Fatalf("old viewer session: status %d", w.Code)
	}
	promoted := browserLogin(t, h, "observer", "test-viewer-passphrase")
	if w := consoleGet(h, "/console/settings", promoted); w.Code != http.StatusOK {
		t.Fatalf("promoted admin: status %d", w.Code)
	}
	form.Set("operation", "user.disable")
	if w := consolePost(h, "/console/settings", admin, form); w.Code != http.StatusSeeOther {
		t.Fatalf("disable: status %d", w.Code)
	}
	page := consoleGet(h, "/console/login")
	c := page.Result().Cookies()[0]
	creds := url.Values{"csrf": {c.Value}, "username": {"observer"}, "password": {"test-viewer-passphrase"}}
	if w := consolePost(h, "/console/login", c, creds); w.Code != http.StatusUnauthorized {
		t.Fatalf("disabled sign-in: status %d", w.Code)
	}
	form.Set("operation", "user.delete")
	if w := consolePost(h, "/console/settings", admin, form); w.Code != http.StatusSeeOther {
		t.Fatalf("delete: status %d", w.Code)
	}
	if w := consoleGet(h, "/console/settings", admin); !strings.Contains(w.Body.String(), "user.delete · observer") {
		t.Fatal("missing deletion audit")
	}
}

func TestConsoleAgentEnrollment(t *testing.T) {
	s := newTestStore(t)
	base, err := ParseBaseURL("https://cloud.example.test")
	if err != nil {
		t.Fatal(err)
	}
	h := newTestHandler(t, s, Config{PublicURL: base, ConsolePassword: "test-console-passphrase", ConsoleTLSCA: []byte("fixture CA")})
	admin := browserLogin(t, h, "admin", "test-console-passphrase")
	form := url.Values{"csrf": {consoleCSRF(admin.Value)}, "machine": {"edge-01"}}
	w := consolePost(h, "/console/fleet", admin, form)
	if w.Code != http.StatusCreated || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("create agent: status %d, caching %q", w.Code, w.Header().Get("Cache-Control"))
	}
	yaml := html.UnescapeString(w.Body.String())
	password := regexp.MustCompile(`password: "([A-Za-z0-9_-]{43})"`).FindStringSubmatch(yaml)
	if len(password) != 2 || !strings.Contains(yaml, `url: "https://cloud.example.test/"`) || !strings.Contains(yaml, `login: "edge-01"`) {
		t.Fatal("missing generated YAML")
	}
	if w := request(t, h, http.MethodPost, "/v3/watchers/login", "", watcherRequest{MachineID: "edge-01", Password: password[1]}); w.Code != http.StatusOK {
		t.Fatalf("machine sign-in: status %d", w.Code)
	}
	if w := consoleGet(h, "/console/fleet", admin); strings.Contains(w.Body.String(), password[1]) || !strings.Contains(w.Body.String(), "edge-01") {
		t.Fatal("credentials were redisplayed or agent missing")
	}
	if w := consolePost(h, "/console/fleet", admin, form); w.Code != http.StatusConflict {
		t.Fatalf("duplicate create: status %d", w.Code)
	}
	if w := consoleGet(h, "/console/fleet/ca.crt", admin); w.Code != http.StatusOK || w.Body.String() != "fixture CA" || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment;") {
		t.Fatalf("CA download: status %d", w.Code)
	}
	if w := consoleGet(h, "/console/settings", admin); !strings.Contains(w.Body.String(), "agent.create · edge-01") || strings.Contains(w.Body.String(), password[1]) {
		t.Fatal("missing or unsafe provisioning audit")
	}
}
