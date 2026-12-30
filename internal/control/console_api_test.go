package control

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestConsoleAPISession(t *testing.T) {
	s := newTestStore(t)
	origin := "https://console.example"
	base, err := ParseBaseURL(origin)
	if err != nil {
		t.Fatal(err)
	}
	const password = "test-console-passphrase"
	h := newTestHandler(t, s, Config{PublicURL: base, ConsolePassword: password})
	request := func(method, path, body, csrf, origin string, cookie *http.Cookie, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "/api/console"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("Origin", origin)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: status %d, want %d: %s", method, path, w.Code, want, w.Body)
		}
		if w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Header().Get("Content-Security-Policy"), "unsafe-inline") {
			t.Fatalf("%s %s: unexpected security headers", method, path)
		}
		return w
	}
	request(http.MethodGet, "/session", "", "", "", nil, 401)
	w := request(http.MethodGet, "/login", "", "", "", nil, 200)
	challenge := consoleAPICookie(t, w, "__Host-cc_login")
	csrf := consoleAPIFields(t, w)["csrf"]
	const credentials = `{"username":"admin","password":"` + password + `"}`
	request(http.MethodPost, "/login", credentials, csrf, origin, nil, 403)
	request(http.MethodPost, "/login", credentials, csrf, "https://unrelated.example", challenge, 403)
	request(http.MethodPost, "/login", credentials, "", origin, challenge, 403)
	request(http.MethodPost, "/login", `{"username":"admin","password":"wrong"}`, csrf, origin, challenge, 401)
	w = request(http.MethodPost, "/login", credentials, csrf, origin, challenge, 204)
	session := consoleAPICookie(t, w, "__Host-cc_session")
	w = request(http.MethodGet, "/session", "", "", "", session, 200)
	identity := consoleAPIFields(t, w)
	if identity["name"] != "admin" || identity["role"] != "admin" || identity["csrf"] == "" {
		t.Fatal("unexpected authenticated identity")
	}
	csrf = identity["csrf"]
	request(http.MethodPost, "/logout", "", "", origin, session, 403)
	request(http.MethodPost, "/logout", "", csrf, "https://unrelated.example", session, 403)
	request(http.MethodPost, "/logout", "", csrf, origin, session, 204)
	request(http.MethodGet, "/session", "", "", "", session, 401)
}

func consoleAPICookie(t *testing.T, w *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name != name {
			continue
		}
		if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" || cookie.Domain != "" {
			t.Fatal("incorrect console cookie properties")
		}
		return cookie
	}
	t.Fatalf("missing %s cookie", name)
	return nil
}

func consoleAPIFields(t *testing.T, w *httptest.ResponseRecorder) map[string]string {
	t.Helper()
	var fields map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &fields); err != nil {
		t.Fatal(err)
	}
	return fields
}
