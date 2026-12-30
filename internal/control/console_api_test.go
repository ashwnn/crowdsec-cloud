package control

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestConsoleAPIFeatures(t *testing.T) {
	s := newTestStore(t)
	base, err := ParseBaseURL("https://console.example")
	if err != nil {
		t.Fatal(err)
	}
	const password = "test-console-passphrase"
	h := newTestHandler(t, s, Config{PublicURL: base, ConsolePassword: password, ConsoleTLSCA: []byte("test CA")})
	admin := browserLogin(t, h, "admin", password)
	call := func(cookie *http.Cookie, method, path, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "/api/console/"+path, strings.NewReader(body))
		r.AddCookie(cookie)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", consoleCSRF(cookie.Value))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: got %d, want %d: %s", method, path, w.Code, want, w.Body)
		}
		return w
	}

	w := call(admin, "POST", "fleet", `{"machine":"edge-api"}`, 201)
	credentials := consoleAPIFields(t, w)["credentials"]
	if !strings.Contains(credentials, "edge-api") || !strings.Contains(credentials, base.String()) {
		t.Fatal("provisioning response lacks credentials")
	}
	call(admin, "POST", "fleet", `{"machine":"edge-api"}`, 409)
	call(admin, "GET", "fleet/ca.crt", "", 200)
	for _, tt := range []struct {
		path, field string
	}{
		{"overview", "stats"}, {"fleet", "watchers"}, {"alerts", "alerts"},
		{"decisions", "policies"}, {"allowlists", "policies"}, {"feeds", "entries"}, {"topology", "topology"},
		{"settings", "Audit"}, {"totp", "enabled"},
	} {
		w := call(admin, "GET", tt.path, "", 200)
		var data map[string]json.RawMessage
		if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil || data[tt.field] == nil {
			t.Fatalf("%s: missing %s field or invalid JSON", tt.path, tt.field)
		}
		if strings.Contains(w.Body.String(), credentials) {
			t.Fatalf("%s redisclosed credentials", tt.path)
		}
	}
	call(admin, "POST", "decisions", `{"operation":"save","value":"192.0.2.5","duration":"1h","reason":"test decision"}`, 204)
	call(admin, "POST", "allowlists", `{"operation":"save","value":"192.0.2.6","duration":"2h","reason":"test allow"}`, 204)
	call(admin, "POST", "feeds", `{"operation":"custom","source":"custom-api","entries":"192.0.2.7"}`, 204)
	w = call(admin, "GET", "feeds?feed=local.custom-api&q=192.0.2.7", "", 200)
	if !bytes.Contains(w.Body.Bytes(), []byte("192.0.2.7")) {
		t.Fatal("feed entry missing")
	}
	call(admin, "POST", "settings", `{"operation":"user.disable","username":"admin"}`, 409)
	call(admin, "POST", "settings", `{"operation":"user.create","username":"viewer","role":"viewer","password":"`+password+`"}`, 200)
	w = call(admin, "POST", "settings", `{"operation":"token.create","label":"test token"}`, 200)
	token := consoleAPIFields(t, w)["token"]
	if !strings.HasPrefix(token, "cc_") {
		t.Fatal("expected new automation token")
	}
	w = call(admin, "GET", "settings", "", 200)
	if bytes.Contains(w.Body.Bytes(), []byte(token)) || !bytes.Contains(w.Body.Bytes(), []byte("user.create")) {
		t.Fatal("settings exposed the raw token or omitted audit")
	}
	viewer := browserLogin(t, h, "viewer", password)
	call(viewer, "GET", "alerts", "", 200)
	call(viewer, "POST", "decisions", `{"operation":"remove","value":"192.0.2.5"}`, 403)
	call(viewer, "GET", "settings", "", 403)
	w = call(viewer, "POST", "totp", `{"operation":"start"}`, 200)
	if len(consoleAPIFields(t, w)["seed"]) != 32 {
		t.Fatal("expected authenticator seed")
	}
}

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
	var login struct {
		CSRF     string
		Passkeys bool
	}
	if err := json.Unmarshal(w.Body.Bytes(), &login); err != nil || !login.Passkeys {
		t.Fatalf("unexpected login challenge: %v", err)
	}
	csrf := login.CSRF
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
