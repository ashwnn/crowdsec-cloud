package control

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestConsolePasskeyChallenge(t *testing.T) {
	public, err := url.Parse("https://console.example.test:8443")
	if err != nil {
		t.Fatal(err)
	}
	h := newTestHandler(t, newTestStore(t), Config{PublicURL: public, ConsolePassword: "test-console-passphrase"})
	challenge := request(t, h, http.MethodGet, "/api/console/login", "", nil)
	login := challenge.Result().Cookies()[0]
	form := url.Values{"mode": {"passwordless"}}
	path := "/api/console/passkeys/login"
	if w := consolePost(h, path, login, form); w.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF: %d", w.Code)
	}
	form.Set("csrf", consoleCSRF(login.Value))
	w := consolePost(h, path, login, form)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"rpId":"console.example.test"`) ||
		!strings.Contains(w.Body.String(), `"userVerification":"required"`) {
		t.Fatalf("passkey challenge: %d %s", w.Code, w.Body)
	}
	form.Set("mode", "second-factor")
	form.Set("username", "admin")
	form.Set("password", "wrong password")
	if w := consolePost(h, path, login, form); w.Code != http.StatusUnauthorized {
		t.Fatalf("second factor without password: %d", w.Code)
	}
}
