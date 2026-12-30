package control

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestBlocklistDestinationFormatsAndCredentials(t *testing.T) {
	s := newTestStore(t)
	base, _ := ParseBaseURL("https://cloud.example.test")
	h := newTestHandler(t, s, Config{PublicURL: base, ConsolePassword: "test-console-passphrase"})
	admin := browserLogin(t, h, "admin", "test-console-passphrase")
	now := time.Now().Unix()
	mustExec(t, s, "INSERT INTO feed_entries VALUES ('spamhaus-drop', '192.0.2.15', ?), ('spamhaus-drop', '2001:db8::/32', ?), ('spamhaus-drop', '192.0.2.16', ?), ('other','198.51.100.0/24', ?), ('spamhaus-drop','203.0.113.0/24', ?)", now+3600, now+3600, now+3600, now+3600, now-1)
	if err := s.SetPolicy(t.Context(), "allow", "192.0.2.16", "test", time.Hour); err != nil {
		t.Fatal(err)
	}
	post := func(form url.Values) map[string]string {
		t.Helper()
		form.Set("csrf", consoleCSRF(admin.Value))
		w := consolePost(h, "/api/console/blocklist-destinations", admin, form)
		if w.Code != 200 {
			t.Fatalf("destination change: %d %s", w.Code, w.Body)
		}
		return consoleAPIFields(t, w)
	}
	for _, tc := range []struct{ format, output string }{
		{"plain", "192.0.2.15\n2001:db8::/32\n"},
		{"pfsense", "192.0.2.15\n2001:db8::/32\n"},
		{"opnsense", "192.0.2.15\n2001:db8::/32\n"},
		{"mikrotik", "/ip firewall address-list add list=crowdsec-cloud address=192.0.2.15\n/ipv6 firewall address-list add list=crowdsec-cloud address=2001:db8::/32\n"},
		{"nginx", "deny 192.0.2.15;\ndeny 2001:db8::/32;\n"},
		{"cloudflare", "[{\"ip\":\"192.0.2.15\"},{\"ip\":\"2001:db8::/32\"}]\n"},
	} {
		t.Run(tc.format, func(t *testing.T) {
			data := post(url.Values{"operation": {"create"}, "name": {tc.format}, "format": {tc.format}})
			u, err := url.Parse(data["url"])
			if err != nil || u.Host != "cloud.example.test" || u.Query().Get("key") == "" {
				t.Fatal("missing authenticated URL")
			}
			id := strings.TrimPrefix(u.Path, "/blocklists/")
			post(url.Values{"operation": {"subscribe"}, "id": {id}, "feed": {"spamhaus-drop"}})
			if w := request(t, h, http.MethodGet, u.Path, "", nil); w.Code != 401 {
				t.Fatalf("uncredentialed response: %d", w.Code)
			}
			w := request(t, h, http.MethodGet, u.RequestURI(), "", nil)
			if w.Code != 200 || w.Body.String() != tc.output || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("download: %d %q", w.Code, w.Body.String())
			}
			view := consoleGet(h, "/api/console/blocklist-destinations", admin)
			if view.Code != 200 || strings.Contains(view.Body.String(), u.Query().Get("key")) {
				t.Fatalf("invalid destination metadata: %d", view.Code)
			}
			replacement := post(url.Values{"operation": {"rotate"}, "id": {id}})
			if w := request(t, h, http.MethodGet, u.RequestURI(), "", nil); w.Code != 401 {
				t.Fatalf("rotation did not revoke old key: %d", w.Code)
			}
			rotated, _ := url.Parse(replacement["url"])
			post(url.Values{"operation": {"unsubscribe"}, "id": {id}, "feed": {"spamhaus-drop"}})
			if w := request(t, h, http.MethodGet, rotated.Path, rotated.Query().Get("key"), nil); w.Code != 200 || strings.Contains(w.Body.String(), "192.0.2.15") {
				t.Fatalf("unsubscribed response: %d %q", w.Code, w.Body.String())
			}
			mustExec(t, s, "UPDATE blocklist_destinations SET expires_at=? WHERE id=?", now-1, id)
			if w := request(t, h, http.MethodGet, rotated.RequestURI(), "", nil); w.Code != 401 {
				t.Fatalf("expired key: %d", w.Code)
			}
		})
	}
}
