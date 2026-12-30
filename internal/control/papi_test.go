package control

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestPrivatePAPI(t *testing.T) {
	const poll = "/v1/decisions/stream/poll?timeout=1&since_time="
	s := newTestStore(t)
	base, err := ParseBaseURL("https://capi.test:8443")
	if err != nil {
		t.Fatal(err)
	}
	if got := OnlineCredentials(base, "edge", "fixture", true); !strings.Contains(got, "papi_url: \"https://capi.test:8443/\"") {
		t.Fatal("PAPI URL missing from credentials")
	}
	off := newTestHandler(t, s, Config{})
	token := testAgent(t, s, off, "unenrolled")
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(token, claims); err != nil || claims["organization_id"] != nil || claims["subscription_type"] != nil {
		t.Fatal("unexpected claims with PAPI disabled")
	}
	if w := request(t, off, http.MethodGet, poll+"0", token, nil); w.Code != http.StatusNotFound {
		t.Fatalf("disabled endpoint status: %d", w.Code)
	}
	h := newTestHandler(t, s, Config{PAPIEnabled: true, PublicURL: base, ConsolePassword: "test-console-passphrase"})
	token = testAgent(t, s, h, "edge")
	if _, _, err := jwt.NewParser().ParseUnverified(token, claims); err != nil || claims["organization_id"] != issuer || claims["subscription_type"] != papiPlan {
		t.Fatal("missing PAPI enrollment claims")
	}
	if w := request(t, h, http.MethodGet, "/v1/permissions", token, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), papiPlan) {
		t.Fatalf("permissions: %d %s", w.Code, w.Body)
	}
	if w := request(t, h, http.MethodGet, poll+"0", "", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated poll status: %d", w.Code)
	}
	admin := browserLogin(t, h, "admin", "test-console-passphrase")
	var cursor int64
	for _, change := range []struct{ page, op string }{
		{"decisions", "save"}, {"allowlists", "save"}, {"allowlists", "remove"}, {"decisions", "remove"},
	} {
		w := consolePost(h, "/api/console/"+change.page, admin, url.Values{
			"csrf": {consoleCSRF(admin.Value)}, "operation": {change.op},
			"value": {"192.0.2.99"}, "duration": {"1h"}, "reason": {"fixture"},
		})
		if w.Code != http.StatusNoContent {
			t.Fatalf("%+v returned HTTP %d: %s", change, w.Code, w.Body)
		}
		w = request(t, h, http.MethodGet, poll+strconv.FormatInt(cursor, 10), token, nil)
		var result papiResponse
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || w.Code != 200 || len(result.Events) != 1 {
			t.Fatalf("poll: %d %s", w.Code, w.Body)
		}
		event := result.Events[0]
		var message struct {
			Header papiHeader
		}
		if err := json.Unmarshal([]byte(event.Data), &message); err != nil || event.Timestamp <= cursor ||
			message.Header.OperationType != "management" || message.Header.OperationCmd != "force_pull" {
			t.Fatalf("unexpected PAPI event: %+v", event)
		}
		cursor = event.Timestamp
	}
	w := request(t, h, http.MethodGet, poll+strconv.FormatInt(cursor, 10), token, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "no events before timeout") {
		t.Fatalf("poll timeout: %d %s", w.Code, w.Body)
	}
}
