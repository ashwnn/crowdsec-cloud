package control

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.Context(), filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func newTestHandler(t *testing.T, s *Store, cfg Config) http.Handler {
	t.Helper()
	h, err := s.Handler(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func request(t *testing.T, h http.Handler, method, path, token string, input any) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(method, path, bytes.NewReader(b))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func loginToken(t *testing.T, h http.Handler, machine, password string) string {
	t.Helper()
	resp := request(t, h, http.MethodPost, "/v3/watchers/login", "", watcherRequest{
		MachineID: machine, Password: password, Scenarios: []string{"crowdsecurity/ssh-bf"},
	})
	var login struct {
		Expire string
		Token  string
	}
	if resp.Code != http.StatusOK || json.Unmarshal(resp.Body.Bytes(), &login) != nil || login.Token == "" {
		t.Fatalf("login did not return a token, status %d", resp.Code)
	}
	if expiry, err := time.Parse(time.RFC3339, login.Expire); err != nil || !expiry.After(time.Now()) {
		t.Fatal("login expiry is not a future RFC3339 timestamp")
	}
	return login.Token
}

func TestWatcherAuth(t *testing.T) {
	s := newTestStore(t)
	password, err := s.Provision(t.Context(), "edge-01")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Provision(t.Context(), "edge-01"); err != errMachineExists {
		t.Fatalf("duplicate provision: %v", err)
	}
	h := newTestHandler(t, s, Config{})
	token := loginToken(t, h, "edge-01", password)
	if res := request(t, h, http.MethodPost, "/v3/watchers/login", "", watcherRequest{MachineID: "edge-01", Password: "wrong-password"}); res.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password status %d", res.Code)
	}
	key, err := s.signingKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	afterRestart := &api{key: key, store: s}
	testRoute := afterRestart.machine(func(w http.ResponseWriter, r *http.Request, id string) {
		if id != "edge-01" {
			t.Errorf("unexpected subject %q", id)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	for _, tc := range []struct {
		name, token string
		status      int
	}{
		{"valid", token, http.StatusNoContent},
		{"missing", "", http.StatusUnauthorized},
		{"invalid", "not-a-token", http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if res := request(t, testRoute, http.MethodGet, "/", tc.token, nil); res.Code != tc.status {
				t.Fatalf("got status %d, want %d", res.Code, tc.status)
			}
		})
	}
}

func TestRegistrationGate(t *testing.T) {
	s := newTestStore(t)
	req := watcherRequest{MachineID: "edge-02", Password: "fixture-long-enough"}
	for _, tc := range []struct {
		name, configured, sent string
		status                 int
	}{
		{"disabled", "", "", http.StatusForbidden},
		{"wrong", "fixture-token", "another-token", http.StatusForbidden},
		{"approved", "fixture-token", "fixture-token", http.StatusOK},
		{"duplicate", "fixture-token", "fixture-token", http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHandler(t, s, Config{RegistrationToken: tc.configured})
			if res := request(t, h, http.MethodPost, "/v3/watchers", tc.sent, req); res.Code != tc.status {
				t.Fatalf("got status %d, want %d", res.Code, tc.status)
			}
		})
	}
	loginToken(t, newTestHandler(t, s, Config{}), req.MachineID, req.Password)
}

func TestReopenStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.db")
	ctx := context.Background()
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	original, err := s.signingKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	reopened, err := s.signingKey(ctx)
	if err != nil || !bytes.Equal(original, reopened) {
		t.Fatal("key was not preserved across reopen")
	}
}
