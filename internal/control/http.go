package control

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"

	"golang.org/x/crypto/bcrypt"
)

// Config defines the HTTP service's advertised origin and provisioning policy.
type Config struct {
	PublicURL         *url.URL
	PAPIEnabled       bool
	RegistrationToken string
	ConsolePassword   string
	ConsoleEnabled    bool
	ConsoleTLSCA      []byte
	AlertContextKeys  []string
	Notifications     NotificationDestinations
	FeodoIntelligence bool
	Intelligence      IntelligenceOptions
}

type api struct {
	store        *Store
	config       Config
	key          []byte
	dummyHash    []byte
	loginLimit   loginThrottle
	intelligence intelligenceProviders
	passkeys     *passkeyService
}

// Handler constructs the compatibility API using the store's persistent signing key.
func (s *Store) Handler(ctx context.Context, cfg Config) (http.Handler, error) {
	key, err := s.signingKey(ctx)
	if err != nil {
		return nil, err
	}
	dummyHash, err := bcrypt.GenerateFromPassword([]byte("unused-dummy-credential"), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	a := &api{store: s, config: cfg, key: key, dummyHash: dummyHash}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v3/watchers", a.register)
	mux.HandleFunc("POST /v3/watchers/login", a.login)
	mux.HandleFunc("POST /v3/signals", a.machine(a.signals))
	mux.HandleFunc("POST /v3/metrics/{$}", a.machine(a.metrics("legacy")))
	mux.HandleFunc("POST /v3/metrics", a.machine(a.metrics("legacy")))
	mux.HandleFunc("POST /v3/usage-metrics", a.machine(a.metrics("usage")))
	mux.HandleFunc("GET /v3/decisions/stream", a.machine(a.stream))
	if cfg.PAPIEnabled {
		if cfg.PublicURL == nil {
			return nil, errors.New("PAPI requires a public URL")
		}
		mux.HandleFunc("GET /v1/decisions/stream/poll", a.papiPoll)
		mux.HandleFunc("GET /v1/permissions", a.machine(a.papiPermissions))
	}
	mux.HandleFunc("GET /v3/lists/{list}", a.list)
	mux.HandleFunc("GET /blocklists/{id}", a.destinationDownload)
	mux.HandleFunc("GET /healthz", a.health)
	if cfg.ConsolePassword != "" {
		if err := s.BootstrapConsole(ctx, cfg.ConsolePassword); err != nil {
			return nil, err
		}
		cfg.ConsoleEnabled = true
	}
	a.config = cfg
	a.config.ConsolePassword = ""
	a.config.Intelligence = IntelligenceOptions{}
	if cfg.ConsoleEnabled {
		if cfg.PublicURL != nil && cfg.PublicURL.Scheme == "http" {
			if _, secure := a.consoleCookieName("session"); secure {
				return nil, errors.New("the console requires an HTTPS public URL outside loopback")
			}
		}
		if err := s.requireConsoleAdmin(ctx); err != nil {
			return nil, err
		}
		a.intelligence, err = newIntelligenceProviders(cfg.Intelligence)
		if err != nil {
			return nil, err
		}
		a.passkeys, err = newPasskeyService(cfg.PublicURL)
		if err != nil {
			return nil, err
		}
		a.consoleRoutes(mux)
	}
	return mux, nil
}

func (a *api) health(w http.ResponseWriter, r *http.Request) {
	if err := a.store.db.PingContext(r.Context()); err != nil {
		replyError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	reply(w, http.StatusOK, map[string]string{"status": "ok"})
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any, limit int64) bool {
	var body io.Reader = http.MaxBytesReader(w, r.Body, limit)
	switch r.Header.Get("Content-Encoding") {
	case "", "identity":
	case "gzip":
		z, err := gzip.NewReader(body)
		if err != nil {
			return badJSON(w, err)
		}
		defer z.Close()
		body = http.MaxBytesReader(w, z, limit)
	default:
		replyError(w, http.StatusUnsupportedMediaType, "unsupported Content-Encoding")
		return false
	}
	dec := json.NewDecoder(body)
	if err := dec.Decode(dst); err != nil {
		return badJSON(w, err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return badJSON(w, err)
	}
	return true
}

func badJSON(w http.ResponseWriter, err error) bool {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		replyError(w, http.StatusRequestEntityTooLarge, "request too large")
	} else {
		replyError(w, http.StatusBadRequest, "invalid JSON")
	}
	return false
}

func reply(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		slog.Warn("response write failed", "error", err)
	}
}

func replyError(w http.ResponseWriter, status int, message string) {
	reply(w, status, map[string]any{"code": status, "message": message})
}

func failure(w http.ResponseWriter, err error) {
	slog.Error("request failed", "error", err)
	replyError(w, http.StatusInternalServerError, "internal error")
}
