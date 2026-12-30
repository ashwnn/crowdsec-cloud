package control

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"html/template"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const sessionTTL = 12 * time.Hour

type consoleIdentity struct {
	Name, Role, CSRF string
}

func (i consoleIdentity) Admin() bool { return i.Role == "admin" }

func (s *Store) requireConsoleAdmin(ctx context.Context) error {
	var exists bool
	if err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM console_users WHERE role = 'admin' AND disabled = 0)").Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return errors.New("console needs an initial admin password")
	}
	return nil
}

// BootstrapConsole creates the first admin without replacing an existing account.
func (s *Store) BootstrapConsole(ctx context.Context, password string) error {
	var exists bool
	if err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM console_users WHERE role = 'admin' AND disabled = 0)").Scan(&exists); err != nil {
		return err
	}
	if exists {
		return nil
	}
	hash, err := consolePasswordHash(password)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `INSERT INTO console_users (name, password_hash, role, created_at) SELECT 'admin', ?, 'admin', ?
		WHERE NOT EXISTS (SELECT 1 FROM console_users WHERE role = 'admin' AND disabled = 0)`, hash, time.Now().Unix())
	if err != nil {
		return err
	}
	if count, err := res.RowsAffected(); err != nil {
		return err
	} else if count == 1 {
		if err := consoleAudit(ctx, tx, "bootstrap", "user.create", "admin"); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func consolePasswordHash(password string) ([]byte, error) {
	if len(password) < 16 || len(password) > 72 {
		return nil, errors.New("console password must be 16 to 72 bytes")
	}
	return bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
}

func consoleAudit(ctx context.Context, tx *sql.Tx, actor, action, target string) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO console_audit(actor, action, target, created_at) VALUES (?, ?, ?, ?)",
		actor, action, target, time.Now().Unix())
	return err
}

func randomConsoleToken() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func consoleDigest(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

func consoleCSRF(token string) string {
	return base64.RawURLEncoding.EncodeToString(consoleDigest("csrf:" + token))
}

func (a *api) consoleCookieName(name string) (string, bool) {
	u := a.config.PublicURL
	if u != nil && u.Scheme == "http" {
		host := u.Hostname()
		if host == "localhost" || net.ParseIP(host).IsLoopback() {
			return "cc_local_" + name, false
		}
	}
	return "__Host-cc_" + name, true
}

func (a *api) setConsoleCookie(w http.ResponseWriter, name, value string, maxAge int) {
	name, secure := a.consoleCookieName(name)
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge,
		Secure: secure, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func (a *api) consoleCookie(r *http.Request, name string) string {
	name, _ = a.consoleCookieName(name)
	cookie, err := r.Cookie(name)
	if err != nil || len(cookie.Value) != 43 {
		return ""
	}
	return cookie.Value
}

func consoleHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "same-origin")
}

func (a *api) consoleRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /console/login", a.consoleSignIn)
	mux.HandleFunc("POST /console/login", a.consoleSignIn)
	mux.HandleFunc("POST /console/logout", a.consoleAccess(false, a.consoleSignOut))
	mux.HandleFunc("GET /console/{$}", a.consoleAccess(false, a.console))
	for _, page := range []string{"fleet", "alerts", "decisions", "blocklists", "allowlists", "topology"} {
		mux.HandleFunc("GET /console/"+page, a.consoleAccess(false, a.console))
	}
	for _, page := range []string{"decisions", "allowlists", "blocklists"} {
		mux.HandleFunc("POST /console/"+page, a.consoleAccess(true, a.consoleOperation))
	}
	mux.HandleFunc("GET /console/style.css", serveConsoleCSS)
	mux.HandleFunc("GET /console/theme.js", serveConsoleTheme)
	mux.HandleFunc("POST /console/fleet", a.consoleAccess(true, a.consoleAddAgent))
	mux.HandleFunc("GET /console/fleet/ca.crt", a.consoleAccess(true, a.consoleAgentCA))
	mux.HandleFunc("GET /api/v1/automation/status", a.automationStatus)
	mux.HandleFunc("GET /console/settings", a.consoleAccess(true, a.consoleSettings))
	mux.HandleFunc("POST /console/settings", a.consoleAccess(true, a.consoleSettings))
	mux.HandleFunc("GET /console/security", a.consoleAccess(false, a.consoleSecurity))
	mux.HandleFunc("POST /console/security", a.consoleAccess(false, a.consoleSecurity))
}

func (a *api) consoleForm(w http.ResponseWriter, r *http.Request, expected string) bool {
	if origin := r.Header.Get("Origin"); origin != "" {
		if a.config.PublicURL == nil || origin != strings.TrimSuffix(a.config.PublicURL.String(), "/") {
			http.Error(w, "Invalid form origin", http.StatusForbidden)
			return false
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil || expected == "" ||
		subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(expected)) != 1 {
		http.Error(w, "Invalid or expired form", http.StatusForbidden)
		return false
	}
	return true
}

var consoleLoginPage = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in · CrowdSec Cloud</title><script src="/console/theme.js"></script><link rel="stylesheet" href="/console/style.css">
<main class="login"><div class="wordmark"><span aria-hidden="true">◈</span> CrowdSec Cloud</div>
<section class="surface"><h1>Sign in</h1><p>Access your private control plane.</p>
{{if .Notice}}<p class="notice" role="status">{{.Notice}}</p>{{end}}
{{if .Error}}<p role="alert">Unable to sign in. Check your credentials and try again.</p>{{end}}
<form class="stack" method="post" action="/console/login"><input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Username <input required name="username" autocomplete="username" maxlength="32"></label>
<label>Password <input required type="password" name="password" autocomplete="current-password"></label>
<label>Authenticator code (if enabled) <input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6"></label>
<button type="submit">Sign in</button></form></section>
<label class="theme-control" hidden>Appearance <select data-theme-control><option value="system">System</option><option value="light">Light</option><option value="dark">Dark</option></select></label></main></html>`))

func (a *api) consoleSignIn(w http.ResponseWriter, r *http.Request) {
	consoleHeaders(w)
	if r.Method == http.MethodGet {
		a.renderConsoleSignIn(w, http.StatusOK, a.takeConsoleNotice(w, r))
		return
	}
	csrf := a.consoleCookie(r, "login")
	if !a.consoleForm(w, r, csrf) {
		return
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if retry := a.loginLimit.take(host, time.Now()); retry != 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		http.Error(w, "Too many sign-in attempts", http.StatusTooManyRequests)
		return
	}
	ctx := r.Context()
	user := strings.ToLower(strings.TrimSpace(r.PostForm.Get("username")))
	hash := a.dummyHash
	err := a.store.db.QueryRowContext(ctx, "SELECT password_hash FROM console_users WHERE name = ? AND disabled = 0", user).Scan(&hash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		failure(w, err)
		return
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(r.PostForm.Get("password"))) != nil || err != nil {
		a.renderConsoleSignIn(w, http.StatusUnauthorized, "")
		return
	}
	valid, err := a.verifyConsoleTOTP(ctx, user, r.PostForm.Get("code"), time.Now())
	if err != nil {
		failure(w, err)
		return
	}
	if !valid {
		a.renderConsoleSignIn(w, http.StatusUnauthorized, "")
		return
	}
	token := randomConsoleToken()
	if err := a.store.createSession(ctx, user, token, hash); errors.Is(err, sql.ErrNoRows) {
		a.renderConsoleSignIn(w, http.StatusUnauthorized, "")
		return
	} else if err != nil {
		failure(w, err)
		return
	}
	a.setConsoleCookie(w, "login", "", -1)
	a.setConsoleCookie(w, "session", token, int(sessionTTL.Seconds()))
	a.consoleRedirect(w, r, "/console/", "signed-in")
}

func (a *api) renderConsoleSignIn(w http.ResponseWriter, status int, notice string) {
	token := randomConsoleToken()
	a.setConsoleCookie(w, "login", token, 600)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = consoleLoginPage.Execute(w, struct {
		CSRF   string
		Error  bool
		Notice string
	}{token, status != http.StatusOK, notice})
}

func (s *Store) createSession(ctx context.Context, user, token string, hash []byte) error {
	now := time.Now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM console_sessions WHERE expires_at <= ?", now.Unix()); err != nil {
		return err
	}
	var name string
	if err := tx.QueryRowContext(ctx, `INSERT INTO console_sessions
		SELECT ?, name, ? FROM console_users WHERE name = ? AND disabled = 0 AND password_hash = ?
		RETURNING username`, consoleDigest(token), now.Add(sessionTTL).Unix(), user, hash).Scan(&name); err != nil {
		return err
	}
	return tx.Commit()
}

func (a *api) consoleAccess(admin bool, next func(http.ResponseWriter, *http.Request, consoleIdentity)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		consoleHeaders(w)
		token := a.consoleCookie(r, "session")
		var identity consoleIdentity
		err := a.store.db.QueryRowContext(r.Context(), `SELECT u.name, u.role FROM console_sessions s
			JOIN console_users u ON u.name = s.username WHERE s.digest = ? AND s.expires_at > ? AND u.disabled = 0`,
			consoleDigest(token), time.Now().Unix()).Scan(&identity.Name, &identity.Role)
		if errors.Is(err, sql.ErrNoRows) {
			http.Redirect(w, r, "/console/login", http.StatusSeeOther)
			return
		}
		if err != nil {
			failure(w, err)
			return
		}
		if admin && !identity.Admin() {
			http.Error(w, "Administrator access required", http.StatusForbidden)
			return
		}
		identity.CSRF = consoleCSRF(token)
		if r.Method == http.MethodPost && !a.consoleForm(w, r, identity.CSRF) {
			return
		}
		next(w, r, identity)
	}
}

func (a *api) consoleSignOut(w http.ResponseWriter, r *http.Request, _ consoleIdentity) {
	if _, err := a.store.db.ExecContext(r.Context(), "DELETE FROM console_sessions WHERE digest = ?",
		consoleDigest(a.consoleCookie(r, "session"))); err != nil {
		failure(w, err)
		return
	}
	a.setConsoleCookie(w, "session", "", -1)
	a.consoleRedirect(w, r, "/console/login", "signed-out")
}

type loginThrottle struct {
	mu    sync.Mutex
	start time.Time
	peers map[string]int
	total int
}

func (t *loginThrottle) take(peer string, now time.Time) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.start.IsZero() || now.Sub(t.start) >= time.Minute {
		t.start, t.peers, t.total = now, make(map[string]int), 0
	}
	if t.total >= 40 || t.peers[peer] >= 8 {
		return 60 - int(now.Sub(t.start).Seconds())
	}
	t.total++
	t.peers[peer]++
	return 0
}
