package control

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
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
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "same-origin")
}

func (a *api) consoleRoutes(mux *http.ServeMux) {
	a.consoleAPIRoutes(mux)
	mux.HandleFunc("GET /api/v1/automation/status", a.automationStatus)
	mux.HandleFunc("GET /console/fleet/ca.crt", a.consoleAPIAccess(true, a.consoleAgentCA))
	a.consoleSPA(mux)
}

func (a *api) consoleOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	return origin == "" || a.config.PublicURL != nil && origin == strings.TrimSuffix(a.config.PublicURL.String(), "/")
}

func validConsoleCSRF(provided, expected string) bool {
	return expected != "" && subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func (a *api) consoleLoginLimited(w http.ResponseWriter, r *http.Request) bool {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if retry := a.loginLimit.take(host, time.Now()); retry != 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		return true
	}
	return false
}

func (a *api) startConsoleSession(w http.ResponseWriter, ctx context.Context, username, password, code string) error {
	user := strings.ToLower(strings.TrimSpace(username))
	hash, err := a.checkConsolePassword(ctx, user, password)
	if err != nil {
		return err
	}
	valid, err := a.verifyConsoleTOTP(ctx, user, code, time.Now())
	if err != nil {
		return err
	}
	if !valid {
		return sql.ErrNoRows
	}
	return a.issueConsoleSession(w, ctx, user, hash)
}

func (a *api) checkConsolePassword(ctx context.Context, user, password string) ([]byte, error) {
	hash := a.dummyHash
	err := a.store.db.QueryRowContext(ctx, "SELECT password_hash FROM console_users WHERE name = ? AND disabled = 0", user).Scan(&hash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(password)) != nil || err != nil {
		return nil, sql.ErrNoRows
	}
	return hash, nil
}

func (a *api) issueConsoleSession(w http.ResponseWriter, ctx context.Context, user string, hash []byte) error {
	token := randomConsoleToken()
	if err := a.store.createSession(ctx, user, token, hash); err != nil {
		return err
	}
	a.setConsoleCookie(w, "login", "", -1)
	a.setConsoleCookie(w, "session", token, int(sessionTTL.Seconds()))
	return nil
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

func (a *api) consoleSession(r *http.Request) (consoleIdentity, error) {
	token := a.consoleCookie(r, "session")
	var identity consoleIdentity
	if token == "" {
		return identity, sql.ErrNoRows
	}
	err := a.store.db.QueryRowContext(r.Context(), `SELECT u.name, u.role FROM console_sessions s
		JOIN console_users u ON u.name = s.username WHERE s.digest = ? AND s.expires_at > ? AND u.disabled = 0`,
		consoleDigest(token), time.Now().Unix()).Scan(&identity.Name, &identity.Role)
	identity.CSRF = consoleCSRF(token)
	return identity, err
}

func (a *api) endConsoleSession(w http.ResponseWriter, r *http.Request) error {
	if _, err := a.store.db.ExecContext(r.Context(), "DELETE FROM console_sessions WHERE digest = ?",
		consoleDigest(a.consoleCookie(r, "session"))); err != nil {
		return err
	}
	a.setConsoleCookie(w, "session", "", -1)
	return nil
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
