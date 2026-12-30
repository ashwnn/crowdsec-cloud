package control

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const issuer = "crowdsec-cloud"
const tokenTTL = 12 * time.Hour
const watcherAudience = "watcher"

var machinePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,127}$`)

// Provision creates a machine and returns a randomly generated password once.
func (s *Store) Provision(ctx context.Context, id string) (string, error) {
	return s.provision(ctx, id, "")
}

func (s *Store) provision(ctx context.Context, id, actor string) (string, error) {
	var random [32]byte
	rand.Read(random[:])
	password := base64.RawURLEncoding.EncodeToString(random[:])
	if err := s.register(ctx, id, password, actor); err != nil {
		return "", err
	}
	return password, nil
}

// OnlineCredentials formats the credentials consumed by an existing CrowdSec engine.
func OnlineCredentials(base *url.URL, id, password string, papi bool) string {
	credentials := fmt.Sprintf("url: %s\nlogin: %s\npassword: %s\n", strconv.Quote(base.String()), strconv.Quote(id), strconv.Quote(password))
	if papi {
		credentials += fmt.Sprintf("papi_url: %s\n", strconv.Quote(base.String()))
	}
	return credentials
}

var errInvalidCredentials = errors.New("invalid machine_id or password")

func (s *Store) register(ctx context.Context, id, password, actor string) error {
	if !machinePattern.MatchString(id) || len(password) < 16 || len(password) > 72 {
		return errInvalidCredentials
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	return s.createMachine(ctx, id, hash, actor)
}

type watcherRequest struct {
	MachineID string   `json:"machine_id"`
	Password  string   `json:"password"`
	Scenarios []string `json:"scenarios"`
}

func (a *api) register(w http.ResponseWriter, r *http.Request) {
	if !matchBearer(r, a.config.RegistrationToken) {
		replyError(w, http.StatusForbidden, "registration requires a provisioning token")
		return
	}
	var req watcherRequest
	if !readJSON(w, r, &req, 256<<10) {
		return
	}
	switch err := a.store.register(r.Context(), req.MachineID, req.Password, ""); {
	case errors.Is(err, errInvalidCredentials):
		replyError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, errMachineExists):
		replyError(w, http.StatusConflict, err.Error())
	case err != nil:
		failure(w, err)
	default:
		reply(w, http.StatusOK, map[string]string{"message": "registered"})
	}
}

func (a *api) login(w http.ResponseWriter, r *http.Request) {
	var req watcherRequest
	if !readJSON(w, r, &req, 256<<10) {
		return
	}
	if !machinePattern.MatchString(req.MachineID) || len(req.Password) > 72 {
		replyError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if len(req.Scenarios) > 4096 {
		replyError(w, http.StatusBadRequest, "too many scenarios")
		return
	}
	epoch, err := a.authenticate(r.Context(), req)
	if err != nil {
		if errors.Is(err, errInvalidCredentials) {
			replyError(w, http.StatusUnauthorized, "invalid credentials")
		} else {
			failure(w, err)
		}
		return
	}
	a.issue(w, req.MachineID, epoch)
}

func (a *api) authenticate(ctx context.Context, req watcherRequest) (string, error) {
	var hash []byte
	var epoch string
	err := a.store.db.QueryRowContext(ctx, "SELECT password_hash, credential_epoch FROM machines WHERE id = ? AND state = 'active'", req.MachineID).Scan(&hash, &epoch)
	if errors.Is(err, sql.ErrNoRows) {
		hash = a.dummyHash
	} else if err != nil {
		return "", err
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(req.Password)) != nil || errors.Is(err, sql.ErrNoRows) {
		return "", errInvalidCredentials
	}
	scenarios, err := json.Marshal(req.Scenarios)
	if err != nil {
		return "", err
	}
	result, err := a.store.db.ExecContext(ctx, "UPDATE machines SET last_seen = ?, scenarios = ? WHERE id = ? AND credential_epoch = ? AND state = 'active'", time.Now().Unix(), string(scenarios), req.MachineID, epoch)
	if err != nil {
		return "", err
	}
	n, err := result.RowsAffected()
	if n == 0 && err == nil {
		err = errInvalidCredentials
	}
	return epoch, err
}

func (a *api) issue(w http.ResponseWriter, machine, epoch string) {
	now := time.Now().UTC().Truncate(time.Second)
	exp := now.Add(tokenTTL)
	claims := struct {
		jwt.RegisteredClaims
		Organization string `json:"organization_id,omitempty"`
		Subscription string `json:"subscription_type,omitempty"`
	}{RegisteredClaims: jwt.RegisteredClaims{
		Issuer: issuer, Subject: machine, Audience: jwt.ClaimStrings{watcherAudience}, ID: epoch,
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(exp),
	}}
	if a.config.PAPIEnabled {
		claims.Organization, claims.Subscription = issuer, papiPlan
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	token, err := tok.SignedString(a.key)
	if err != nil {
		failure(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"code": 200, "expire": exp.Format(time.RFC3339), "token": token})
}

func (a *api) machine(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims, err := a.parseToken(bearer(r), watcherAudience)
		if err != nil || !machinePattern.MatchString(claims.Subject) {
			replyError(w, http.StatusUnauthorized, "invalid access token")
			return
		}
		if !a.activeMachine(w, r, claims.Subject, claims.ID) {
			return
		}
		next(w, r, claims.Subject)
	}
}

func (a *api) activeMachine(w http.ResponseWriter, r *http.Request, machine, epoch string) bool {
	var known bool
	err := a.store.db.QueryRowContext(r.Context(), `SELECT EXISTS(SELECT 1 FROM machines
		WHERE id = ? AND credential_epoch = ? AND state = 'active')`, machine, epoch).Scan(&known)
	if err != nil {
		failure(w, err)
		return false
	}
	if !known {
		replyError(w, http.StatusUnauthorized, "engine access is no longer active")
	}
	return known
}

func (a *api) parseToken(raw, audience string) (*jwt.RegisteredClaims, error) {
	claims := new(jwt.RegisteredClaims)
	_, err := jwt.ParseWithClaims(raw, claims, func(*jwt.Token) (any, error) {
		return a.key, nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithIssuer(issuer),
		jwt.WithAudience(audience), jwt.WithExpirationRequired())
	return claims, err
}

func bearer(r *http.Request) string {
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return ""
	}
	return raw
}

func matchBearer(r *http.Request, expected string) bool {
	return expected != "" && subtle.ConstantTimeCompare([]byte(bearer(r)), []byte(expected)) == 1
}

// ParseBaseURL checks the advertised address used by agents for CAPI and list links.
func ParseBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("public URL must be an HTTP(S) origin without a subpath, credentials, query or fragment")
	}
	u.Path = "/"
	return u, nil
}
