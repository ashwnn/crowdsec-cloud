package control

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

type passkeyService = webauthn.WebAuthn

func newPasskeyService(public *url.URL) (*passkeyService, error) {
	if public == nil || (public.Scheme != "https" && (public.Scheme != "http" || public.Hostname() != "localhost")) {
		return nil, nil
	}
	return webauthn.New(&webauthn.Config{
		RPID: public.Hostname(), RPDisplayName: "CrowdSec Cloud", RPOrigins: []string{public.Scheme + "://" + public.Host},
		AuthenticatorSelection: protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired},
	})
}

type passkeyUser struct {
	name        string
	credentials []webauthn.Credential
}

func (u passkeyUser) WebAuthnID() []byte                         { return []byte(u.name) }
func (u passkeyUser) WebAuthnName() string                       { return u.name }
func (u passkeyUser) WebAuthnDisplayName() string                { return u.name }
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

func (s *Store) passkeyUser(ctx context.Context, name string) (passkeyUser, error) {
	user := passkeyUser{name: name}
	var active bool
	if err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM console_users WHERE name=? AND disabled=0)", name).Scan(&active); err != nil {
		return user, err
	}
	if !active {
		return user, sql.ErrNoRows
	}
	keys, err := consoleRows(ctx, s.db, "SELECT credential FROM console_passkeys WHERE username=?", func(row *sql.Rows) (webauthn.Credential, error) {
		var key webauthn.Credential
		var raw []byte
		err := row.Scan(&raw)
		if err == nil {
			err = json.Unmarshal(raw, &key)
		}
		return key, err
	}, name)
	user.credentials = keys
	return user, err
}

type passkeyInput struct {
	Mode, Name, Username, Password, Code, ID string
	Response                                 json.RawMessage
}

func (a *api) passkeyRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/console/passkeys", a.consoleAPIAccess(false, a.listPasskeys))
	mux.HandleFunc("POST /api/console/passkeys/register", a.consoleAPIAccess(false, a.registerPasskey))
	mux.HandleFunc("POST /api/console/passkeys/delete", a.consoleAPIAccess(false, a.deletePasskey))
	mux.HandleFunc("POST /api/console/passkeys/login", a.loginPasskey)
}

func (a *api) listPasskeys(w http.ResponseWriter, r *http.Request, identity consoleIdentity) {
	type entry struct{ ID, Name string }
	keys, err := consoleRows(r.Context(), a.store.db, "SELECT id,name FROM console_passkeys WHERE username=? ORDER BY name,id",
		func(row *sql.Rows) (entry, error) {
			var item entry
			var id []byte
			err := row.Scan(&id, &item.Name)
			item.ID = base64.RawURLEncoding.EncodeToString(id)
			return item, err
		}, identity.Name)
	if err != nil {
		failure(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"enabled": a.passkeys != nil, "keys": keys})
}

type passkeyCeremony struct {
	User, Name string
	Hash       []byte
	State      webauthn.SessionData
}

func (s *Store) savePasskeyCeremony(ctx context.Context, binding []byte, kind string, c passkeyCeremony) error {
	raw, err := json.Marshal(c.State)
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM console_passkey_ceremonies WHERE expiry<=?", time.Now().Unix()); err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "INSERT OR REPLACE INTO console_passkey_ceremonies VALUES (?,?,?,?,?,?,?)",
		binding, kind, c.User, c.Name, c.Hash, string(raw), time.Now().Add(5*time.Minute).Unix())
	return err
}

func (s *Store) takePasskeyCeremony(ctx context.Context, binding []byte, kind string) (passkeyCeremony, error) {
	var c passkeyCeremony
	var raw []byte
	err := s.db.QueryRowContext(ctx, `DELETE FROM console_passkey_ceremonies WHERE binding=? AND kind=? AND expiry>?
		RETURNING username,name,hash,state`, binding, kind, time.Now().Unix()).Scan(&c.User, &c.Name, &c.Hash, &raw)
	if err == nil {
		err = json.Unmarshal(raw, &c.State)
	}
	return c, err
}

func passkeyRejected(w http.ResponseWriter) {
	replyError(w, http.StatusUnauthorized, "passkey verification failed or expired")
}

func (a *api) passkeyInput(w http.ResponseWriter, r *http.Request) (passkeyInput, bool) {
	var in passkeyInput
	if a.passkeys == nil {
		replyError(w, http.StatusBadRequest, "passkeys require an HTTPS public URL or http://localhost")
		return in, false
	}
	return in, readConsoleJSON(w, r, &in)
}

func (a *api) registerPasskey(w http.ResponseWriter, r *http.Request, identity consoleIdentity) {
	in, ok := a.passkeyInput(w, r)
	if !ok {
		return
	}
	ctx, user := r.Context(), identity.Name
	binding := consoleDigest(a.consoleCookie(r, "session"))
	account, err := a.store.passkeyUser(ctx, user)
	if err != nil {
		failure(w, err)
		return
	}
	if len(in.Response) == 0 {
		name := strings.TrimSpace(in.Name)
		if len(name) == 0 || len(name) > 64 || len(account.credentials) >= 16 {
			replyError(w, http.StatusBadRequest, "enter a name of 1–64 bytes and keep at most 16 passkeys")
			return
		}
		if a.consoleLoginLimited(w, r) {
			replyError(w, http.StatusTooManyRequests, "too many authentication attempts")
			return
		}
		hash, err := a.checkConsolePassword(ctx, user, in.Password)
		if err != nil {
			passkeyRejected(w)
			return
		}
		valid, err := a.verifyConsoleTOTP(ctx, user, in.Code, time.Now())
		if err != nil || !valid {
			passkeyRejected(w)
			return
		}
		options, state, err := a.passkeys.BeginRegistration(account, webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
			webauthn.WithExclusions(webauthn.Credentials(account.credentials).CredentialDescriptors()))
		if err == nil {
			err = a.store.savePasskeyCeremony(ctx, binding, "register", passkeyCeremony{user, name, hash, *state})
		}
		if err != nil {
			failure(w, err)
			return
		}
		reply(w, http.StatusOK, options)
		return
	}
	c, err := a.store.takePasskeyCeremony(ctx, binding, "register")
	if err != nil || c.User != user {
		passkeyRejected(w)
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(in.Response)
	if err != nil {
		passkeyRejected(w)
		return
	}
	key, err := a.passkeys.CreateCredential(account, c.State, parsed)
	if err != nil {
		passkeyRejected(w)
		return
	}
	raw, err := json.Marshal(key)
	if err == nil {
		err = a.store.consoleChange(ctx, user, "passkey.create", c.Name, func(tx *sql.Tx) error {
			var id []byte
			return tx.QueryRowContext(ctx, `INSERT INTO console_passkeys SELECT ?,name,?,? FROM console_users
				WHERE name=? AND disabled=0 AND password_hash=?
				AND (SELECT COUNT(*) FROM console_passkeys WHERE username=?)<16 RETURNING id`, key.ID, c.Name, string(raw), user, c.Hash, user).Scan(&id)
		})
	}
	if err != nil {
		failure(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) deletePasskey(w http.ResponseWriter, r *http.Request, identity consoleIdentity) {
	var in passkeyInput
	if !readConsoleJSON(w, r, &in) {
		return
	}
	id, err := base64.RawURLEncoding.DecodeString(in.ID)
	if err != nil || len(id) == 0 {
		replyError(w, http.StatusBadRequest, "invalid passkey")
		return
	}
	ctx := r.Context()
	err = a.store.consoleChange(ctx, identity.Name, "passkey.delete", in.ID, func(tx *sql.Tx) error {
		var name string
		return tx.QueryRowContext(ctx, "DELETE FROM console_passkeys WHERE id=? AND username=? RETURNING name", id, identity.Name).Scan(&name)
	})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		replyError(w, http.StatusNotFound, "passkey not found")
	case err != nil:
		failure(w, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (a *api) loginPasskey(w http.ResponseWriter, r *http.Request) {
	consoleHeaders(w)
	token := a.consoleCookie(r, "login")
	var csrf string
	if token != "" {
		csrf = consoleCSRF(token)
	}
	if !a.consoleAPICSRF(w, r, csrf) {
		return
	}
	in, ok := a.passkeyInput(w, r)
	if !ok {
		return
	}
	if in.Mode != "passwordless" && in.Mode != "second-factor" {
		replyError(w, http.StatusBadRequest, "invalid passkey sign-in mode")
		return
	}
	ctx, binding := r.Context(), consoleDigest(token)
	if len(in.Response) == 0 {
		if a.consoleLoginLimited(w, r) {
			replyError(w, http.StatusTooManyRequests, "too many sign-in attempts")
			return
		}
		c := passkeyCeremony{Hash: []byte{}}
		var options *protocol.CredentialAssertion
		var state *webauthn.SessionData
		var err error
		if in.Mode == "second-factor" {
			c.User = strings.ToLower(strings.TrimSpace(in.Username))
			c.Hash, err = a.checkConsolePassword(ctx, c.User, in.Password)
			if err != nil {
				passkeyRejected(w)
				return
			}
			user, err := a.store.passkeyUser(ctx, c.User)
			if err != nil {
				passkeyRejected(w)
				return
			}
			options, state, err = a.passkeys.BeginLogin(user)
			if err != nil {
				passkeyRejected(w)
				return
			}
		} else {
			options, state, err = a.passkeys.BeginDiscoverableLogin()
		}
		if err == nil {
			c.State = *state
			err = a.store.savePasskeyCeremony(ctx, binding, in.Mode, c)
		}
		if err != nil {
			failure(w, err)
			return
		}
		reply(w, http.StatusOK, options)
		return
	}
	c, err := a.store.takePasskeyCeremony(ctx, binding, in.Mode)
	if err != nil {
		passkeyRejected(w)
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(in.Response)
	if err != nil {
		passkeyRejected(w)
		return
	}
	var credential *webauthn.Credential
	if in.Mode == "second-factor" {
		user, err := a.store.passkeyUser(ctx, c.User)
		if err != nil {
			passkeyRejected(w)
			return
		}
		credential, err = a.passkeys.ValidateLogin(user, c.State, parsed)
		if err != nil {
			passkeyRejected(w)
			return
		}
	} else {
		user, key, err := a.passkeys.ValidatePasskeyLogin(func(_, handle []byte) (webauthn.User, error) {
			return a.store.passkeyUser(ctx, string(handle))
		}, c.State, parsed)
		if err != nil {
			passkeyRejected(w)
			return
		}
		c.User, credential = user.WebAuthnName(), key
		err = a.store.db.QueryRowContext(ctx, "SELECT password_hash FROM console_users WHERE name=? AND disabled=0", c.User).Scan(&c.Hash)
		if err != nil {
			passkeyRejected(w)
			return
		}
		valid, err := a.verifyConsoleTOTP(ctx, c.User, in.Code, time.Now())
		if err != nil || !valid {
			passkeyRejected(w)
			return
		}
	}
	if credential.Authenticator.CloneWarning {
		passkeyRejected(w)
		return
	}
	raw, err := json.Marshal(credential)
	if err == nil {
		err = a.store.consoleChange(ctx, c.User, "passkey.login", in.Mode, func(tx *sql.Tx) error {
			var hash []byte
			if err := tx.QueryRowContext(ctx, "SELECT password_hash FROM console_users WHERE name=? AND disabled=0", c.User).Scan(&hash); err != nil {
				return err
			}
			if !bytes.Equal(hash, c.Hash) {
				return sql.ErrNoRows
			}
			var id []byte
			return tx.QueryRowContext(ctx, "UPDATE console_passkeys SET credential=? WHERE id=? AND username=? RETURNING id",
				string(raw), credential.ID, c.User).Scan(&id)
		})
	}
	if err == nil {
		err = a.issueConsoleSession(w, ctx, c.User, c.Hash)
	}
	switch {
	case errors.Is(err, sql.ErrNoRows):
		passkeyRejected(w)
	case err != nil:
		failure(w, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}
