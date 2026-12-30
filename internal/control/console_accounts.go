package control

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var consoleUsername = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{1,31}$`)

func (s *Store) addConsoleUser(ctx context.Context, actor, name, role, password string) error {
	name = strings.ToLower(strings.TrimSpace(name))
	if !consoleUsername.MatchString(name) || (role != "admin" && role != "viewer") {
		return errors.New("invalid username or role")
	}
	hash, err := consolePasswordHash(password)
	if err != nil {
		return err
	}
	return s.consoleChange(ctx, actor, "user.create", name, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "INSERT INTO console_users (name, password_hash, role, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(name) DO NOTHING",
			name, hash, role, time.Now().Unix())
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err == nil && n != 1 {
			return errors.New("username already exists")
		}
		return err
	})
}

func (s *Store) changeConsolePassword(ctx context.Context, actor, name, password string) error {
	hash, err := consolePasswordHash(password)
	if err != nil {
		return err
	}
	return s.consoleChange(ctx, actor, "user.password", name, func(tx *sql.Tx) error {
		var found string
		if err := tx.QueryRowContext(ctx, "UPDATE console_users SET password_hash = ? WHERE name = ? RETURNING name", hash, name).Scan(&found); err != nil {
			return err
		}
		return revokeUserAccess(ctx, tx, name)
	})
}

var errLastConsoleAdmin = errors.New("Keep at least one active administrator.")

func (s *Store) manageConsoleUser(ctx context.Context, actor, name, operation, role string) error {
	return s.consoleChange(ctx, actor, operation, name, func(tx *sql.Tx) error {
		var currentRole string
		var disabled, otherAdmin bool
		if err := tx.QueryRowContext(ctx, `SELECT role, disabled,
			EXISTS(SELECT 1 FROM console_users WHERE role = 'admin' AND disabled = 0 AND name <> ?)
			FROM console_users WHERE name = ?`, name, name).Scan(&currentRole, &disabled, &otherAdmin); err != nil {
			return err
		}
		if currentRole == "admin" && !disabled && !otherAdmin &&
			(operation == "user.delete" || operation == "user.disable" || operation == "user.role" && role != "admin") {
			return errLastConsoleAdmin
		}
		var err error
		switch operation {
		case "user.role":
			if role != "admin" && role != "viewer" {
				return errors.New("invalid role")
			}
			_, err = tx.ExecContext(ctx, "UPDATE console_users SET role = ? WHERE name = ?", role, name)
		case "user.disable", "user.enable":
			_, err = tx.ExecContext(ctx, "UPDATE console_users SET disabled = ? WHERE name = ?", operation == "user.disable", name)
		case "user.delete":
			_, err = tx.ExecContext(ctx, "DELETE FROM console_users WHERE name = ?", name)
		default:
			return errors.New("invalid user operation")
		}
		if err != nil {
			return err
		}
		return revokeUserAccess(ctx, tx, name)
	})
}

func revokeUserAccess(ctx context.Context, tx *sql.Tx, name string) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM console_sessions WHERE username = ?", name); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "DELETE FROM console_tokens WHERE username = ?", name)
	return err
}

func (s *Store) consoleChange(ctx context.Context, actor, action, target string, change func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := change(tx); err != nil {
		return err
	}
	if err := consoleAudit(ctx, tx, actor, action, target); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) createAutomationToken(ctx context.Context, actor, label string) (string, error) {
	label = strings.TrimSpace(label)
	if len(label) < 1 || len(label) > 64 {
		return "", errors.New("token label must be 1 to 64 bytes")
	}
	id := randomConsoleToken()[:12]
	raw := "cc_" + randomConsoleToken()
	err := s.consoleChange(ctx, actor, "token.create", id, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO console_tokens VALUES (?, ?, ?, ?, ?)",
			id, consoleDigest(raw), actor, label, time.Now().Add(30*24*time.Hour).Unix())
		return err
	})
	return raw, err
}

func (s *Store) revokeAutomationToken(ctx context.Context, actor, id string) error {
	return s.consoleChange(ctx, actor, "token.revoke", id, func(tx *sql.Tx) error {
		var found string
		return tx.QueryRowContext(ctx, "DELETE FROM console_tokens WHERE id = ? RETURNING id", id).Scan(&found)
	})
}

func (a *api) automationStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	raw := bearer(r)
	if len(raw) != 46 || !strings.HasPrefix(raw, "cc_") {
		replyError(w, http.StatusUnauthorized, "invalid automation token")
		return
	}
	var exists bool
	err := a.store.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM console_tokens t JOIN console_users u
		ON u.name = t.username WHERE t.digest = ? AND t.expires_at > ? AND u.disabled = 0)`,
		consoleDigest(raw), time.Now().Unix()).Scan(&exists)
	if err != nil {
		failure(w, err)
		return
	}
	if !exists {
		replyError(w, http.StatusUnauthorized, "invalid automation token")
		return
	}
	var watchers, signals int
	err = a.store.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM machines),
		(SELECT COUNT(*) FROM signals WHERE received_at > ?)`, time.Now().Add(-24*time.Hour).Unix()).Scan(&watchers, &signals)
	if err != nil {
		failure(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]int{"watchers": watchers, "signals_last_24h": signals})
}

type settingsRow struct{ Name, Detail, Date string }
type consoleUserRow struct {
	Name, Role          string
	Disabled, LastAdmin bool
}

func (a *api) consoleSettings(w http.ResponseWriter, r *http.Request, identity consoleIdentity) {
	ctx := r.Context()
	var token, message, notice string
	if r.Method == http.MethodPost {
		result, err := a.store.updateConsoleSettings(ctx, identity.Name, r.PostForm)
		token = result.Token
		switch r.PostForm.Get("operation") {
		case "user.create":
			notice = "user-created"
		case "user.password":
			notice = "password-changed"
		case "user.role", "user.disable", "user.enable":
			notice = "user-updated"
		case "user.delete":
			notice = "user-deleted"
		case "token.revoke":
			notice = "token-revoked"
		}
		if err != nil {
			token, message = "", "No changes saved. Check the submitted values."
			if errors.Is(err, errLastConsoleAdmin) {
				message = errLastConsoleAdmin.Error()
			}
		} else if result.SignInRequired {
			if r.PostForm.Get("operation") == "user.password" {
				notice = "password-sign-in"
			}
			a.setConsoleCookie(w, "session", "", -1)
			a.consoleRedirect(w, r, "/console/login", notice)
			return
		} else if token == "" {
			a.consoleRedirect(w, r, "/console/settings", notice)
			return
		} else {
			notice = "Automation token created."
		}
	} else {
		notice = a.takeConsoleNotice(w, r)
	}
	settings, err := a.store.loadConsoleSettings(ctx)
	if err != nil {
		failure(w, err)
		return
	}
	status := http.StatusOK
	if message != "" {
		status = http.StatusBadRequest
	}
	a.renderConsole(w, consoleData{Page: "settings", Title: "Settings", Identity: identity,
		Token: token, Message: message, Notice: notice, Users: settings.Users, Tokens: settings.Tokens, Audit: settings.Audit}, status)
}

type consoleSettingsData struct {
	Users         []consoleUserRow
	Tokens, Audit []settingsRow
}

func (s *Store) loadConsoleSettings(ctx context.Context) (consoleSettingsData, error) {
	var data consoleSettingsData
	users, err := consoleRows(ctx, s.db, `SELECT name, role, disabled,
		role = 'admin' AND disabled = 0 AND NOT EXISTS (
			SELECT 1 FROM console_users other WHERE other.role = 'admin' AND other.disabled = 0 AND other.name <> u.name)
		FROM console_users u ORDER BY name LIMIT 100`, func(row *sql.Rows) (consoleUserRow, error) {
		var item consoleUserRow
		err := row.Scan(&item.Name, &item.Role, &item.Disabled, &item.LastAdmin)
		return item, err
	})
	if err != nil {
		return data, err
	}
	data.Users = users
	queries := []string{
		"SELECT id, label, expires_at FROM console_tokens WHERE expires_at > unixepoch() ORDER BY expires_at DESC LIMIT 100",
		"SELECT actor, action || ' · ' || target, created_at FROM console_audit ORDER BY id DESC LIMIT 100",
	}
	var rows [2][]settingsRow
	for i, query := range queries {
		var err error
		rows[i], err = consoleRows(ctx, s.db, query, func(row *sql.Rows) (settingsRow, error) {
			var item settingsRow
			var date int64
			err := row.Scan(&item.Name, &item.Detail, &date)
			item.Date = consoleDate(date)
			return item, err
		})
		if err != nil {
			return data, err
		}
	}
	data.Tokens, data.Audit = rows[0], rows[1]
	return data, nil
}

type consoleSettingsResult struct {
	Token          string `json:"token,omitempty"`
	SignInRequired bool   `json:"signInRequired,omitempty"`
}

func (s *Store) updateConsoleSettings(ctx context.Context, actor string, values url.Values) (consoleSettingsResult, error) {
	var result consoleSettingsResult
	var err error
	name := strings.ToLower(strings.TrimSpace(values.Get("username")))
	role, operation := values.Get("role"), values.Get("operation")
	switch operation {
	case "user.create":
		err = s.addConsoleUser(ctx, actor, name, role, values.Get("password"))
	case "user.password":
		err = s.changeConsolePassword(ctx, actor, name, values.Get("password"))
		result.SignInRequired = err == nil && name == actor
	case "user.role", "user.disable", "user.enable", "user.delete":
		err = s.manageConsoleUser(ctx, actor, name, operation, role)
		result.SignInRequired = err == nil && name == actor
	case "token.create":
		result.Token, err = s.createAutomationToken(ctx, actor, values.Get("label"))
	case "token.revoke":
		err = s.revokeAutomationToken(ctx, actor, values.Get("id"))
	default:
		err = errors.New("unknown settings operation")
	}
	return result, err
}
