package control

import (
	"context"
	"database/sql"
	"errors"
	"html/template"
	"net/http"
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
		res, err := tx.ExecContext(ctx, "INSERT INTO console_users VALUES (?, ?, ?, ?) ON CONFLICT(name) DO NOTHING",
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
		if _, err := tx.ExecContext(ctx, "DELETE FROM console_sessions WHERE username = ?", name); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "DELETE FROM console_tokens WHERE username = ?", name)
		return err
	})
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
	err := a.store.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM console_tokens WHERE digest = ? AND expires_at > ?)`,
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

var settingsPage = template.Must(template.New("settings").Parse(`<!doctype html><html lang="en">
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Settings · CrowdSec Cloud</title><link rel="stylesheet" href="/console/style.css">
<main class="frame"><p><a href="/console/">Operations</a></p><h1>Settings</h1>
{{if .Message}}<p role="status">{{.Message}}</p>{{end}}
{{if .Token}}<p>Copy this token now. It will not appear again. <code>{{.Token}}</code></p>{{end}}
<section><h2>Users</h2><ul>{{range .Users}}<li>{{.Name}} · {{.Detail}}</li>{{end}}</ul>
<form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Username <input required name="username" autocomplete="off"></label>
<label>Role <select name="role"><option>viewer</option><option>admin</option></select></label>
<label>Password <input required type="password" name="password" autocomplete="new-password" minlength="16"></label>
<button name="operation" value="user.create">Create user</button>
<button name="operation" value="user.password">Reset password</button></form></section>
<section><h2>Automation tokens</h2><p>Read-only status API · expires after 30 days</p>
<form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Token label <input required name="label" maxlength="64"></label>
<button name="operation" value="token.create">Create token</button></form>
<ul>{{range .Tokens}}<li>{{.Detail}} · {{.Date}}<form method="post"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="id" value="{{.Name}}"><button name="operation" value="token.revoke">Revoke</button></form></li>{{end}}</ul></section>
<section><h2>Audit log</h2><ul>{{range .Audit}}<li>{{.Date}} · {{.Name}} · {{.Detail}}</li>{{end}}</ul></section></main></html>`))

func (a *api) consoleSettings(w http.ResponseWriter, r *http.Request, identity consoleIdentity) {
	ctx := r.Context()
	var token, message string
	if r.Method == http.MethodPost {
		var err error
		name := strings.ToLower(strings.TrimSpace(r.PostForm.Get("username")))
		switch r.PostForm.Get("operation") {
		case "user.create":
			err = a.store.addConsoleUser(ctx, identity.Name, name, r.PostForm.Get("role"), r.PostForm.Get("password"))
		case "user.password":
			err = a.store.changeConsolePassword(ctx, identity.Name, name, r.PostForm.Get("password"))
			if err == nil && name == identity.Name {
				a.setConsoleCookie(w, "session", "", -1)
				http.Redirect(w, r, "/console/login", http.StatusSeeOther)
				return
			}
		case "token.create":
			token, err = a.store.createAutomationToken(ctx, identity.Name, r.PostForm.Get("label"))
		case "token.revoke":
			err = a.store.revokeAutomationToken(ctx, identity.Name, r.PostForm.Get("id"))
		default:
			http.Error(w, "Unknown settings operation", http.StatusBadRequest)
			return
		}
		if err != nil {
			token, message = "", "No changes saved. Check the submitted values."
		} else if token == "" {
			http.Redirect(w, r, "/console/settings", http.StatusSeeOther)
			return
		}
	}
	queries := []string{
		"SELECT name, role, created_at FROM console_users ORDER BY name LIMIT 100",
		"SELECT id, label, expires_at FROM console_tokens WHERE expires_at > unixepoch() ORDER BY expires_at DESC LIMIT 100",
		"SELECT actor, action || ' · ' || target, created_at FROM console_audit ORDER BY id DESC LIMIT 100",
	}
	var rows [3][]settingsRow
	for i, query := range queries {
		var err error
		rows[i], err = consoleRows(ctx, a.store.db, query, func(row *sql.Rows) (settingsRow, error) {
			var item settingsRow
			var date int64
			err := row.Scan(&item.Name, &item.Detail, &date)
			item.Date = consoleDate(date)
			return item, err
		})
		if err != nil {
			failure(w, err)
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = settingsPage.Execute(w, struct {
		CSRF, Token, Message string
		Users, Tokens, Audit []settingsRow
	}{identity.CSRF, token, message, rows[0], rows[1], rows[2]})
}
