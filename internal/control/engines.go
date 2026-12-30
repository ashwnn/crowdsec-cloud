package control

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const engineTargetCondition = `(target = 'engine:' || ? OR target IN (SELECT 'tag:' || tag FROM engine_tags WHERE machine = ?))`

var errEngineInput = errors.New("invalid engine, target, feed, or decision values")

type engineRule struct {
	Target, Value, Reason, Expiry string
}

func (a *api) engineDetail(w http.ResponseWriter, r *http.Request, _ consoleIdentity) {
	ctx, id := r.Context(), r.PathValue("id")
	var name, state, version string
	var lastSeen, metricsAt int64
	err := a.store.db.QueryRowContext(ctx, `SELECT display_name, state, last_seen,
		COALESCE((SELECT MAX(received_at) FROM metrics WHERE machine = machines.id), 0),
		COALESCE((SELECT NULLIF(json_extract(payload,'$.lapi.version'),'') FROM metrics WHERE machine = machines.id AND kind = 'usage'),
		(SELECT json_extract(payload,'$.apil_version') FROM metrics WHERE machine = machines.id AND kind = 'legacy'), '')
		FROM machines WHERE id = ?`, id).Scan(&name, &state, &lastSeen, &metricsAt, &version)
	if errors.Is(err, sql.ErrNoRows) {
		replyError(w, http.StatusNotFound, "engine not found")
		return
	}
	if err != nil {
		failure(w, err)
		return
	}
	tags, err := consoleRows(ctx, a.store.db, "SELECT tag FROM engine_tags WHERE machine = ? ORDER BY tag", scanEngineString, id)
	if err != nil {
		failure(w, err)
		return
	}
	bans, err := consoleRows(ctx, a.store.db, `SELECT target, value, reason, expires_at FROM targeted_bans
		WHERE expires_at > ? AND `+engineTargetCondition+` ORDER BY target, value LIMIT 100`, func(row *sql.Rows) (engineRule, error) {
		var item engineRule
		var expiry int64
		err := row.Scan(&item.Target, &item.Value, &item.Reason, &expiry)
		item.Expiry = consoleDate(expiry)
		return item, err
	}, time.Now().Unix(), id, id)
	if err != nil {
		failure(w, err)
		return
	}
	subscriptions, err := consoleRows(ctx, a.store.db, `SELECT target, feed FROM feed_targets WHERE `+engineTargetCondition+`
		ORDER BY target, feed LIMIT 100`, func(row *sql.Rows) (engineRule, error) {
		var item engineRule
		err := row.Scan(&item.Target, &item.Value)
		return item, err
	}, id, id)
	if err != nil {
		failure(w, err)
		return
	}
	health := "Awaiting telemetry"
	if metricsAt > 0 && time.Now().Unix()-metricsAt <= 90*60 {
		health = "Reporting"
	} else if metricsAt > 0 {
		health = "Stale"
	}
	reply(w, http.StatusOK, map[string]any{"id": id, "name": name, "state": state, "version": version, "health": health,
		"lastSeen": consoleDate(lastSeen), "tags": tags, "bans": bans, "subscriptions": subscriptions})
}

func scanEngineString(row *sql.Rows) (string, error) {
	var value string
	err := row.Scan(&value)
	return value, err
}

func (a *api) engineChange(w http.ResponseWriter, r *http.Request, identity consoleIdentity) {
	form, ok := consoleJSONValues(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	operation := form.Get("operation")
	result := make(map[string]string)
	var hash []byte
	epoch := ""
	if operation == "rotate" {
		if a.config.PublicURL == nil {
			replyError(w, http.StatusBadRequest, "set a public URL before rotating credentials")
			return
		}
		password := randomConsoleToken()
		var err error
		hash, err = bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			failure(w, err)
			return
		}
		result["credentials"] = OnlineCredentials(a.config.PublicURL, id, password, a.config.PAPIEnabled)
		epoch = randomConsoleToken()
	}
	err := a.store.consoleChange(r.Context(), identity.Name, "engine."+operation, id, func(tx *sql.Tx) error {
		ctx := r.Context()
		var state string
		if err := tx.QueryRowContext(ctx, "SELECT state FROM machines WHERE id = ?", id).Scan(&state); err != nil {
			return err
		}
		switch operation {
		case "edit":
			name := strings.TrimSpace(form.Get("name"))
			tags := strings.FieldsFunc(form.Get("tags"), func(r rune) bool { return r == ',' })
			if len(name) > 100 || len(tags) > 32 {
				return errEngineInput
			}
			if _, err := tx.ExecContext(ctx, "UPDATE machines SET display_name = ? WHERE id = ?", name, id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM engine_tags WHERE machine = ?", id); err != nil {
				return err
			}
			for _, tag := range tags {
				tag = strings.TrimSpace(tag)
				if !machinePattern.MatchString(tag) || len(tag) > 48 {
					return errEngineInput
				}
				if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO engine_tags VALUES (?, ?)", id, tag); err != nil {
					return err
				}
			}
		case "rotate":
			if state == "archived" {
				return errEngineInput
			}
			_, err := tx.ExecContext(ctx, "UPDATE machines SET state = 'active', password_hash = ?, credential_epoch = ? WHERE id = ?", hash, epoch, id)
			return err
		case "revoke", "archive":
			if state == "archived" && operation == "revoke" {
				return errEngineInput
			}
			next := "revoked"
			if operation == "archive" {
				next = "archived"
			}
			_, err := tx.ExecContext(ctx, "UPDATE machines SET state = ?, credential_epoch = ? WHERE id = ?", next, randomConsoleToken(), id)
			return err
		case "delete":
			if state != "archived" {
				return errEngineInput
			}
			for _, table := range []string{"delivery", "remediation_windows", "metrics", "signals", "targeted_bans", "feed_targets", "machines"} {
				column, value := "machine", id
				if table == "machines" {
					column = "id"
				} else if table == "targeted_bans" || table == "feed_targets" {
					column, value = "target", "engine:"+id
				}
				if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE "+column+" = ?", value); err != nil {
					return err
				}
			}
		case "ban.save", "ban.remove", "feed.add", "feed.remove":
			if err := changeEngineRule(ctx, tx, id, operation, form); err != nil {
				return err
			}
			return markPAPIRevision(ctx, tx)
		default:
			return errEngineInput
		}
		return nil
	})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		replyError(w, http.StatusNotFound, "engine or feed not found")
	case errors.Is(err, errEngineInput):
		replyError(w, http.StatusBadRequest, errEngineInput.Error())
	case err != nil:
		failure(w, err)
	default:
		reply(w, http.StatusOK, result)
	}
}

func changeEngineRule(ctx context.Context, tx *sql.Tx, id, operation string, form url.Values) error {
	target, value := "engine:"+id, strings.TrimSpace(form.Get("value"))
	if tag := strings.TrimSpace(form.Get("tag")); tag != "" {
		var exists bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM engine_tags WHERE machine = ? AND tag = ?)", id, tag).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return errEngineInput
		}
		target = "tag:" + tag
	}
	switch operation {
	case "ban.save", "ban.remove":
		value, _ = address(value)
		if value == "" {
			return errEngineInput
		}
		if operation == "ban.remove" {
			_, err := tx.ExecContext(ctx, "DELETE FROM targeted_bans WHERE value = ? AND target = ?", value, target)
			return err
		}
		duration, err := time.ParseDuration(form.Get("duration"))
		reason := strings.TrimSpace(form.Get("reason"))
		if err != nil || duration < time.Second || duration > 90*24*time.Hour || reason == "" || len(reason) > 256 {
			return errEngineInput
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO targeted_bans VALUES (?, ?, ?, ?) ON CONFLICT(target, value)
			DO UPDATE SET expires_at = excluded.expires_at, reason = excluded.reason`, target, value, time.Now().Add(duration).Unix(), reason)
		return err
	case "feed.add", "feed.remove":
		if value == "tor-exits" {
			return errEngineInput
		}
		if operation == "feed.remove" {
			_, err := tx.ExecContext(ctx, "DELETE FROM feed_targets WHERE feed = ? AND target = ?", value, target)
			return err
		}
		if value != "spamhaus-drop" {
			var found string
			if err := tx.QueryRowContext(ctx, "SELECT source FROM feed_snapshots WHERE source = ?", value).Scan(&found); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO scoped_feeds VALUES (?)", value); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO feed_targets VALUES (?, ?)", value, target)
		return err
	default:
		return errEngineInput
	}
}
