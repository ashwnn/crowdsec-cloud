package control

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

const reputationWindow = 24 * time.Hour

const reputation = `
	SELECT value, COUNT(DISTINCT machine) * 25 AS score, MAX(received_at) AS latest
	FROM signals
	WHERE received_at > ? AND received_at <= ? AND INSTR(value, '/') = 0
	GROUP BY value`

const correlatedBans = `
	SELECT value, latest + 3600 AS expires_at FROM (` + reputation + `)
	WHERE score >= 75 AND latest + 3600 > ?`

// SetPolicy adds or replaces a timed allow or ban, recording the change.
func (s *Store) SetPolicy(ctx context.Context, action, raw, reason string, ttl time.Duration) error {
	if ttl < time.Second || ttl > 365*24*time.Hour {
		return errors.New("duration must be between 1s and 8760h")
	}
	now := time.Now()
	return s.changePolicy(ctx, "", action, raw, reason, now.Unix(), now.Add(ttl).Unix(), false)
}

// RemovePolicy removes an override, recording its removal.
func (s *Store) RemovePolicy(ctx context.Context, action, raw, reason string) error {
	return s.changePolicy(ctx, "", action, raw, reason, time.Now().Unix(), 0, true)
}

func (s *Store) changePolicy(ctx context.Context, actor, action, raw, reason string, now, expiry int64, remove bool) error {
	value, _ := address(strings.TrimSpace(raw))
	reason = strings.TrimSpace(reason)
	if value == "" || (action != "allow" && action != "ban") || len(reason) < 1 || len(reason) > 256 {
		return errors.New("provide allow or ban, an IP or CIDR, and a reason of 1–256 bytes")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	operation := "set"
	if remove {
		err = tx.QueryRowContext(ctx, "DELETE FROM policy WHERE action = ? AND value = ? RETURNING expires_at", action, value).Scan(&expiry)
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("override not found")
		}
		operation = "remove"
	} else {
		_, err = tx.ExecContext(ctx, `INSERT INTO policy (action, value, expires_at, reason) VALUES (?, ?, ?, ?)
			ON CONFLICT(action, value) DO UPDATE SET expires_at = excluded.expires_at, reason = excluded.reason`, action, value, expiry, reason)
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO policy_audit (action, value, operation, reason, expires_at, changed_at)
		VALUES (?, ?, ?, ?, ?, ?)`, action, value, operation, reason, expiry, now); err != nil {
		return err
	}
	if actor != "" {
		if err := consoleAudit(ctx, tx, actor, "policy."+action+"."+operation, value); err != nil {
			return err
		}
	}
	if err := markPAPIRevision(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}
