package control

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

// Store owns the database. Close it after requests and background jobs stop.
type Store struct {
	db    *sql.DB
	feodo feodoSnapshot
}

// Open creates or opens a single-node SQLite store and applies its migrations.
func Open(ctx context.Context, path string) (*Store, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(absolute, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	uri := url.URL{Scheme: "file", Path: absolute, RawQuery: "_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)"}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := migrate(ctx, db); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// Close releases the store's database handle.
func (s *Store) Close() error { return s.db.Close() }

var migrations = []string{`
CREATE TABLE machines (
	id TEXT PRIMARY KEY,
	password_hash BLOB NOT NULL,
	created_at INTEGER NOT NULL,
	last_seen INTEGER NOT NULL DEFAULT 0,
	scenarios TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE signing_keys (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	key BLOB NOT NULL CHECK (length(key) = 32)
);`, `
CREATE TABLE signals (
	machine TEXT NOT NULL REFERENCES machines(id),
	id TEXT NOT NULL,
	value TEXT NOT NULL,
	scenario TEXT NOT NULL,
	received_at INTEGER NOT NULL,
	PRIMARY KEY (machine, id)
);
CREATE INDEX signals_window ON signals(received_at, value);
CREATE TABLE metrics (
	machine TEXT NOT NULL REFERENCES machines(id),
	kind TEXT NOT NULL,
	payload TEXT NOT NULL,
	received_at INTEGER NOT NULL,
	PRIMARY KEY (machine, kind)
);
CREATE TABLE policy (
	action TEXT NOT NULL CHECK (action IN ('allow', 'ban')),
	value TEXT NOT NULL,
	expires_at INTEGER NOT NULL,
	reason TEXT NOT NULL,
	PRIMARY KEY (action, value)
);
CREATE TABLE feed_entries (
	feed TEXT NOT NULL,
	value TEXT NOT NULL,
	expires_at INTEGER NOT NULL,
	PRIMARY KEY (feed, value)
);
CREATE TABLE delivery (
	machine TEXT NOT NULL REFERENCES machines(id),
	value TEXT NOT NULL,
	expires_at INTEGER NOT NULL,
	PRIMARY KEY (machine, value)
);`, `
CREATE INDEX signals_reputation ON signals(received_at, value, machine);
CREATE TABLE feed_snapshots (
	source TEXT PRIMARY KEY,
	fetched_at INTEGER NOT NULL,
	metadata TEXT NOT NULL
);
CREATE TABLE policy_audit (
	id INTEGER PRIMARY KEY,
	action TEXT NOT NULL,
	value TEXT NOT NULL,
	operation TEXT NOT NULL,
	reason TEXT NOT NULL,
	expires_at INTEGER NOT NULL,
	changed_at INTEGER NOT NULL
);`, `
CREATE TABLE console_users (
	name TEXT PRIMARY KEY,
	password_hash BLOB NOT NULL,
	role TEXT NOT NULL CHECK (role IN ('admin', 'viewer')),
	created_at INTEGER NOT NULL
);
CREATE TABLE console_sessions (
	digest BLOB PRIMARY KEY,
	username TEXT NOT NULL REFERENCES console_users(name) ON DELETE CASCADE,
	expires_at INTEGER NOT NULL
);
CREATE INDEX console_sessions_expiry ON console_sessions(expires_at);
CREATE TABLE console_tokens (
	id TEXT PRIMARY KEY,
	digest BLOB NOT NULL UNIQUE,
	username TEXT NOT NULL REFERENCES console_users(name) ON DELETE CASCADE,
	label TEXT NOT NULL,
	expires_at INTEGER NOT NULL
);
CREATE TABLE console_audit (
	id INTEGER PRIMARY KEY,
	actor TEXT NOT NULL,
	action TEXT NOT NULL,
	target TEXT NOT NULL,
	created_at INTEGER NOT NULL
);`, `
CREATE TABLE signal_source_metadata (
	machine TEXT NOT NULL,
	signal_id TEXT NOT NULL,
	country TEXT NOT NULL,
	asn INTEGER NOT NULL,
	PRIMARY KEY (machine, signal_id),
	FOREIGN KEY (machine, signal_id) REFERENCES signals(machine, id) ON DELETE CASCADE
);
CREATE TABLE feed_preferences (
	source TEXT PRIMARY KEY,
	enabled INTEGER NOT NULL CHECK (enabled IN (0, 1))
);`, `
CREATE TABLE console_totp (
	username TEXT PRIMARY KEY REFERENCES console_users(name) ON DELETE CASCADE,
	seed BLOB NOT NULL,
	last_counter INTEGER NOT NULL
);`, `
CREATE TABLE feed_size_history (
	source TEXT NOT NULL REFERENCES feed_snapshots(source) ON DELETE CASCADE,
	day INTEGER NOT NULL,
	size INTEGER NOT NULL,
	PRIMARY KEY (source, day)
);`, `
ALTER TABLE console_users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1));
CREATE TRIGGER console_last_admin_update BEFORE UPDATE OF role, disabled ON console_users
WHEN OLD.role = 'admin' AND OLD.disabled = 0 AND (NEW.role <> 'admin' OR NEW.disabled = 1)
	AND NOT EXISTS (SELECT 1 FROM console_users WHERE role = 'admin' AND disabled = 0 AND name <> OLD.name)
BEGIN
	SELECT RAISE(ABORT, 'last active administrator');
END;
CREATE TRIGGER console_last_admin_delete BEFORE DELETE ON console_users
WHEN OLD.role = 'admin' AND OLD.disabled = 0
	AND NOT EXISTS (SELECT 1 FROM console_users WHERE role = 'admin' AND disabled = 0 AND name <> OLD.name)
BEGIN
	SELECT RAISE(ABORT, 'last active administrator');
END;
`, `
CREATE TABLE signal_context (
	machine TEXT NOT NULL,
	signal_id TEXT NOT NULL,
	fields TEXT NOT NULL,
	PRIMARY KEY (machine, signal_id),
	FOREIGN KEY (machine, signal_id) REFERENCES signals(machine, id) ON DELETE CASCADE
);
`, `
ALTER TABLE machines ADD COLUMN display_name TEXT NOT NULL DEFAULT '';
ALTER TABLE machines ADD COLUMN credential_epoch TEXT NOT NULL DEFAULT '';
ALTER TABLE machines ADD COLUMN state TEXT NOT NULL DEFAULT 'active' CHECK(state IN ('active','revoked','archived'));
CREATE TABLE engine_tags (
	machine TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	tag TEXT NOT NULL,
	PRIMARY KEY (machine, tag)
);
CREATE TABLE targeted_bans (
	target TEXT NOT NULL,
	value TEXT NOT NULL,
	expires_at INTEGER NOT NULL,
	reason TEXT NOT NULL,
	PRIMARY KEY (target, value)
);
CREATE TABLE feed_targets (
	feed TEXT NOT NULL,
	target TEXT NOT NULL,
	PRIMARY KEY (feed, target)
);
CREATE TABLE scoped_feeds (feed TEXT PRIMARY KEY);
`, `
CREATE TABLE remediation_windows (
	machine TEXT NOT NULL REFERENCES machines(id),
	bouncer TEXT NOT NULL,
	stamp INTEGER NOT NULL,
	window INTEGER NOT NULL,
	origin TEXT NOT NULL,
	unit TEXT NOT NULL,
	dropped REAL NOT NULL,
	processed REAL NOT NULL,
	PRIMARY KEY(machine,bouncer,stamp,window,origin,unit)
);
CREATE INDEX remediation_by_stamp ON remediation_windows(stamp);
CREATE TABLE notification_rules (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	destination TEXT NOT NULL,
	minimum INTEGER NOT NULL
);
CREATE TABLE notification_attempts (
	rule TEXT NOT NULL REFERENCES notification_rules(id) ON DELETE CASCADE,
	bucket INTEGER NOT NULL,
	status TEXT NOT NULL,
	attempts INTEGER NOT NULL,
	PRIMARY KEY(rule,bucket)
);
`, `
CREATE TABLE blocklist_destinations (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	format TEXT NOT NULL,
	key_hash BLOB NOT NULL,
	expires_at INTEGER NOT NULL
);
CREATE TABLE destination_subscriptions (
	destination TEXT NOT NULL REFERENCES blocklist_destinations(id) ON DELETE CASCADE,
	feed TEXT NOT NULL,
	PRIMARY KEY(destination,feed)
);
`, `
CREATE TABLE papi_revision (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	stamp INTEGER NOT NULL
);
INSERT INTO papi_revision VALUES (1, 0);
`, `
CREATE TABLE signal_evidence (
	machine TEXT NOT NULL,
	id TEXT NOT NULL,
	fields TEXT NOT NULL,
	PRIMARY KEY (machine, id),
	FOREIGN KEY (machine, id) REFERENCES signals(machine, id) ON DELETE CASCADE
);
`, `
CREATE TABLE console_passkeys (
	id BLOB PRIMARY KEY NOT NULL,
	username TEXT NOT NULL REFERENCES console_users(name) ON DELETE CASCADE,
	name TEXT NOT NULL,
	credential TEXT NOT NULL
);
CREATE INDEX console_passkeys_user ON console_passkeys(username);
CREATE TABLE console_passkey_ceremonies (
	binding BLOB NOT NULL,
	kind TEXT NOT NULL,
	username TEXT NOT NULL,
	name TEXT NOT NULL,
	hash BLOB NOT NULL,
	state TEXT NOT NULL,
	expiry INTEGER NOT NULL,
	PRIMARY KEY(binding, kind)
);
`, `
CREATE TABLE notification_rule_options (
	rule TEXT PRIMARY KEY REFERENCES notification_rules(id) ON DELETE CASCADE,
	events TEXT NOT NULL, destinations TEXT NOT NULL, filter TEXT NOT NULL,
	throttle INTEGER NOT NULL, created INTEGER NOT NULL
);
CREATE TABLE notification_history (
	id INTEGER PRIMARY KEY,
	rule TEXT NOT NULL, destination TEXT NOT NULL, kind TEXT NOT NULL, event_key TEXT NOT NULL,
	stamp INTEGER NOT NULL, status TEXT NOT NULL,
	UNIQUE(rule,destination,kind,event_key)
);
CREATE TABLE feed_refresh_failures (
	source TEXT PRIMARY KEY, stamp INTEGER NOT NULL
);
`}

func migrate(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var current int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&current); err != nil {
		return err
	}
	if current > len(migrations) {
		return fmt.Errorf("database version %d is newer than this binary", current)
	}
	for i := current; i < len(migrations); i++ {
		if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", i+1)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) signingKey(ctx context.Context) ([]byte, error) {
	var candidate [32]byte
	rand.Read(candidate[:])
	_, err := s.db.ExecContext(ctx, "INSERT INTO signing_keys (id, key) VALUES (1, ?) ON CONFLICT DO NOTHING", candidate[:])
	if err != nil {
		return nil, err
	}
	var key []byte
	err = s.db.QueryRowContext(ctx, "SELECT key FROM signing_keys WHERE id = 1").Scan(&key)
	return key, err
}

var errMachineExists = errors.New("machine already exists")

func (s *Store) createMachine(ctx context.Context, id string, hash []byte, actor string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "INSERT INTO machines (id, password_hash, created_at, credential_epoch) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING", id, hash, time.Now().Unix(), randomConsoleToken())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return errMachineExists
	}
	if actor != "" {
		if err := consoleAudit(ctx, tx, actor, "agent.create", id); err != nil {
			return err
		}
	}
	return tx.Commit()
}
