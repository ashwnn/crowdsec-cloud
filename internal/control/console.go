package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	_ "embed"
	"html/template"
	"net/http"
	"time"
)

//go:embed console.html
var consoleHTML string

//go:embed console.css
var consoleCSS string

var consolePage = template.Must(template.New("console").Parse(consoleHTML))

type watcherStatus struct {
	Name, Status, Reported string
}

type recentAlert struct {
	Value, Scenario, Watcher, Reported string
	Exit                               bool
}

type consoleData struct {
	Watchers []watcherStatus
	Alerts   []recentAlert
}

func (a *api) console(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'")
	name, password, ok := r.BasicAuth()
	want, got := sha256.Sum256([]byte(a.config.ConsolePassword)), sha256.Sum256([]byte(password))
	if !ok || name != "admin" || subtle.ConstantTimeCompare(want[:], got[:]) != 1 {
		w.Header().Set("WWW-Authenticate", `Basic realm="CrowdSec Cloud", charset="UTF-8"`)
		http.Error(w, "Console credentials required", http.StatusUnauthorized)
		return
	}
	data, err := a.store.consoleData(r.Context(), time.Now())
	if err != nil {
		failure(w, err)
		return
	}
	var buf bytes.Buffer
	if err := consolePage.Execute(&buf, data); err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

func serveConsoleCSS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write([]byte(consoleCSS))
}

func (s *Store) consoleData(ctx context.Context, now time.Time) (consoleData, error) {
	var data consoleData
	var err error
	data.Watchers, err = consoleRows(ctx, s.db, `SELECT id, last_seen FROM machines ORDER BY last_seen DESC, id LIMIT 30`, func(row *sql.Rows) (watcherStatus, error) {
		var item watcherStatus
		var seen int64
		err := row.Scan(&item.Name, &seen)
		item.Status = "Awaiting metrics"
		if seen != 0 {
			item.Reported = consoleDate(seen)
			item.Status = "Reporting"
			if now.Sub(time.Unix(seen, 0)) > 90*time.Minute {
				item.Status = "Metrics stale"
			}
		}
		return item, err
	})
	if err != nil {
		return data, err
	}
	data.Alerts, err = consoleRows(ctx, s.db, `SELECT value, scenario, machine, received_at,
		EXISTS(SELECT 1 FROM feed_entries WHERE feed = 'tor-exits' AND feed_entries.value = signals.value AND expires_at > ?)
		FROM signals ORDER BY received_at DESC LIMIT 30`, func(row *sql.Rows) (recentAlert, error) {
		var item recentAlert
		var seen int64
		err := row.Scan(&item.Value, &item.Scenario, &item.Watcher, &seen, &item.Exit)
		item.Reported = consoleDate(seen)
		return item, err
	}, now.Unix())
	return data, err
}

func consoleRows[T any](ctx context.Context, db *sql.DB, query string, scan func(*sql.Rows) (T, error), args ...any) ([]T, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		item, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func consoleDate(unix int64) string {
	return time.Unix(unix, 0).UTC().Format("02 Jan 15:04")
}
