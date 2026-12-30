package control

import (
	"bytes"
	"context"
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

//go:embed console_theme.js
var consoleTheme string

var consolePage = template.Must(template.New("console").Parse(consoleHTML))

type watcherStatus struct {
	Name, Status, Reported string
	Age, Trend             string
	Alerts                 int
}

type recentAlert struct {
	Value, Scenario, Watcher, Reported string
	Exit                               bool
}

type consoleData struct {
	Watchers                                      []watcherStatus
	Alerts                                        []recentAlert
	Identity                                      consoleIdentity
	Page, Title, Filter, Watcher, Source, Message string
	Notice                                        string
	Stats                                         overviewStats
	Policies                                      []policyRow
	Feeds                                         []feedRow
	FeedEntries                                   feedEntryPage
	Topology                                      topologyGraph
	Token                                         string
	TOTPSeed                                      string
	TOTPEnabled                                   bool
	AgentCredentials                              string
	AgentCA, AgentLoopback, AgentConfigured       bool
	Users                                         []consoleUserRow
	Tokens, Audit                                 []settingsRow
}

func (a *api) console(w http.ResponseWriter, r *http.Request, identity consoleIdentity) {
	data, err := a.store.loadConsole(r, identity)
	if err != nil {
		failure(w, err)
		return
	}
	data.Notice = a.takeConsoleNotice(w, r)
	if data.Page == "fleet" {
		a.consoleFleetConfig(&data)
	}
	a.renderConsole(w, data, http.StatusOK)
}

func (a *api) renderConsole(w http.ResponseWriter, data consoleData, status int) {
	var buf bytes.Buffer
	if err := consolePage.Execute(&buf, data); err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

func serveConsoleCSS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write([]byte(consoleCSS))
}

func serveConsoleTheme(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(consoleTheme))
}

func (s *Store) consoleWatchers(ctx context.Context, now time.Time, limit int) ([]watcherStatus, error) {
	return consoleRows(ctx, s.db, `SELECT m.id, COALESCE(MAX(r.received_at), 0) AS seen
		FROM machines m LEFT JOIN metrics r ON r.machine = m.id
		GROUP BY m.id ORDER BY seen DESC, m.id LIMIT ?`, func(row *sql.Rows) (watcherStatus, error) {
		var item watcherStatus
		var seen int64
		err := row.Scan(&item.Name, &seen)
		item.Status = "Awaiting metrics"
		item.Age = "unknown"
		if seen != 0 {
			item.Reported = consoleDate(seen)
			item.Status = "Reporting"
			item.Age = "fresh"
			if now.Sub(time.Unix(seen, 0)) > 30*time.Minute {
				item.Age = "aging"
			}
			if now.Sub(time.Unix(seen, 0)) > 90*time.Minute {
				item.Status = "Metrics stale"
				item.Age = "stale"
			}
		}
		return item, err
	}, limit)
}

func (s *Store) consoleAlerts(ctx context.Context, now time.Time, scenario, watcher, source string) ([]recentAlert, error) {
	return consoleRows(ctx, s.db, `SELECT value, scenario, machine, received_at,
		EXISTS(SELECT 1 FROM feed_entries WHERE feed = 'tor-exits' AND feed_entries.value = signals.value AND expires_at > ?)
		AND NOT EXISTS(SELECT 1 FROM feed_preferences WHERE source = 'tor-exits' AND enabled = 0)
		FROM signals WHERE (? = '' OR scenario = ?) AND (? = '' OR machine = ?) AND (? = '' OR value = ?)
		ORDER BY received_at DESC, machine, id LIMIT 50`, func(row *sql.Rows) (recentAlert, error) {
		var item recentAlert
		var seen int64
		err := row.Scan(&item.Value, &item.Scenario, &item.Watcher, &seen, &item.Exit)
		item.Reported = consoleDate(seen)
		return item, err
	}, now.Unix(), scenario, scenario, watcher, watcher, source, source)
}

type consoleQuerier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func consoleRows[T any](ctx context.Context, db consoleQuerier, query string, scan func(*sql.Rows) (T, error), args ...any) ([]T, error) {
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
