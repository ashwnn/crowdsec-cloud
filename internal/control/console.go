package control

import (
	"context"
	"database/sql"
	"time"
)

type watcherStatus struct {
	Name, Status, Reported string
	Age, Trend             string
	DisplayName, State     string
	Alerts                 int
}

type recentAlert struct {
	Value, Scenario, Watcher, Reported string
	Exit                               bool
}

func (s *Store) consoleWatchers(ctx context.Context, now time.Time, limit int) ([]watcherStatus, error) {
	return consoleRows(ctx, s.db, `SELECT m.id, m.display_name, m.state, COALESCE(MAX(r.received_at), 0) AS seen
		FROM machines m LEFT JOIN metrics r ON r.machine = m.id
		GROUP BY m.id ORDER BY seen DESC, m.id LIMIT ?`, func(row *sql.Rows) (watcherStatus, error) {
		var item watcherStatus
		var seen int64
		err := row.Scan(&item.Name, &item.DisplayName, &item.State, &seen)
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

func (s *Store) consoleAlertsInRange(ctx context.Context, now time.Time, scenario, watcher, source string, start, end int64, limit int) ([]recentAlert, error) {
	return consoleRows(ctx, s.db, `SELECT value, scenario, machine, received_at,
		EXISTS(SELECT 1 FROM feed_entries WHERE feed = 'tor-exits' AND feed_entries.value = signals.value AND expires_at > ?)
		AND NOT EXISTS(SELECT 1 FROM feed_preferences WHERE source = 'tor-exits' AND enabled = 0)
		FROM signals WHERE (? = '' OR scenario = ?) AND (? = '' OR machine = ?) AND (? = '' OR value = ?)
		AND received_at >= ? AND received_at < ?
		ORDER BY received_at DESC, machine, id LIMIT ?`, func(row *sql.Rows) (recentAlert, error) {
		var item recentAlert
		var seen int64
		err := row.Scan(&item.Value, &item.Scenario, &item.Watcher, &seen, &item.Exit)
		item.Reported = consoleDate(seen)
		return item, err
	}, now.Unix(), scenario, scenario, watcher, watcher, source, source, start, end, limit)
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
