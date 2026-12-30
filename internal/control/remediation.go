package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"time"
)

type usageComponent struct {
	Name    string `json:"name"`
	Metrics []struct {
		Meta struct {
			Stamp  int64 `json:"utc_now_timestamp"`
			Window int64 `json:"window_size_seconds"`
		} `json:"meta"`
		Items []struct {
			Name   string            `json:"name"`
			Unit   string            `json:"unit"`
			Value  float64           `json:"value"`
			Labels map[string]string `json:"labels"`
		} `json:"items"`
	} `json:"metrics"`
}

func saveRemediation(ctx context.Context, tx *sql.Tx, machine, body string, now int64) error {
	var metrics struct {
		Components []usageComponent `json:"remediation_components"`
	}
	if json.Unmarshal([]byte(body), &metrics) != nil {
		return nil
	}
	type key struct {
		name, origin, unit string
		stamp, window      int64
	}
	type totals struct{ dropped, processed float64 }
	samples := make(map[key]totals)
	for _, component := range metrics.Components {
		if component.Name == "" || len(component.Name) > 255 {
			continue
		}
		for _, batch := range component.Metrics {
			if batch.Meta.Stamp > now+300 || batch.Meta.Stamp < now-90*86400 || batch.Meta.Window < 1 || batch.Meta.Window > 86400 {
				continue
			}
			for _, item := range batch.Items {
				if item.Value < 0 || item.Value > 1e16 || (item.Name != "dropped" && item.Name != "processed") ||
					(item.Unit != "packet" && item.Unit != "byte" && item.Unit != "request") {
					continue
				}
				origin := item.Labels["origin"]
				if len(origin) > 128 {
					continue
				}
				k := key{component.Name, origin, item.Unit, batch.Meta.Stamp, batch.Meta.Window}
				value := samples[k]
				if item.Name == "dropped" {
					value.dropped += item.Value
				} else {
					value.processed += item.Value
				}
				samples[k] = value
			}
		}
	}
	for k, value := range samples {
		if _, err := tx.ExecContext(ctx, `INSERT INTO remediation_windows VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT DO NOTHING`, machine, k.name, k.stamp, k.window, k.origin, k.unit, value.dropped, value.processed); err != nil {
			return err
		}
	}
	return nil
}

type remediationTotal struct {
	Machine, Bouncer, Origin, Unit string
	Dropped, Processed             float64
}

type surgeReading struct {
	Bucket            int64
	Blocked, Baseline float64
	Hours             int
	Test              bool `json:"-"`
}

func (s *Store) remediationSurge(ctx context.Context, now time.Time) (surgeReading, error) {
	current := now.Add(-5 * time.Minute).Truncate(time.Hour).Add(-time.Hour).Unix()
	reading := surgeReading{Bucket: current}
	err := s.db.QueryRowContext(ctx, `WITH hours AS (
		SELECT ((stamp - 1) / 3600) * 3600 AS bucket, SUM(dropped) AS blocked
		FROM remediation_windows WHERE unit = 'packet' AND stamp > ? AND stamp <= ? GROUP BY 1)
		SELECT COALESCE(MAX(CASE WHEN bucket = ? THEN blocked END), 0),
		COALESCE(AVG(CASE WHEN bucket < ? THEN blocked END), 0),
		COUNT(CASE WHEN bucket < ? THEN 1 END) FROM hours`, current-24*3600, current+3600, current, current, current).
		Scan(&reading.Blocked, &reading.Baseline, &reading.Hours)
	return reading, err
}

func (s surgeReading) triggered(minimum float64) bool {
	return s.Hours >= 6 && s.Blocked >= max(minimum, 3*s.Baseline)
}

func (a *api) remediationView(w http.ResponseWriter, r *http.Request, _ consoleIdentity) {
	now, ctx := time.Now(), r.Context()
	tr, ok := consoleTimeRange(r, now)
	if !ok {
		replyError(w, http.StatusBadRequest, "invalid time range")
		return
	}
	machine, tag := r.URL.Query().Get("machine"), r.URL.Query().Get("tag")
	const scope = ` AND (?='' OR machine=?) AND (?='' OR EXISTS
		(SELECT 1 FROM engine_tags WHERE engine_tags.machine=src.machine AND tag=?))`
	args := []any{tr.Start, tr.End, machine, machine, tag, tag}
	totals, err := consoleRows(ctx, a.store.db, `SELECT machine, bouncer, origin, unit, SUM(dropped), SUM(processed)
		FROM remediation_windows src WHERE stamp >= ? AND stamp < ?`+scope+`
		GROUP BY machine, bouncer, origin, unit ORDER BY machine, bouncer, unit, origin LIMIT 1001`,
		func(row *sql.Rows) (remediationTotal, error) {
			var item remediationTotal
			err := row.Scan(&item.Machine, &item.Bouncer, &item.Origin, &item.Unit, &item.Dropped, &item.Processed)
			return item, err
		}, args...)
	if err != nil {
		failure(w, err)
		return
	}
	surge, err := a.store.remediationSurge(ctx, now)
	if err != nil {
		failure(w, err)
		return
	}
	type point struct {
		Day   int64
		Label string
		Value float64
	}
	scan := func(row *sql.Rows) (point, error) {
		var p point
		err := row.Scan(&p.Day, &p.Label, &p.Value)
		return p, err
	}
	traffic := func(step int64) ([]point, error) {
		return consoleRows(ctx, a.store.db, `SELECT stamp / ? * ?, unit, SUM(dropped)
			FROM remediation_windows src WHERE stamp >= ? AND stamp < ?`+scope+` GROUP BY 1,2 ORDER BY 1,2`,
			scan, append([]any{step, step}, args...)...)
	}
	daily, err := traffic(86400)
	if err != nil {
		failure(w, err)
		return
	}
	trend := daily
	if tr.Step != 86400 {
		trend, err = traffic(tr.Step)
		if err != nil {
			failure(w, err)
			return
		}
	}
	previousArgs := append([]any{max(0, tr.Start-(tr.End-tr.Start)), tr.Start}, args[2:]...)
	previous, err := consoleRows(ctx, a.store.db, `SELECT 0, unit, SUM(dropped) FROM remediation_windows src
		WHERE stamp >= ? AND stamp < ?`+scope+` GROUP BY 2`, scan, previousArgs...)
	if err != nil {
		failure(w, err)
		return
	}
	intents, err := consoleRows(ctx, a.store.db, `SELECT received_at / 86400 * 86400,
		CASE WHEN lower(scenario) LIKE '%ssh%' AND (lower(scenario) LIKE '%-bf%' OR lower(scenario) LIKE '%brute%') THEN 'SSH Bruteforce'
		WHEN lower(scenario) LIKE '%fingerprint%' THEN 'Fingerprint Attempt'
		WHEN lower(scenario) LIKE '%http%' AND (lower(scenario) LIKE '%dos%' OR lower(scenario) LIKE '%flood%') THEN 'HTTP DoS'
		WHEN lower(scenario) LIKE '%http%' AND (lower(scenario) LIKE '%cve%' OR lower(scenario) LIKE '%exploit%' OR lower(scenario) LIKE '%sqli%' OR lower(scenario) LIKE '%traversal%') THEN 'HTTP Exploit'
		WHEN lower(scenario) LIKE '%http%' AND (lower(scenario) LIKE '%scan%' OR lower(scenario) LIKE '%probe%') THEN 'HTTP Scan'
		ELSE 'Other / Unclassified' END, COUNT(*) FROM signals src WHERE received_at >= ? AND received_at < ?`+scope+`
		GROUP BY 1,2 ORDER BY 1,2`, scan, args...)
	if err != nil {
		failure(w, err)
		return
	}
	tags, err := consoleRows(ctx, a.store.db, "SELECT DISTINCT tag FROM engine_tags ORDER BY tag LIMIT 1000", scanEngineString)
	if err != nil {
		failure(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"totals": totals[:min(len(totals), 1000)], "truncated": len(totals) > 1000,
		"tags": tags, "range": tr, "trend": trend, "daily": daily, "previous": previous, "intents": intents,
		"surge": surge, "surging": surge.triggered(50)})
}
