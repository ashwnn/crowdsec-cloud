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
	totals, err := consoleRows(ctx, a.store.db, `SELECT machine, bouncer, origin, unit, SUM(dropped), SUM(processed)
		FROM remediation_windows WHERE stamp >= ? AND stamp < ?
		GROUP BY machine, bouncer, origin, unit ORDER BY machine, bouncer, unit, origin LIMIT 1000`,
		func(row *sql.Rows) (remediationTotal, error) {
			var item remediationTotal
			err := row.Scan(&item.Machine, &item.Bouncer, &item.Origin, &item.Unit, &item.Dropped, &item.Processed)
			return item, err
		}, tr.Start, tr.End)
	if err != nil {
		failure(w, err)
		return
	}
	surge, err := a.store.remediationSurge(ctx, now)
	if err != nil {
		failure(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"totals": totals, "surge": surge, "surging": surge.triggered(50)})
}
