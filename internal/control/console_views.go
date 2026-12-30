package control

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
	"time"
)

type chartBar struct{ X, Y, Height int }
type rankRow struct {
	Name  string
	Count int
}
type overviewStats struct {
	Signals, Watchers, Blocks, Allows int
	Series                            []chartBar
	Scenarios, Countries, Networks    []rankRow
}

var consoleTitles = map[string]string{
	"": "Overview", "fleet": "Fleet", "alerts": "Alerts", "decisions": "Decisions",
	"blocklists": "Community blocklists", "allowlists": "Allowlists", "topology": "Topology",
}

func (s *Store) loadConsole(r *http.Request, identity consoleIdentity) (consoleData, error) {
	page := strings.TrimPrefix(r.URL.Path, "/console/")
	q := r.URL.Query()
	d := consoleData{Page: page, Title: consoleTitles[page], Identity: identity,
		Filter: q.Get("scenario"), Watcher: q.Get("watcher"), Source: q.Get("source")}
	ctx, now := r.Context(), time.Now()
	var err error
	switch page {
	case "", "topology":
		d.Stats, err = s.overview(ctx, now)
		if err == nil && page == "" {
			d.Watchers, err = s.consoleWatchers(ctx, now)
			if err == nil {
				d.Alerts, err = s.consoleAlerts(ctx, now, "", "", "")
				d.Alerts = d.Alerts[:min(len(d.Alerts), 6)]
			}
		}
	case "fleet":
		d.Watchers, err = s.consoleWatchers(ctx, now)
	case "alerts":
		d.Alerts, err = s.consoleAlerts(ctx, now, d.Filter, d.Watcher, d.Source)
	case "decisions", "allowlists":
		d.Policies, err = s.consolePolicies(ctx, page, now)
	case "blocklists":
		d.Feeds, d.Entries, err = s.consoleFeeds(ctx, q.Get("feed"), now)
	}
	return d, err
}

func (s *Store) overview(ctx context.Context, now time.Time) (overviewStats, error) {
	var stats overviewStats
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return stats, err
	}
	defer tx.Rollback()
	end := now.Truncate(time.Hour).Add(time.Hour).Unix()
	start := end - 24*3600
	err = tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM signals WHERE received_at >= ?),
		(SELECT COUNT(*) FROM machines), (SELECT COUNT(*) FROM policy WHERE action = 'allow' AND expires_at > ?)`,
		start, now.Unix()).Scan(&stats.Signals, &stats.Watchers, &stats.Allows)
	if err != nil {
		return stats, err
	}
	bans, err := activeBans(ctx, tx, now.Unix())
	if err != nil {
		return stats, err
	}
	stats.Blocks = len(bans)
	stats.Series, err = hourlyChart(ctx, tx, start, end)
	if err != nil {
		return stats, err
	}
	groups := []struct {
		dest  *[]rankRow
		query string
	}{
		{&stats.Scenarios, `SELECT scenario, COUNT(*) FROM signals WHERE received_at >= ? GROUP BY scenario ORDER BY 2 DESC, 1 LIMIT 5`},
		{&stats.Countries, `SELECT country, COUNT(*) FROM recent WHERE country != '' GROUP BY country ORDER BY 2 DESC, 1 LIMIT 5`},
		{&stats.Networks, `SELECT 'AS' || asn, COUNT(*) FROM recent WHERE asn != 0 GROUP BY asn ORDER BY 2 DESC, 1 LIMIT 5`},
	}
	for i, group := range groups {
		query := group.query
		if i > 0 {
			query = `WITH recent AS (SELECT country, asn FROM signals JOIN signal_source_metadata m
				ON m.machine = signals.machine AND m.signal_id = signals.id WHERE received_at >= ?) ` + query
		}
		*group.dest, err = consoleRows(ctx, tx, query, func(row *sql.Rows) (rankRow, error) {
			var item rankRow
			err := row.Scan(&item.Name, &item.Count)
			return item, err
		}, start)
		if err != nil {
			return stats, err
		}
	}
	return stats, nil
}

func hourlyChart(ctx context.Context, tx *sql.Tx, start, end int64) ([]chartBar, error) {
	type bucket struct{ Hour, Count int }
	items, err := consoleRows(ctx, tx, `SELECT (received_at - ?) / 3600, COUNT(*) FROM signals
		WHERE received_at >= ? AND received_at < ? GROUP BY 1`, func(row *sql.Rows) (bucket, error) {
		var item bucket
		err := row.Scan(&item.Hour, &item.Count)
		return item, err
	}, start, start, end)
	if err != nil {
		return nil, err
	}
	var maxCount int
	var buckets [24]int
	for _, item := range items {
		buckets[item.Hour] = item.Count
		maxCount = max(maxCount, item.Count)
	}
	bars := make([]chartBar, len(buckets))
	for hour, n := range buckets {
		height := max(2, 146*n/max(1, maxCount))
		bars[hour] = chartBar{X: 12 + hour*25, Y: 163 - height, Height: height}
	}
	return bars, nil
}
