package control

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
	"time"
)

type rankRow struct {
	Name  string
	Count int
	Width int
}
type overviewStats struct {
	Signals, Watchers, Blocks, Allows int
	Volume                            volumeChart
	Origins                           originChart
	Scenarios, Countries, Networks    []rankRow
	Map                               []countryShape
}

var consoleTitles = map[string]string{
	"": "Overview", "fleet": "Fleet", "alerts": "Alerts", "decisions": "Decisions",
	"blocklists": "Community blocklists", "allowlists": "Allowlists", "topology": "Topology",
}

func (s *Store) loadConsole(r *http.Request, identity consoleIdentity) (consoleData, error) {
	return s.loadConsolePage(r, identity, strings.TrimPrefix(r.URL.Path, "/console/"))
}

func (s *Store) loadConsolePage(r *http.Request, identity consoleIdentity, page string) (consoleData, error) {
	q := r.URL.Query()
	d := consoleData{Page: page, Title: consoleTitles[page], Identity: identity,
		Filter: q.Get("scenario"), Watcher: q.Get("watcher"), Source: q.Get("source")}
	ctx, now := r.Context(), time.Now()
	var err error
	switch page {
	case "":
		d.Stats, err = s.overview(ctx, now)
		if err == nil {
			d.Watchers, err = s.consoleWatchers(ctx, now, 100)
			if err == nil {
				d.Alerts, err = s.consoleAlerts(ctx, now, "", "", "")
				d.Alerts = d.Alerts[:min(len(d.Alerts), 6)]
			}
		}
	case "fleet":
		d.Watchers, err = s.consoleWatchers(ctx, now, 100)
		if err == nil {
			err = s.watcherTrends(ctx, d.Watchers, now)
		}
	case "alerts":
		d.Alerts, err = s.consoleAlerts(ctx, now, d.Filter, d.Watcher, d.Source)
	case "decisions", "allowlists":
		d.Policies, err = s.consolePolicies(ctx, page, now)
	case "blocklists":
		d.Feeds, err = s.consoleFeeds(ctx, now)
		if err == nil {
			d.FeedEntries, err = s.consoleFeedEntries(ctx, q, now)
		}
	case "topology":
		d.Topology, err = s.consoleTopology(ctx, now)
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
	err = tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM signals WHERE received_at >= ? AND received_at < ?),
		(SELECT COUNT(*) FROM machines), (SELECT COUNT(*) FROM policy WHERE action = 'allow' AND expires_at > ?)`,
		start, end, now.Unix()).Scan(&stats.Signals, &stats.Watchers, &stats.Allows)
	if err != nil {
		return stats, err
	}
	stats.Origins, err = decisionOrigins(ctx, tx, now.Unix())
	if err != nil {
		return stats, err
	}
	stats.Blocks = stats.Origins.Bans
	groups := []struct {
		dest  *[]rankRow
		query string
	}{
		{&stats.Scenarios, `SELECT scenario, COUNT(*) FROM signals WHERE received_at >= ? AND received_at < ? GROUP BY scenario ORDER BY 2 DESC, 1 LIMIT 5`},
		{&stats.Countries, `SELECT country, COUNT(*) FROM recent WHERE country != '' GROUP BY country ORDER BY 2 DESC, 1`},
		{&stats.Networks, `SELECT 'AS' || asn, COUNT(*) FROM recent WHERE asn != 0 GROUP BY asn ORDER BY 2 DESC, 1 LIMIT 5`},
	}
	for i, group := range groups {
		query := group.query
		if i > 0 {
			query = `WITH recent AS (SELECT country, asn FROM signals JOIN signal_source_metadata m
				ON m.machine = signals.machine AND m.signal_id = signals.id WHERE received_at >= ? AND received_at < ?) ` + query
		}
		*group.dest, err = consoleRows(ctx, tx, query, func(row *sql.Rows) (rankRow, error) {
			var item rankRow
			err := row.Scan(&item.Name, &item.Count)
			return item, err
		}, start, end)
		if err != nil {
			return stats, err
		}
		for j := range *group.dest {
			items := *group.dest
			items[j].Width = max(1, items[j].Count*100/items[0].Count)
		}
	}
	stats.Map = countryMap(stats.Countries)
	stats.Countries = stats.Countries[:min(5, len(stats.Countries))]
	stats.Volume, err = hourlyChart(ctx, tx, start, end, stats.Scenarios)
	return stats, err
}
