package control

import (
	"context"
	"database/sql"
	"time"
)

type rankRow struct {
	Name  string
	Count int
	Width int
}
type overviewStats struct {
	Signals, Watchers, Blocks, Allows int
	Origins                           originChart
	Scenarios, Countries, Networks    []rankRow
	Map                               []countryShape
}

func (s *Store) overviewWindow(ctx context.Context, now time.Time, start, end int64) (overviewStats, error) {
	var stats overviewStats
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return stats, err
	}
	defer tx.Rollback()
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
	return stats, nil
}
