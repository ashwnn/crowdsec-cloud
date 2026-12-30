package control

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

type originSlice struct {
	Name         string
	Count, Color int
}

type originChart struct {
	Bans, Total int
	Parts       []originSlice
}

func decisionOrigins(ctx context.Context, tx *sql.Tx, now int64) (originChart, error) {
	var chart originChart
	active, err := activeBans(ctx, tx, now)
	if err != nil {
		return chart, err
	}
	manual, err := expiries(ctx, tx, "SELECT value, expires_at FROM policy WHERE action = 'ban' AND expires_at > ?", now)
	if err != nil {
		return chart, err
	}
	allow, err := expiries(ctx, tx, "SELECT value, expires_at FROM policy WHERE action = 'allow' AND expires_at > ?", now)
	if err != nil {
		return chart, err
	}
	feed, err := activeFeedEntries(ctx, tx, now)
	if err != nil {
		return chart, err
	}
	dropAllowed(feed, allow)
	var direct int
	for value := range active {
		if _, ok := manual[value]; ok {
			direct++
		}
		delete(feed, value)
	}
	chart.Bans, chart.Total = len(active), len(active)+len(feed)
	chart.Parts = []originSlice{{Name: "Manual", Count: direct, Color: 0}, {Name: "Correlated", Count: len(active) - direct, Color: 1}, {Name: "Feed", Count: len(feed), Color: 2}}
	return chart, nil
}

func sparkPoints(values []int, width, height int) string {
	if len(values) == 0 {
		return ""
	}
	peak, low := values[0], values[0]
	for _, value := range values {
		peak, low = max(peak, value), min(low, value)
	}
	var points strings.Builder
	for i, value := range values {
		x := 2 + i*(width-4)/max(1, len(values)-1)
		y := height - 2 - (value-low)*(height-4)/max(1, peak-low)
		if peak == low {
			y = height / 2
		}
		if i != 0 {
			points.WriteByte(' ')
		}
		fmt.Fprintf(&points, "%d,%d", x, y)
	}
	return points.String()
}

func (s *Store) watcherTrends(ctx context.Context, watchers []watcherStatus, now time.Time) error {
	end := now.Truncate(time.Hour).Add(time.Hour).Unix()
	start := end - 24*3600
	trends := make(map[string][]int, len(watchers))
	for _, watcher := range watchers {
		trends[watcher.Name] = make([]int, 24)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT machine, (received_at - ?) / 3600, COUNT(*)
		FROM signals WHERE received_at >= ? AND received_at < ? GROUP BY 1, 2`, start, start, end)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var hour, count int
		if err := rows.Scan(&name, &hour, &count); err != nil {
			return err
		}
		if trend := trends[name]; trend != nil {
			trend[hour] = count
		}
	}
	for i := range watchers {
		watcher := &watchers[i]
		for _, count := range trends[watcher.Name] {
			watcher.Alerts += count
		}
		watcher.Trend = sparkPoints(trends[watcher.Name], 112, 28)
	}
	return rows.Err()
}
