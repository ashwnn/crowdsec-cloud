package control

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

type volumeBar struct {
	X, Y, Height, Color int
	Label               string
}

type chartTick struct {
	Position int
	Label    string
}

type volumeChart struct {
	Bars          []volumeBar
	Legend        []chartSeries
	Values, Hours []chartTick
}

type chartSeries struct {
	Name  string
	Color int
}

func hourlyChart(ctx context.Context, tx *sql.Tx, start, end int64, ranks []rankRow) (volumeChart, error) {
	var chart volumeChart
	top := make(map[string]int)
	for i, row := range ranks[:min(4, len(ranks))] {
		top[row.Name] = i
		chart.Legend = append(chart.Legend, chartSeries{row.Name, i})
	}
	var buckets [24][5]int
	var totals [24]int
	rows, err := tx.QueryContext(ctx, `SELECT (received_at - ?) / 3600, scenario, COUNT(*) FROM signals
		WHERE received_at >= ? AND received_at < ? GROUP BY 1, 2`, start, start, end)
	if err != nil {
		return chart, err
	}
	defer rows.Close()
	other, peak := false, 0
	for rows.Next() {
		var h, count int
		var name string
		if err := rows.Scan(&h, &name, &count); err != nil {
			return chart, err
		}
		i, ok := top[name]
		if !ok {
			i = 4
			other = true
		}
		buckets[h][i] += count
		totals[h] += count
		peak = max(peak, totals[h])
	}
	if err := rows.Err(); err != nil {
		return chart, err
	}
	if other {
		chart.Legend = append(chart.Legend, chartSeries{"Other scenarios", 4})
	}
	step := max(1, (peak+3)/4)
	for i := 0; i <= 4; i++ {
		chart.Values = append(chart.Values, chartTick{200 - i*45, fmt.Sprint(i * step)})
	}
	for h, bucket := range buckets {
		stamp := time.Unix(start+int64(h)*3600, 0).UTC()
		x := 46 + h*27
		if h%4 == 0 || h == 23 {
			chart.Hours = append(chart.Hours, chartTick{x + 9, stamp.Format("15:04")})
		}
		used := 0
		for i, count := range bucket {
			if count == 0 {
				continue
			}
			height := (used+count)*180/(step*4) - used*180/(step*4)
			used += count
			name := "Other scenarios"
			if i != 4 {
				name = chart.Legend[i].Name
			}
			chart.Bars = append(chart.Bars, volumeBar{x, 200 - used*180/(step*4), max(1, height), i,
				fmt.Sprintf("%s UTC · %s: %d alerts", stamp.Format("02 Jan 15:04"), name, count)})
		}
	}
	return chart, nil
}

type originSlice struct {
	Name         string
	Count, Color int
	Dash, Offset string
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
	var used float64
	for i := range chart.Parts {
		part := &chart.Parts[i]
		size := 100 * float64(part.Count) / float64(max(1, chart.Total))
		part.Dash = fmt.Sprintf("%.8f %.8f", size, 100-size)
		part.Offset = fmt.Sprintf("%.8f", -used)
		used += size
	}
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
