package control

import (
	"context"
	"database/sql"
	"net/http"
	"strconv"
	"time"
)

type consoleRange struct {
	Start int64 `json:"start"`
	End   int64 `json:"end"`
	Step  int64 `json:"step"`
}

func consoleTimeRange(r *http.Request, now time.Time) (consoleRange, bool) {
	q := r.URL.Query()
	end := now.Truncate(time.Hour).Add(time.Hour).Unix()
	start := end - 24*3600
	if q.Has("from") || q.Has("to") {
		var err1, err2 error
		start, err1 = strconv.ParseInt(q.Get("from"), 10, 64)
		end, err2 = strconv.ParseInt(q.Get("to"), 10, 64)
		if err1 != nil || err2 != nil || start < 0 || end <= start || end-start > 90*86400 {
			return consoleRange{}, false
		}
	}
	step := int64(3600)
	if span := end - start; span <= 6*3600 {
		step = 300
	} else if span > 3*86400 {
		step = 86400
	}
	return consoleRange{Start: start, End: end, Step: step}, true
}

type consoleSeriesPoint struct {
	Timestamp int64  `json:"timestamp"`
	Scenario  string `json:"scenario"`
	Count     int    `json:"count"`
}

func (s *Store) consoleSeries(ctx context.Context, tr consoleRange) ([]consoleSeriesPoint, error) {
	return consoleRows(ctx, s.db, `WITH top AS (
		SELECT scenario FROM signals WHERE received_at >= ? AND received_at < ?
		GROUP BY scenario ORDER BY COUNT(*) DESC, scenario LIMIT 5)
		SELECT (? + ((received_at - ?) / ?) * ?),
			CASE WHEN scenario IN (SELECT scenario FROM top) THEN scenario ELSE '(Other scenarios)' END, COUNT(*)
		FROM signals WHERE received_at >= ? AND received_at < ? GROUP BY 1, 2 ORDER BY 1, 2`,
		func(row *sql.Rows) (consoleSeriesPoint, error) {
			var point consoleSeriesPoint
			err := row.Scan(&point.Timestamp, &point.Scenario, &point.Count)
			return point, err
		}, tr.Start, tr.End, tr.Start, tr.Start, tr.Step, tr.Step, tr.Start, tr.End)
}

func (a *api) consoleAPIOverview(w http.ResponseWriter, r *http.Request) {
	now, ctx := time.Now(), r.Context()
	tr, ok := consoleTimeRange(r, now)
	if !ok {
		replyError(w, http.StatusBadRequest, "invalid time range")
		return
	}
	stats, err := a.store.overviewWindow(ctx, now, tr.Start, tr.End)
	if err != nil {
		failure(w, err)
		return
	}
	series, err := a.store.consoleSeries(ctx, tr)
	if err != nil {
		failure(w, err)
		return
	}
	watchers, err := a.store.consoleWatchers(ctx, now, 6)
	if err != nil {
		failure(w, err)
		return
	}
	alerts, err := a.store.consoleAlertsInRange(ctx, now, "", "", "", tr.Start, tr.End, 6)
	if err != nil {
		failure(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"stats": stats, "watchers": watchers, "alerts": alerts, "series": series, "range": tr})
}
