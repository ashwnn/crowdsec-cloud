package control

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"modernc.org/sqlite"
)

func init() {
	sqlite.MustRegisterDeterministicScalarFunction("address_overlap", 2, func(_ *sqlite.FunctionContext, values []driver.Value) (driver.Value, error) {
		left, _ := values[0].(string)
		right, _ := values[1].(string)
		return addressNetwork(left).Overlaps(addressNetwork(right)), nil
	})
}

func addressNetwork(value string) netip.Prefix {
	if ip, err := netip.ParseAddr(value); err == nil && ip.Zone() == "" {
		ip = ip.Unmap()
		return netip.PrefixFrom(ip, ip.BitLen())
	}
	prefix, _ := netip.ParsePrefix(value)
	return prefix.Masked()
}

func saveSignalContext(ctx context.Context, tx *sql.Tx, machine string, alert signal, value string, keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	fields := make(map[string][]string)
	for _, field := range alert.Context {
		if len(field.Value) <= 512 && slices.Contains(keys, field.Key) && len(fields[field.Key]) < 8 {
			fields[field.Key] = append(fields[field.Key], field.Value)
		}
	}
	if len(fields) == 0 {
		return nil
	}
	raw, err := json.Marshal(fields)
	if err == nil {
		_, err = tx.ExecContext(ctx, "INSERT INTO signal_context VALUES (?, ?, ?)", machine, alert.id(value), string(raw))
	}
	return err
}

// PruneAlerts deletes expired alerts and their dependent metadata in bounded batches.
func (s *Store) PruneAlerts(ctx context.Context, cutoff time.Time) error {
	for {
		result, err := s.db.ExecContext(ctx, `DELETE FROM signals WHERE rowid IN
			(SELECT rowid FROM signals WHERE received_at < ? ORDER BY received_at LIMIT 1000)`, cutoff.Unix())
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil || n < 1000 {
			return err
		}
	}
}

type alertFilter struct {
	tr                        consoleRange
	source, scenario, watcher string
	page                      int
	order                     string
}

func parseAlertFilter(r *http.Request, now time.Time) (alertFilter, bool) {
	tr, ok := consoleTimeRange(r, now)
	q := r.URL.Query()
	f := alertFilter{tr: tr, source: strings.TrimSpace(q.Get("source")), scenario: q.Get("scenario"), watcher: q.Get("watcher"), page: 1}
	switch q.Get("sort") {
	case "", "recent":
		f.order = "received_at DESC"
	case "oldest":
		f.order = "received_at ASC"
	case "scenario":
		f.order = "scenario ASC, received_at DESC"
	default:
		return f, false
	}
	if raw := q.Get("page"); raw != "" {
		p, err := strconv.Atoi(raw)
		if err != nil || p < 1 || p > 100000 {
			return f, false
		}
		f.page = p
	}
	return f, ok && (f.source == "" || addressNetwork(f.source).IsValid()) && len(f.scenario) <= 256 && len(f.watcher) <= 128
}

func (f alertFilter) args() []any {
	return []any{f.tr.Start, f.tr.End, f.source, f.source, f.scenario, f.scenario, f.watcher, f.watcher}
}

const alertWhere = ` WHERE received_at >= ? AND received_at < ?
	AND (? = '' OR address_overlap(value, ?)) AND (? = '' OR scenario = ?) AND (? = '' OR machine = ?)`

type investigatedAlert struct {
	recentAlert
	ID      string
	Country string              `json:"Country,omitempty"`
	Context map[string][]string `json:"context,omitempty"`
}

func (s *Store) investigateAlerts(ctx context.Context, now time.Time, f alertFilter, limit, offset int) ([]investigatedAlert, error) {
	return consoleRows(ctx, s.db, `SELECT value, scenario, machine, id, received_at,
		EXISTS(SELECT 1 FROM feed_entries WHERE feed = 'tor-exits' AND value = signals.value AND expires_at > ?)
		AND NOT EXISTS(SELECT 1 FROM feed_preferences WHERE source = 'tor-exits' AND enabled = 0),
		COALESCE((SELECT fields FROM signal_context WHERE machine = signals.machine AND signal_id = signals.id), '{}'),
		COALESCE((SELECT country FROM signal_source_metadata WHERE machine = signals.machine AND signal_id = signals.id), '')
		FROM signals`+alertWhere+` ORDER BY `+f.order+`, machine, id LIMIT ? OFFSET ?`,
		func(row *sql.Rows) (investigatedAlert, error) {
			var item investigatedAlert
			var raw string
			var stamp int64
			err := row.Scan(&item.Value, &item.Scenario, &item.Watcher, &item.ID, &stamp, &item.Exit, &raw, &item.Country)
			item.Reported = consoleDate(stamp)
			if err == nil {
				err = json.Unmarshal([]byte(raw), &item.Context)
			}
			return item, err
		}, append(append([]any{now.Unix()}, f.args()...), limit, offset)...)
}

type alertFacet struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

func (s *Store) alertFacets(ctx context.Context, f alertFilter) (map[string][]alertFacet, error) {
	facets := make(map[string][]alertFacet)
	for _, column := range []string{"scenario", "machine"} {
		selection := f
		if column == "scenario" {
			selection.scenario = ""
		} else {
			selection.watcher = ""
		}
		values, err := consoleRows(ctx, s.db, "SELECT "+column+", COUNT(*) FROM signals"+alertWhere+
			" GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 100", func(row *sql.Rows) (alertFacet, error) {
			var item alertFacet
			err := row.Scan(&item.Value, &item.Count)
			return item, err
		}, selection.args()...)
		if err != nil {
			return nil, err
		}
		facets[column] = values
	}
	return facets, nil
}

func (a *api) alertInvestigation(w http.ResponseWriter, r *http.Request, _ consoleIdentity) {
	now, ctx := time.Now(), r.Context()
	f, ok := parseAlertFilter(r, now)
	if !ok {
		replyError(w, http.StatusBadRequest, "invalid alert filter or time range")
		return
	}
	const pageSize = 50
	alerts, err := a.store.investigateAlerts(ctx, now, f, pageSize+1, (f.page-1)*pageSize)
	if err != nil {
		failure(w, err)
		return
	}
	facets, err := a.store.alertFacets(ctx, f)
	if err != nil {
		failure(w, err)
		return
	}
	next := len(alerts) > pageSize
	reply(w, http.StatusOK, map[string]any{"alerts": alerts[:min(len(alerts), pageSize)], "facets": facets, "page": f.page, "hasNext": next})
}

func (a *api) alertExport(w http.ResponseWriter, r *http.Request, _ consoleIdentity) {
	now := time.Now()
	f, ok := parseAlertFilter(r, now)
	if !ok {
		replyError(w, http.StatusBadRequest, "invalid alert filter or time range")
		return
	}
	alerts, err := a.store.investigateAlerts(r.Context(), now, f, 10001, 0)
	if err != nil {
		failure(w, err)
		return
	}
	if len(alerts) > 10000 {
		replyError(w, http.StatusUnprocessableEntity, "narrow the alert filters to export at most 10,000 rows")
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="crowdsec-alerts.csv"`)
	writer := csv.NewWriter(w)
	_ = writer.Write([]string{"Source", "Scenario", "Engine", "Received (UTC)", "Tor exit"})
	for _, item := range alerts {
		_ = writer.Write([]string{csvText(item.Value), csvText(item.Scenario), csvText(item.Watcher), item.Reported, strconv.FormatBool(item.Exit)})
	}
	writer.Flush()
}

func csvText(value string) string {
	trimmed := strings.TrimLeft(value, " \t\r\n")
	if strings.HasPrefix(value, "\t") || strings.HasPrefix(value, "\r") || strings.HasPrefix(value, "\n") ||
		(trimmed != "" && strings.ContainsRune("=+-@", rune(trimmed[0]))) {
		return "'" + value
	}
	return value
}

func (a *api) alertIP(w http.ResponseWriter, r *http.Request, _ consoleIdentity) {
	now, ctx := time.Now(), r.Context()
	f, ok := parseAlertFilter(r, now)
	ip, err := netip.ParseAddr(r.PathValue("ip"))
	if !ok || err != nil || ip.Zone() != "" {
		replyError(w, http.StatusBadRequest, "invalid IP address or time range")
		return
	}
	f.source, f.scenario, f.watcher = ip.Unmap().String(), "", ""
	alerts, err := a.store.investigateAlerts(ctx, now, f, 51, (f.page-1)*50)
	if err != nil {
		failure(w, err)
		return
	}
	facets, err := a.store.alertFacets(ctx, f)
	if err != nil {
		failure(w, err)
		return
	}
	feeds, torExit, decisions, err := a.store.ipPolicy(ctx, now, f.source)
	if err != nil {
		failure(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"ip": f.source, "alerts": alerts[:min(50, len(alerts))], "page": f.page, "hasNext": len(alerts) > 50,
		"facets": facets, "feeds": feeds, "torExit": torExit, "decisions": decisions})
}

func (s *Store) ipPolicy(ctx context.Context, now time.Time, ip string) ([]string, bool, []policyRow, error) {
	feeds, err := consoleRows(ctx, s.db, `SELECT DISTINCT feed FROM feed_entries
		WHERE expires_at > ? AND (value = ? OR (instr(value,'/') > 0 AND address_overlap(value, ?)))
		AND NOT EXISTS (SELECT 1 FROM feed_preferences WHERE source = feed AND enabled = 0)
		ORDER BY feed`, func(row *sql.Rows) (string, error) {
		var name string
		err := row.Scan(&name)
		return name, err
	}, now.Unix(), ip, ip)
	if err != nil {
		return nil, false, nil, err
	}
	decisions, err := s.alertIPDecisions(ctx, now, ip)
	return feeds, slices.Contains(feeds, "tor-exits"), decisions, err
}

func (s *Store) alertIPDecisions(ctx context.Context, now time.Time, ip string) ([]policyRow, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	active, err := activeBans(ctx, tx, now.Unix())
	if err != nil {
		return nil, err
	}
	manual, err := expiries(ctx, tx, "SELECT value, expires_at FROM policy WHERE action = 'ban' AND expires_at > ?", now.Unix())
	if err != nil {
		return nil, err
	}
	var result []policyRow
	network := addressNetwork(ip)
	for value, expiry := range active {
		if addressNetwork(value).Overlaps(network) {
			reason, direct := "Corroborated reports", manual[value] != 0
			if direct {
				reason = "Manual ban"
			}
			result = append(result, policyRow{Value: value, Expiry: consoleDate(expiry), Reason: reason, Manual: direct})
		}
	}
	slices.SortFunc(result, func(a, b policyRow) int { return strings.Compare(a.Value, b.Value) })
	return result, nil
}
