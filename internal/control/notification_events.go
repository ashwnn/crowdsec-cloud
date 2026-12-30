package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

var notificationKinds = []string{"alert.new", "remediation.surge", "engine.offline", "bouncer.offline", "feed.failure"}

func validNotificationOptions(destinations NotificationDestinations, events, ids string) bool {
	kinds, targets := strings.Split(events, ","), strings.Split(ids, ",")
	if len(kinds) > len(notificationKinds) || len(targets) > len(destinations) {
		return false
	}
	seen := make(map[string]bool)
	for _, kind := range kinds {
		if seen[kind] || !slices.Contains(notificationKinds, kind) {
			return false
		}
		seen[kind] = true
	}
	clear(seen)
	for _, id := range targets {
		if _, ok := destinations[id]; !ok || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

type deliveryHistory struct {
	Rule, Destination, Kind, Status string
	Stamp                           int64
}

func (s *Store) notificationHistory(ctx context.Context) ([]deliveryHistory, error) {
	return consoleRows(ctx, s.db, `SELECT COALESCE(n.name,h.rule),h.destination,h.kind,h.status,h.stamp FROM (
		SELECT rule,destination,kind,status,stamp FROM notification_history
		UNION ALL SELECT a.rule,r.destination,'remediation.surge',a.status,a.bucket FROM notification_attempts a JOIN notification_rules r ON r.id=a.rule
		) h LEFT JOIN notification_rules n ON n.id=h.rule ORDER BY h.stamp DESC LIMIT 100`, func(row *sql.Rows) (deliveryHistory, error) {
		var h deliveryHistory
		err := row.Scan(&h.Rule, &h.Destination, &h.Kind, &h.Status, &h.Stamp)
		return h, err
	})
}

func (a *api) testNotification(w http.ResponseWriter, r *http.Request, who consoleIdentity, id string) {
	d, ok := a.config.Notifications[id]
	if !ok {
		replyError(w, 400, "unknown notification destination")
		return
	}
	ctx, now := r.Context(), time.Now()
	key := strconv.FormatInt(now.Unix()/60, 10)
	res, err := a.store.db.ExecContext(ctx, "INSERT OR IGNORE INTO notification_history(rule,destination,kind,event_key,stamp,status) VALUES ('',?,'test',?,?,'pending')", id, key, now.Unix())
	if err != nil {
		failure(w, err)
		return
	}
	n, err := res.RowsAffected()
	if err != nil {
		failure(w, err)
		return
	}
	if n == 0 {
		replyError(w, 429, "one test per destination per minute")
		return
	}
	deadline, cancel := context.WithTimeout(ctx, 8*time.Second)
	status := "sent"
	if sendNotification(deadline, d, surgeReading{Bucket: now.Unix(), Test: true}) != nil {
		status = "failed"
	}
	cancel()
	err = a.store.consoleChange(context.WithoutCancel(ctx), who.Name, "notification.test", id, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(context.WithoutCancel(ctx), "UPDATE notification_history SET status=? WHERE rule='' AND destination=? AND kind='test' AND event_key=?", status, id, key)
		return err
	})
	if err != nil {
		failure(w, err)
		return
	}
	if status != "sent" {
		replyError(w, 502, "notification delivery failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type eventCandidate struct {
	key   string
	event notificationEvent
}

func (s *Store) runEventRule(ctx context.Context, now time.Time, rule notificationRule, surge surgeReading, destinations NotificationDestinations,
	deliver func(context.Context, notificationDestination, notificationEvent) error) error {
	var candidates []eventCandidate
	for _, kind := range strings.Split(rule.Events, ",") {
		var items []eventCandidate
		var err error
		switch kind {
		case "remediation.surge":
			if surge.triggered(float64(rule.Minimum)) {
				items = append(items, eventCandidate{strconv.FormatInt(surge.Bucket, 10), notificationEvent{Kind: kind, At: time.Unix(surge.Bucket, 0),
					Description: fmt.Sprintf("%.0f packets dropped (%.1f/hour baseline).", surge.Blocked, surge.Baseline)}})
			}
		case "alert.new":
			items, err = s.alertNotificationEvents(ctx, max(rule.Created, now.Add(-15*time.Minute).Unix()), rule.Filter)
		case "engine.offline":
			items, err = consoleRows(ctx, s.db, `SELECT id,last_seen FROM machines WHERE state='active' AND last_seen>0 AND last_seen<? AND (?='' OR id=?) ORDER BY id LIMIT 100`,
				func(row *sql.Rows) (eventCandidate, error) {
					var name string
					var stamp int64
					err := row.Scan(&name, &stamp)
					at := time.Unix(stamp, 0).Add(90 * time.Minute)
					return eventCandidate{name + ":" + strconv.FormatInt(stamp, 10), notificationEvent{Kind: kind, At: at, Engine: name, Description: "Engine heartbeat is older than 90 minutes."}}, err
				}, now.Add(-90*time.Minute).Unix(), rule.Filter, rule.Filter)
		case "bouncer.offline":
			var bouncers []topologyBouncer
			bouncers, err = s.topologyBouncers(ctx)
			for _, b := range bouncers {
				if b.pull > 0 && now.Unix()-b.pull > 5400 && (rule.Filter == "" || rule.Filter == b.watcher || rule.Filter == b.name) {
					items = append(items, eventCandidate{b.watcher + ":" + b.name + ":" + strconv.FormatInt(b.pull, 10), notificationEvent{Kind: kind, At: time.Unix(b.pull+5400, 0), Engine: b.watcher,
						Description: "Bouncer " + b.name + " has not reported a pull in 90 minutes."}})
				}
			}
		case "feed.failure":
			items, err = consoleRows(ctx, s.db, `SELECT source,stamp FROM feed_refresh_failures WHERE stamp>=? AND (?='' OR source=?) ORDER BY stamp DESC`,
				func(row *sql.Rows) (eventCandidate, error) {
					var name string
					var stamp int64
					err := row.Scan(&name, &stamp)
					return eventCandidate{name + ":" + strconv.FormatInt(stamp, 10), notificationEvent{Kind: kind, At: time.Unix(stamp, 0), Description: "Could not refresh " + name + "."}}, err
				}, rule.Created, rule.Filter, rule.Filter)
		}
		if err != nil {
			return err
		}
		candidates = append(candidates, items...)
	}
	for _, id := range strings.Split(rule.Destinations, ",") {
		d, ok := destinations[id]
		if !ok {
			continue
		}
		for _, item := range candidates {
			if item.event.At.Unix() < rule.Created {
				continue
			}
			result, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO notification_history(rule,destination,kind,event_key,stamp,status)
				SELECT ?,?,?,?,?,'pending' WHERE NOT EXISTS(SELECT 1 FROM notification_history
				WHERE rule=? AND destination=? AND stamp>?)`, rule.ID, id, item.event.Kind, item.key, now.Unix(), rule.ID, id, now.Unix()-int64(rule.Throttle)*60)
			if err != nil {
				return err
			}
			n, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if n == 0 {
				continue
			}
			deadline, cancel := context.WithTimeout(ctx, 8*time.Second)
			status := "sent"
			if deliver(deadline, d, item.event) != nil {
				status = "failed"
			}
			cancel()
			if _, err := s.db.ExecContext(ctx, "UPDATE notification_history SET status=? WHERE rule=? AND destination=? AND kind=? AND event_key=?",
				status, rule.ID, id, item.event.Kind, item.key); err != nil {
				return err
			}
			if rule.Throttle > 0 {
				break
			}
		}
	}
	return nil
}

func (s *Store) alertNotificationEvents(ctx context.Context, since int64, filter string) ([]eventCandidate, error) {
	return consoleRows(ctx, s.db, `SELECT s.machine,s.id,s.value,s.scenario,s.received_at,COALESCE(m.country,''),COALESCE(m.asn,0),
		COALESCE(e.fields,'{}'),COALESCE(c.fields,'{}') FROM signals s LEFT JOIN signal_source_metadata m ON m.machine=s.machine AND m.signal_id=s.id
		LEFT JOIN signal_evidence e ON e.machine=s.machine AND e.id=s.id LEFT JOIN signal_context c ON c.machine=s.machine AND c.signal_id=s.id
		WHERE s.received_at>=? AND (?='' OR s.machine=? OR s.scenario=?) ORDER BY s.received_at DESC,s.machine,s.id LIMIT 25`,
		func(row *sql.Rows) (eventCandidate, error) {
			e := notificationEvent{Kind: "alert.new", Description: "A new detection was reported by your engine.", Count: 1}
			var value, scenario string
			var stamp, asn int64
			var raw, fields []byte
			err := row.Scan(&e.Engine, &e.AlertID, &value, &scenario, &stamp, &e.Country, &asn, &raw, &fields)
			if err != nil {
				return eventCandidate{}, err
			}
			e.At = time.Unix(stamp, 0)
			e.Scenarios = []string{scenario}
			var evidence alertEvidence
			if err = json.Unmarshal(raw, &evidence); err != nil {
				return eventCandidate{}, err
			}
			e.IP, e.CIDR = evidence.IP, evidence.Range
			if validNotificationIP(value) {
				e.IP = value
			} else if e.CIDR == "" {
				e.CIDR = value
			}
			e.AS = evidence.ASName
			if asn != 0 {
				e.AS = strings.TrimSpace(fmt.Sprintf("AS%d %s", asn, e.AS))
			}
			if len(evidence.Decisions) > 0 {
				e.Decision, e.Duration = evidence.Decisions[0].Type, evidence.Decisions[0].Duration
			}
			var metadata map[string][]string
			if err = json.Unmarshal(fields, &metadata); err != nil {
				return eventCandidate{}, err
			}
			for k, values := range metadata {
				for _, v := range values {
					e.Context = append(e.Context, k+": "+v)
				}
			}
			slices.Sort(e.Context)
			e.Context = e.Context[:min(5, len(e.Context))]
			return eventCandidate{e.Engine + ":" + e.AlertID, e}, nil
		}, since, filter, filter, filter)
}
