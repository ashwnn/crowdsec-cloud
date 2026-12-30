package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

type reportedDecision struct {
	Origin   string `json:"origin"`
	Scope    string `json:"scope"`
	Value    string `json:"value"`
	Type     string `json:"type"`
	Duration string `json:"duration"`
	Scenario string `json:"scenario"`
}

type signalEvidence struct {
	ScenarioVersion string             `json:"scenario_version,omitempty"`
	ScenarioHash    string             `json:"scenario_hash,omitempty"`
	ScenarioTrust   string             `json:"scenario_trust,omitempty"`
	Kind            string             `json:"kind,omitempty"`
	CreatedAt       string             `json:"created_at,omitempty"`
	Started         string             `json:"start_at,omitempty"`
	Stopped         string             `json:"stop_at,omitempty"`
	Simulated       *bool              `json:"simulated,omitempty"`
	EventsCount     *int64             `json:"events_count,omitempty"`
	Capacity        *int64             `json:"capacity,omitempty"`
	Leakspeed       string             `json:"leakspeed,omitempty"`
	Decisions       []reportedDecision `json:"decisions,omitempty"`
	Labels          map[string]string  `json:"labels,omitempty"`
}

type alertEvidence struct {
	signalEvidence
	IP, Range, Scope, ASName string
}

func saveSignalEvidence(ctx context.Context, tx *sql.Tx, machine string, alert signal, value string) error {
	evidence := alertEvidence{alert.signalEvidence, alert.Source.IP, alert.Source.Range, alert.Source.Scope, alert.Source.ASName}
	evidence.Started, evidence.Stopped = alert.StartAt, alert.StopAt
	evidence.Decisions = evidence.Decisions[:min(32, len(evidence.Decisions))]
	raw, err := json.Marshal(evidence)
	if err != nil || len(raw) > 16<<10 {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO signal_evidence VALUES (?, ?, ?)", machine, alert.id(value), string(raw))
	return err
}

func (a *api) alertDetail(w http.ResponseWriter, r *http.Request, _ consoleIdentity) {
	ctx := r.Context()
	machine, id := r.URL.Query().Get("machine"), r.URL.Query().Get("id")
	var value, scenario, country, raw, version, fields string
	var received int64
	var asn uint64
	err := a.store.db.QueryRowContext(ctx, `SELECT s.value, s.scenario, s.received_at, COALESCE(e.fields, '{}'),
		COALESCE(m.country, ''), COALESCE(m.asn, 0), COALESCE(c.fields, '{}'),
		COALESCE((SELECT NULLIF(json_extract(payload,'$.lapi.version'),'') FROM metrics WHERE machine = s.machine AND kind = 'usage'),
		(SELECT json_extract(payload,'$.apil_version') FROM metrics WHERE machine = s.machine AND kind = 'legacy'), '')
		FROM signals s LEFT JOIN signal_evidence e USING (machine,id)
		LEFT JOIN signal_source_metadata m ON m.machine=s.machine AND m.signal_id=s.id
		LEFT JOIN signal_context c ON c.machine=s.machine AND c.signal_id=s.id
		WHERE s.machine=? AND s.id=?`, machine, id).Scan(&value, &scenario, &received, &raw, &country, &asn, &fields, &version)
	if errors.Is(err, sql.ErrNoRows) {
		replyError(w, http.StatusNotFound, "alert not found")
		return
	}
	if err != nil {
		failure(w, err)
		return
	}
	related, err := a.store.investigateAlerts(ctx, time.Now(), alertFilter{
		tr:     consoleRange{Start: received - 7*86400, End: received + 7*86400},
		source: value, order: "received_at DESC",
	}, 11, 0)
	if err != nil {
		failure(w, err)
		return
	}
	reply(w, 200, map[string]any{"id": id, "machine": machine, "version": version, "value": value,
		"scenario": scenario, "country": country, "asn": asn, "received": consoleDate(received), "evidence": json.RawMessage(raw),
		"context": json.RawMessage(fields), "related": related})
}

type scenarioBucket struct {
	Timestamp int64 `json:"timestamp"`
	Count     int   `json:"count"`
}

func (a *api) alertScenario(w http.ResponseWriter, r *http.Request, _ consoleIdentity) {
	ctx := r.Context()
	tr, ok := consoleTimeRange(r, time.Now())
	name := r.URL.Query().Get("scenario")
	if !ok || name == "" || len(name) > 256 {
		replyError(w, 400, "invalid scenario or time range")
		return
	}
	step := max(int64(3600), (tr.End-tr.Start)/100)
	trend, err := consoleRows(ctx, a.store.db, `SELECT received_at / ? * ?, COUNT(*) FROM signals
		WHERE scenario=? AND received_at>=? AND received_at<? GROUP BY 1 ORDER BY 1`,
		func(row *sql.Rows) (scenarioBucket, error) {
			var b scenarioBucket
			err := row.Scan(&b.Timestamp, &b.Count)
			return b, err
		}, step, step, name, tr.Start, tr.End)
	if err != nil {
		failure(w, err)
		return
	}
	ranks := make(map[string][]alertFacet)
	for _, column := range []string{"value", "machine"} {
		ranks[column], err = consoleRows(ctx, a.store.db, "SELECT "+column+`, COUNT(*) FROM signals
			WHERE scenario=? AND received_at>=? AND received_at<? GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10`,
			func(row *sql.Rows) (alertFacet, error) {
				var f alertFacet
				err := row.Scan(&f.Value, &f.Count)
				return f, err
			}, name, tr.Start, tr.End)
		if err != nil {
			failure(w, err)
			return
		}
	}
	reply(w, 200, map[string]any{"trend": trend, "sources": ranks["value"], "engines": ranks["machine"]})
}
