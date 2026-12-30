package control

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"time"
)

type alertGroup struct {
	Value, Country, ASName, Reputation string
	First, Last, Started               int64
	Count                              int
	Scenarios, Context, Kinds          []alertFacet
}

func (a *api) alertGroups(w http.ResponseWriter, r *http.Request, _ consoleIdentity) {
	now, ctx := time.Now(), r.Context()
	f, ok := parseAlertFilter(r, now)
	if !ok {
		replyError(w, http.StatusBadRequest, "invalid alert filter or time range")
		return
	}
	const pageSize = 25
	order := "last DESC, value"
	if f.order == "received_at ASC" {
		order = "last ASC, value"
	}
	if f.order == "scenario ASC, received_at DESC" {
		order = "first_scenario, last DESC, value"
	}
	groups, err := consoleRows(ctx, a.store.db, `WITH selected AS (SELECT * FROM signals`+alertWhere+`),
		page AS (SELECT value, MIN(received_at) first, MAX(received_at) last, COUNT(*) count, MIN(scenario) first_scenario
			FROM selected GROUP BY value ORDER BY `+order+` LIMIT ? OFFSET ?)
		SELECT p.value, p.first, p.last, p.count,
		COALESCE((SELECT MIN(unixepoch(json_extract(e.fields,'$.start_at'))) FROM selected s JOIN signal_evidence e
			ON e.machine=s.machine AND e.id=s.id WHERE s.value=p.value),0),
		COALESCE((SELECT m.country FROM selected s JOIN signal_source_metadata m ON m.machine=s.machine AND m.signal_id=s.id
			WHERE s.value=p.value AND m.country<>'' ORDER BY s.received_at DESC, s.machine, s.id LIMIT 1),''),
		COALESCE((SELECT json_extract(e.fields,'$.ASName') FROM selected s JOIN signal_evidence e ON e.machine=s.machine AND e.id=s.id
			WHERE s.value=p.value AND json_extract(e.fields,'$.ASName')<>'' ORDER BY s.received_at DESC, s.machine, s.id LIMIT 1),''),
		CASE WHEN EXISTS (SELECT 1 FROM policy WHERE action='allow' AND expires_at>? AND address_overlap(value,p.value)) THEN 'Allowlisted'
		WHEN EXISTS (SELECT 1 FROM policy WHERE action='ban' AND expires_at>? AND address_overlap(value,p.value)) THEN 'Malicious'
		WHEN EXISTS (SELECT 1 FROM feed_entries WHERE expires_at>? AND address_overlap(value,p.value)
			AND NOT EXISTS (SELECT 1 FROM feed_preferences WHERE source=feed AND enabled=0)) THEN 'Known'
		ELSE 'Suspicious' END,
		(SELECT json_group_array(json_object('value',v,'count',n)) FROM
			(SELECT scenario v, COUNT(*) n FROM selected WHERE value=p.value GROUP BY 1 ORDER BY n DESC,v LIMIT 8)),
		(SELECT json_group_array(json_object('value',v,'count',n)) FROM
			(SELECT k.key || ': ' || j.value v, COUNT(*) n FROM selected s JOIN signal_context c ON c.machine=s.machine AND c.signal_id=s.id,
			json_each(c.fields) k, json_each(k.value) j WHERE s.value=p.value GROUP BY 1 ORDER BY n DESC,v LIMIT 8)),
		(SELECT json_group_array(json_object('value',v,'count',n)) FROM
			(SELECT COALESCE(json_extract(e.fields,'$.kind'),'Unspecified') v, COUNT(*) n FROM selected s LEFT JOIN signal_evidence e
			ON e.machine=s.machine AND e.id=s.id WHERE s.value=p.value GROUP BY 1 ORDER BY n DESC,v LIMIT 8))
		FROM page p ORDER BY `+order, func(row *sql.Rows) (alertGroup, error) {
		var g alertGroup
		var scenarios, fields, kinds []byte
		err := row.Scan(&g.Value, &g.First, &g.Last, &g.Count, &g.Started, &g.Country, &g.ASName, &g.Reputation, &scenarios, &fields, &kinds)
		if err != nil {
			return g, err
		}
		for _, item := range []struct {
			raw    []byte
			target *[]alertFacet
		}{
			{scenarios, &g.Scenarios}, {fields, &g.Context}, {kinds, &g.Kinds},
		} {
			if err := json.Unmarshal(item.raw, item.target); err != nil {
				return g, err
			}
		}
		return g, nil
	}, append(f.args(), pageSize+1, (f.page-1)*pageSize, now.Unix(), now.Unix(), now.Unix())...)
	if err != nil {
		failure(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"groups": groups[:min(len(groups), pageSize)], "page": f.page, "hasNext": len(groups) > pageSize})
}
