package control

import (
	"database/sql"
	"net/http"
	"time"
)

type stackComponent struct {
	Name, Engine, Version, State, Heartbeat string
}

func (a *api) stackHealth(w http.ResponseWriter, r *http.Request, _ consoleIdentity) {
	now, ctx := time.Now(), r.Context()
	engines, err := consoleRows(ctx, a.store.db, `SELECT id, COALESCE(NULLIF(display_name,''),id), last_seen, state,
		COALESCE((SELECT NULLIF(json_extract(payload,'$.lapi.version'),'') FROM metrics WHERE machine=m.id AND kind='usage'),
			(SELECT json_extract(payload,'$.apil_version') FROM metrics WHERE machine=m.id AND kind='legacy'),'')
		FROM machines m ORDER BY 2`, func(row *sql.Rows) (stackComponent, error) {
		var item stackComponent
		var stamp int64
		err := row.Scan(&item.Engine, &item.Name, &stamp, &item.State, &item.Version)
		item.Heartbeat = stackHeartbeat(stamp)
		if item.State == "active" {
			item.State = stackState(now, stamp, 90*time.Minute)
		}
		return item, err
	})
	if err != nil {
		failure(w, err)
		return
	}
	reported, err := a.store.topologyBouncers(ctx)
	if err != nil {
		failure(w, err)
		return
	}
	bouncers := make([]stackComponent, 0, len(reported))
	for _, b := range reported {
		bouncers = append(bouncers, stackComponent{Name: b.name, Engine: b.watcher, Version: b.version, State: stackState(now, b.pull, 90*time.Minute), Heartbeat: stackHeartbeat(b.pull)})
	}
	feeds, err := a.store.consoleFeeds(ctx, now)
	if err != nil {
		failure(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"engines": engines, "bouncers": bouncers, "feeds": feeds})
}

func stackHeartbeat(stamp int64) string {
	if stamp <= 0 {
		return ""
	}
	return time.Unix(stamp, 0).UTC().Format(time.RFC3339)
}

func stackState(now time.Time, stamp int64, maxAge time.Duration) string {
	switch {
	case stamp <= 0:
		return "Unknown"
	case now.Sub(time.Unix(stamp, 0)) > maxAge:
		return "Offline"
	default:
		return "Online"
	}
}
