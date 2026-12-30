package control

import (
	"cmp"
	"context"
	"database/sql"
	"net/http"
	"net/netip"
	"slices"
	"time"
)

type ban struct {
	Value    string `json:"value"`
	Duration string `json:"duration"`
}

type additions struct {
	Scenario  string `json:"scenario"`
	Scope     string `json:"scope"`
	Decisions []ban  `json:"decisions"`
}

type deletions struct {
	Scope     string   `json:"scope"`
	Decisions []string `json:"decisions"`
}

type streamResponse struct {
	New     []additions `json:"new"`
	Deleted []deletions `json:"deleted"`
	Links   listLinks   `json:"links"`
}

func (a *api) stream(w http.ResponseWriter, r *http.Request, machine string) {
	query := r.URL.Query()
	now := time.Now().UTC().Truncate(time.Second)
	links, err := a.links(r.Context(), machine, now, query.Get("additional_pull") != "false")
	if err != nil {
		failure(w, err)
		return
	}
	response, err := a.store.streamDiff(r.Context(), machine, now, query.Get("startup") == "true", query.Get("community_pull") != "false")
	if err != nil {
		failure(w, err)
		return
	}
	response.Links = links
	reply(w, http.StatusOK, response)
}

func (s *Store) streamDiff(ctx context.Context, machine string, now time.Time, startup, community bool) (streamResponse, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return streamResponse{}, err
	}
	defer tx.Rollback()
	previous, err := expiries(ctx, tx, "SELECT value, expires_at FROM delivery WHERE machine = ?", machine)
	if err != nil {
		return streamResponse{}, err
	}
	active := make(map[string]int64)
	if community {
		active, err = engineBans(ctx, tx, machine, now.Unix())
		if err != nil {
			return streamResponse{}, err
		}
	}
	res := diff(previous, active, now, startup)
	if err := recordDelivery(ctx, tx, machine, previous, active, now.Unix()); err != nil {
		return streamResponse{}, err
	}
	return res, tx.Commit()
}

func expiries(ctx context.Context, tx *sql.Tx, query string, args ...any) (map[string]int64, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]int64)
	for rows.Next() {
		var value string
		var expiry int64
		if err := rows.Scan(&value, &expiry); err != nil {
			return nil, err
		}
		out[value] = expiry
	}
	return out, rows.Err()
}

func activeBans(ctx context.Context, tx *sql.Tx, now int64) (map[string]int64, error) {
	return engineBans(ctx, tx, "", now)
}

func engineBans(ctx context.Context, tx *sql.Tx, machine string, now int64) (map[string]int64, error) {
	active, err := expiries(ctx, tx, correlatedBans, now-int64(reputationWindow/time.Second), now, now)
	if err != nil {
		return nil, err
	}
	manual, err := expiries(ctx, tx, "SELECT value, expires_at FROM policy WHERE action = 'ban' AND expires_at > ?", now)
	if err != nil {
		return nil, err
	}
	for value, expiry := range manual {
		active[value] = expiry
	}
	if machine != "" {
		scoped, err := expiries(ctx, tx, `SELECT value, MAX(expires_at) FROM targeted_bans
			WHERE expires_at > ? AND `+engineTargetCondition+` GROUP BY value`, now, machine, machine)
		if err != nil {
			return nil, err
		}
		for value, expiry := range scoped {
			active[value] = max(active[value], expiry)
		}
	}
	allow, err := expiries(ctx, tx, "SELECT value, expires_at FROM policy WHERE action = 'allow' AND expires_at > ?", now)
	if err != nil {
		return nil, err
	}
	dropAllowed(active, allow)
	return active, nil
}

func recordDelivery(ctx context.Context, tx *sql.Tx, machine string, previous, active map[string]int64, now int64) error {
	for value, expiry := range previous {
		if _, exists := active[value]; exists {
			continue
		}
		original := max(expiry, -expiry)
		if original <= now {
			if _, err := tx.ExecContext(ctx, "DELETE FROM delivery WHERE machine = ? AND value = ?", machine, value); err != nil {
				return err
			}
		} else if expiry > 0 {
			if _, err := tx.ExecContext(ctx, "UPDATE delivery SET expires_at = ? WHERE machine = ? AND value = ?", -expiry, machine, value); err != nil {
				return err
			}
		}
	}
	for value, expiry := range active {
		if previous[value] == expiry {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO delivery (machine, value, expires_at) VALUES (?, ?, ?)
			ON CONFLICT(machine, value) DO UPDATE SET expires_at = excluded.expires_at`, machine, value, expiry); err != nil {
			return err
		}
	}
	return nil
}

func diff(previous, active map[string]int64, now time.Time, startup bool) streamResponse {
	res := streamResponse{New: []additions{}, Deleted: []deletions{}}
	for _, scope := range []string{"ip", "range"} {
		add := additions{Scenario: "crowdsec-cloud/private", Scope: scope}
		del := deletions{Scope: scope}
		for value, expiry := range active {
			if _, kind := address(value); scope == kind && (startup || previous[value] != expiry) {
				add.Decisions = append(add.Decisions, ban{Value: value, Duration: time.Unix(expiry, 0).Sub(now).String()})
			}
		}
		for value := range previous {
			if _, kind := address(value); scope == kind && active[value] == 0 {
				del.Decisions = append(del.Decisions, value)
			}
		}
		if len(add.Decisions) > 0 {
			slices.SortFunc(add.Decisions, func(a, b ban) int {
				return cmp.Compare(a.Value, b.Value)
			})
			res.New = append(res.New, add)
		}
		if len(del.Decisions) > 0 {
			slices.Sort(del.Decisions)
			res.Deleted = append(res.Deleted, del)
		}
	}
	return res
}

func asPrefix(value string) netip.Prefix {
	if ip, err := netip.ParseAddr(value); err == nil {
		return netip.PrefixFrom(ip, ip.BitLen())
	}
	p, _ := netip.ParsePrefix(value)
	return p
}

func dropAllowed(values, allows map[string]int64) {
	for value := range values {
		prefix := asPrefix(value)
		for allow := range allows {
			if prefix.Overlaps(asPrefix(allow)) {
				delete(values, value)
				break
			}
		}
	}
}
