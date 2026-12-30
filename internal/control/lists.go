package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const listAudience = "list"
const blocklistTTL = "3h"

type blockLink struct {
	Name        string `json:"name"`
	URL         string `json:"url"`
	Scope       string `json:"scope"`
	Remediation string `json:"remediation"`
	Duration    string `json:"duration"`
}

type allowLink struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	URL         string `json:"url"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

type listLinks struct {
	Blocklists []blockLink `json:"blocklists"`
	Allowlists []allowLink `json:"allowlists"`
}

func (a *api) links(ctx context.Context, machine string, now time.Time, additional bool) (listLinks, error) {
	links := listLinks{Blocklists: []blockLink{}, Allowlists: []allowLink{}}
	if a.config.PublicURL == nil {
		return links, nil
	}
	const created = "2026-01-01T00:00:00Z"
	var epoch string
	if err := a.store.db.QueryRowContext(ctx, "SELECT credential_epoch FROM machines WHERE id = ? AND state = 'active'", machine).Scan(&epoch); err != nil {
		return links, err
	}
	allowURL, err := a.listURL("allow", machine, epoch, now)
	if err != nil {
		return links, err
	}
	links.Allowlists = append(links.Allowlists, allowLink{
		ID: "ba0d5b2b-e867-46d8-8807-f74327dfa2fd", Name: "crowdsec-cloud", Description: "Private allowlist",
		URL: allowURL, CreatedAt: created, UpdatedAt: now.Format(time.RFC3339),
	})
	if additional {
		for _, scope := range []string{"ip", "range"} {
			url, err := a.listURL(scope, machine, epoch, now)
			if err != nil {
				return links, err
			}
			links.Blocklists = append(links.Blocklists, blockLink{
				Name: "crowdsec-cloud-intel-" + scope, URL: url, Scope: scope, Remediation: "ban", Duration: blocklistTTL,
			})
		}
	}
	return links, nil
}

func (a *api) listURL(list, machine, epoch string, now time.Time) (string, error) {
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Issuer: issuer, Subject: list, Audience: jwt.ClaimStrings{listAudience}, ID: machine + ":" + epoch,
		ExpiresAt: jwt.NewNumericDate(now.Add(15 * time.Minute)),
	}).SignedString(a.key)
	if err != nil {
		return "", err
	}
	u := a.config.PublicURL.JoinPath("v3", "lists", list)
	q := u.Query()
	q.Set("key", token)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (a *api) list(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("list")
	if name != "allow" && name != "ip" && name != "range" {
		http.NotFound(w, r)
		return
	}
	claims, err := a.parseToken(r.URL.Query().Get("key"), listAudience)
	if err != nil || claims.Subject != name {
		replyError(w, http.StatusUnauthorized, "invalid list key")
		return
	}
	machine, epoch, bound := strings.Cut(claims.ID, ":")
	if !bound {
		replyError(w, http.StatusUnauthorized, "refresh the decision stream to renew this list key")
		return
	}
	if !a.activeMachine(w, r, machine, epoch) {
		return
	}
	data, err := a.store.engineListEntries(r.Context(), name, machine, time.Now().Unix())
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if name == "allow" {
		w.Header().Set("Content-Type", "application/x-ndjson")
	}
	writeList(w, name, data)
}

func writeList(w io.Writer, name string, data map[string]int64) {
	keys := make([]string, 0, len(data))
	for value := range data {
		keys = append(keys, value)
	}
	slices.Sort(keys)
	enc := json.NewEncoder(w)
	for _, value := range keys {
		var err error
		if name == "allow" {
			err = enc.Encode(map[string]string{"value": value, "expiration": time.Unix(data[value], 0).UTC().Format(time.RFC3339)})
		} else {
			_, err = io.WriteString(w, value+"\n")
		}
		if err != nil {
			return
		}
	}
}

func (s *Store) listEntries(ctx context.Context, name string, now int64) (map[string]int64, error) {
	return s.engineListEntries(ctx, name, "", now)
}

func (s *Store) engineListEntries(ctx context.Context, name, machine string, now int64) (map[string]int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	allow, err := expiries(ctx, tx, "SELECT value, expires_at FROM policy WHERE action = 'allow' AND expires_at > ?", now)
	if err != nil || name == "allow" {
		return allow, err
	}
	var values map[string]int64
	if machine != "" {
		values, err = expiries(ctx, tx, `SELECT value, MAX(expires_at) FROM feed_entries
			WHERE `+enforceableFeed+` AND expires_at > ?
			AND NOT EXISTS (SELECT 1 FROM feed_preferences WHERE source = feed AND enabled = 0)
			AND (NOT EXISTS (SELECT 1 FROM scoped_feeds WHERE scoped_feeds.feed = feed_entries.feed)
			OR EXISTS (SELECT 1 FROM feed_targets WHERE feed_targets.feed = feed_entries.feed AND `+engineTargetCondition+`))
			GROUP BY value`, now, machine, machine)
	} else {
		values, err = activeFeedEntries(ctx, tx, now)
	}
	if err != nil {
		return nil, err
	}
	for value := range values {
		if _, scope := address(value); scope != name {
			delete(values, value)
		}
	}
	dropAllowed(values, allow)
	return values, nil
}

const enforceableFeed = `(feed <> 'tor-exits' OR EXISTS (
	SELECT 1 FROM feed_preferences WHERE source = 'tor-exits.ban' AND enabled = 1))`

func activeFeedEntries(ctx context.Context, tx *sql.Tx, now int64) (map[string]int64, error) {
	return expiries(ctx, tx, `SELECT value, MAX(expires_at) FROM feed_entries
		WHERE `+enforceableFeed+` AND expires_at > ?
		AND NOT EXISTS (SELECT 1 FROM feed_preferences WHERE source = feed AND enabled = 0)
		GROUP BY value`, now)
}
