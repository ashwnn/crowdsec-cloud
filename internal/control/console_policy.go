package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type policyRow struct {
	Value, Reason, Expiry string
	Manual                bool
}
type feedRow struct {
	ID, Name, Description, Terms, Refreshed, Provenance, Trend string
	Count                                                      int
	Enabled, Builtin                                           bool
}

type feedEntryPage struct {
	Feed, Search           string
	Previous, Next, Number int
	Entries                []settingsRow
}

func (s *Store) consolePolicies(ctx context.Context, page string, now time.Time) ([]policyRow, error) {
	query := "SELECT value, reason, expires_at, 1 FROM policy WHERE action = 'allow' AND expires_at > ? ORDER BY expires_at DESC, value LIMIT 100"
	args := []any{now.Unix()}
	if page == "decisions" {
		query = `WITH correlated AS (` + correlatedBans + `)
			SELECT value, reason, expires_at, manual FROM (
			SELECT value, reason, expires_at, 1 AS manual FROM policy WHERE action = 'ban' AND expires_at > ?
			UNION ALL SELECT value, 'Corroborated reports', expires_at, 0 AS manual FROM correlated
			WHERE NOT EXISTS (SELECT 1 FROM policy WHERE action = 'ban' AND policy.value = correlated.value AND policy.expires_at > ?)
			) ORDER BY manual DESC, expires_at DESC, value LIMIT 100`
		args = []any{now.Add(-reputationWindow).Unix(), now.Unix(), now.Unix(), now.Unix(), now.Unix()}
	}
	return consoleRows(ctx, s.db, query, func(row *sql.Rows) (policyRow, error) {
		var item policyRow
		var expiry int64
		err := row.Scan(&item.Value, &item.Reason, &expiry, &item.Manual)
		item.Expiry = consoleDate(expiry)
		return item, err
	}, args...)
}

func (s *Store) consoleFeeds(ctx context.Context, now time.Time) ([]feedRow, error) {
	return consoleRows(ctx, s.db, `WITH sources AS (
		SELECT 'spamhaus-drop' AS source UNION SELECT 'tor-exits' UNION SELECT source FROM feed_snapshots)
		SELECT s.source, COALESCE(p.enabled, EXISTS(SELECT 1 FROM feed_entries WHERE feed = s.source AND expires_at > ?)),
			COALESCE(f.fetched_at, 0), (SELECT COUNT(*) FROM feed_entries WHERE feed = s.source AND expires_at > ?),
			COALESCE((SELECT group_concat(size ORDER BY day) FROM feed_size_history WHERE source = s.source AND day >= ?), '')
		FROM sources s LEFT JOIN feed_preferences p ON p.source = s.source
		LEFT JOIN feed_snapshots f ON f.source = s.source ORDER BY s.source LIMIT 100`, func(row *sql.Rows) (feedRow, error) {
		var f feedRow
		var stamp int64
		var sizes string
		err := row.Scan(&f.ID, &f.Enabled, &stamp, &f.Count, &sizes)
		if sizes != "" {
			var values []int
			for _, size := range strings.Split(sizes, ",") {
				value, err := strconv.Atoi(size)
				if err != nil {
					return f, err
				}
				values = append(values, value)
			}
			if len(values) >= 2 {
				f.Trend = sparkPoints(values, 120, 30)
			}
		}
		f.Refreshed = "Never imported"
		if stamp != 0 {
			f.Refreshed = consoleDate(stamp)
		}
		switch f.ID {
		case "spamhaus-drop":
			f.Name, f.Description = "Spamhaus DROP", "IPv4 and IPv6 ranges · © The Spamhaus Project SLU"
			f.Terms = "https://www.spamhaus.org/drop/terms/"
			f.Provenance = "Spamhaus DROP terms"
			f.Builtin = true
		case "tor-exits":
			f.Name, f.Description = "Tor exits", "Tor Project · exit-node labels only; never distributed as bans"
			f.Terms = "https://check.torproject.org/torbulkexitlist"
			f.Provenance = "Tor Project source"
			f.Builtin = true
		default:
			f.Name, f.Description = strings.TrimPrefix(f.ID, "local."), "Locally maintained · 7-day snapshot"
			f.Provenance = "Local snapshot"
		}
		return f, err
	}, now.Unix(), now.Unix(), now.Unix()/86400-29)
}

func (s *Store) consoleFeedEntries(ctx context.Context, query url.Values, now time.Time) (feedEntryPage, error) {
	const pageSize = 25
	page := feedEntryPage{Feed: query.Get("feed"), Search: strings.TrimSpace(query.Get("q"))}
	if page.Feed == "" || len(page.Feed) > 64 || len(page.Search) > 64 {
		return feedEntryPage{}, nil
	}
	want, _ := strconv.Atoi(query.Get("page"))
	page.Number = max(1, min(want, 100000))
	entries, err := consoleRows(ctx, s.db, `SELECT value, expires_at FROM feed_entries
		WHERE feed = ? AND expires_at > ? AND instr(lower(value), lower(?)) > 0
		ORDER BY value LIMIT ? OFFSET ?`, func(row *sql.Rows) (settingsRow, error) {
		var item settingsRow
		var expiry int64
		err := row.Scan(&item.Name, &expiry)
		item.Date = consoleDate(expiry)
		return item, err
	}, page.Feed, now.Unix(), page.Search, pageSize+1, (page.Number-1)*pageSize)
	if page.Number > 1 {
		page.Previous = page.Number - 1
	}
	if len(entries) > pageSize {
		page.Next = page.Number + 1
		entries = entries[:pageSize]
	}
	page.Entries = entries
	return page, err
}

func (a *api) consoleOperation(w http.ResponseWriter, r *http.Request, identity consoleIdentity) {
	page := strings.TrimPrefix(r.URL.Path, "/console/")
	var err error
	notice := "feed-updated"
	if page == "blocklists" {
		err = a.store.updateConsoleFeed(r.Context(), identity.Name, r.PostForm)
	} else {
		if r.PostForm.Get("operation") == "remove" {
			notice = "policy-removed"
		} else {
			notice = "policy-saved"
		}
		err = a.store.updateConsolePolicy(r.Context(), identity.Name, page, r.PostForm)
	}
	if err == nil {
		a.consoleRedirect(w, r, r.URL.RequestURI(), notice)
		return
	}
	data, err := a.store.loadConsole(r, identity)
	if err != nil {
		failure(w, err)
		return
	}
	data.Message = "No changes saved. Check the values or try again."
	a.renderConsole(w, data, http.StatusBadRequest)
}

func (s *Store) updateConsolePolicy(ctx context.Context, actor, page string, form url.Values) error {
	action := "ban"
	if page == "allowlists" {
		action = "allow"
	}
	now := time.Now()
	switch form.Get("operation") {
	case "remove":
		return s.changePolicy(ctx, actor, action, form.Get("value"), "Removed in console", now.Unix(), 0, true)
	case "save":
		ttl, err := time.ParseDuration(form.Get("duration"))
		if err != nil || ttl < time.Minute || ttl > 365*24*time.Hour {
			return errors.New("invalid duration")
		}
		return s.changePolicy(ctx, actor, action, form.Get("value"), form.Get("reason"), now.Unix(), now.Add(ttl).Unix(), false)
	default:
		return errors.New("invalid operation")
	}
}

func (s *Store) updateConsoleFeed(ctx context.Context, actor string, form url.Values) error {
	source := form.Get("source")
	builtin := source == "spamhaus-drop" || source == "tor-exits"
	switch form.Get("operation") {
	case "refresh":
		if !builtin {
			return errors.New("unknown feed")
		}
		_, err := s.refreshFeed(ctx, source, actor)
		return err
	case "enable", "disable":
		enabled := form.Get("operation") == "enable"
		return s.consoleChange(ctx, actor, "feed."+form.Get("operation"), source, func(tx *sql.Tx) error {
			var exists bool
			if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM feed_snapshots WHERE source = ?)", source).Scan(&exists); err != nil {
				return err
			}
			if !builtin && !exists {
				return errors.New("unknown feed")
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO feed_preferences VALUES (?, ?)
				ON CONFLICT(source) DO UPDATE SET enabled = excluded.enabled`, source, enabled)
			return err
		})
	case "custom":
		return s.saveCustomFeed(ctx, actor, source, form.Get("entries"))
	default:
		return errors.New("unknown feed operation")
	}
}

func (s *Store) saveCustomFeed(ctx context.Context, actor, name, raw string) error {
	name = strings.ToLower(strings.TrimSpace(name))
	if !consoleUsername.MatchString(name) {
		return errors.New("invalid list name")
	}
	snap := feedSnapshot{metadata: json.RawMessage(`{}`)}
	for _, line := range strings.Fields(raw) {
		value, _ := address(line)
		if value == "" || asPrefix(value).Bits() == 0 || len(snap.values) >= 250 {
			return errors.New("provide up to 250 valid addresses or CIDRs")
		}
		snap.values = append(snap.values, value)
	}
	if len(snap.values) == 0 {
		return errors.New("empty list")
	}
	_, err := s.replaceFeedAudit(ctx, "local."+name, snap, time.Now(), 7*24*time.Hour, actor, "feed.custom")
	return err
}
