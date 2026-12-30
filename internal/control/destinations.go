package control

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

var destinationFormats = []string{"plain", "pfsense", "opnsense", "mikrotik", "nginx", "cloudflare"}

type blocklistDestination struct {
	ID, Name, Format string
	Expiry           int64
	Feeds            []string
}

func (a *api) destinationView(w http.ResponseWriter, r *http.Request, _ consoleIdentity) {
	ctx := r.Context()
	tx, err := a.store.db.BeginTx(ctx, nil)
	if err != nil {
		failure(w, err)
		return
	}
	defer tx.Rollback()
	items, err := consoleRows(ctx, tx, "SELECT id, name, format, expires_at FROM blocklist_destinations ORDER BY name,id",
		func(row *sql.Rows) (blocklistDestination, error) {
			var item blocklistDestination
			item.Feeds = []string{}
			err := row.Scan(&item.ID, &item.Name, &item.Format, &item.Expiry)
			return item, err
		})
	if err != nil {
		failure(w, err)
		return
	}
	for i := range items {
		feeds, err := consoleRows(ctx, tx, "SELECT feed FROM destination_subscriptions WHERE destination=? ORDER BY feed",
			func(row *sql.Rows) (string, error) {
				var feed string
				err := row.Scan(&feed)
				return feed, err
			}, items[i].ID)
		if err != nil {
			failure(w, err)
			return
		}
		items[i].Feeds = append(items[i].Feeds, feeds...)
	}
	reply(w, http.StatusOK, map[string]any{"destinations": items})
}

var errDestinationInput = errors.New("invalid blocklist destination or subscription")
var errDestinationLimit = errors.New("blocklist destination limit reached")

func (a *api) destinationChange(w http.ResponseWriter, r *http.Request, identity consoleIdentity) {
	form, ok := consoleJSONValues(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	id, op := form.Get("id"), form.Get("operation")
	name, format := strings.TrimSpace(form.Get("name")), form.Get("format")
	var token string
	if op == "create" || op == "rotate" {
		if a.config.PublicURL == nil {
			replyError(w, http.StatusBadRequest, "set a public URL before issuing download credentials")
			return
		}
		token = randomConsoleToken()
	}
	if op == "create" {
		id = randomConsoleToken()
	} else if decoded, err := base64.RawURLEncoding.DecodeString(id); err != nil || len(decoded) != 32 {
		replyError(w, http.StatusBadRequest, errDestinationInput.Error())
		return
	}
	hash := sha256.Sum256([]byte(token))
	expires := time.Now().Add(90 * 24 * time.Hour).Unix()
	err := a.store.consoleChange(ctx, identity.Name, "blocklist-destination."+op, id, func(tx *sql.Tx) error {
		if op == "create" {
			if name == "" || len(name) > 100 || !slices.Contains(destinationFormats, format) {
				return errDestinationInput
			}
			res, err := tx.ExecContext(ctx, "INSERT INTO blocklist_destinations SELECT ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM blocklist_destinations) < 64", id, name, format, hash[:], expires)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err == nil && n == 0 {
				return errDestinationLimit
			}
			return err
		}
		var found string
		if err := tx.QueryRowContext(ctx, "SELECT id FROM blocklist_destinations WHERE id=?", id).Scan(&found); err != nil {
			return err
		}
		switch op {
		case "rotate":
			_, err := tx.ExecContext(ctx, "UPDATE blocklist_destinations SET key_hash=?, expires_at=? WHERE id=?", hash[:], expires, id)
			return err
		case "delete":
			_, err := tx.ExecContext(ctx, "DELETE FROM blocklist_destinations WHERE id=?", id)
			return err
		case "subscribe", "unsubscribe":
			feed := form.Get("feed")
			if feed == "" || feed == "tor-exits" {
				return errDestinationInput
			}
			if op == "unsubscribe" {
				_, err := tx.ExecContext(ctx, "DELETE FROM destination_subscriptions WHERE destination=? AND feed=?", id, feed)
				return err
			}
			if feed != "spamhaus-drop" {
				if err := tx.QueryRowContext(ctx, "SELECT source FROM feed_snapshots WHERE source=?", feed).Scan(&found); err != nil {
					return err
				}
			}
			_, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO destination_subscriptions VALUES (?,?)", id, feed)
			return err
		default:
			return errDestinationInput
		}
	})
	switch {
	case errors.Is(err, errDestinationInput):
		replyError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, errDestinationLimit):
		replyError(w, http.StatusConflict, err.Error())
	case errors.Is(err, sql.ErrNoRows):
		replyError(w, http.StatusNotFound, "destination or feed not found")
	case err != nil:
		failure(w, err)
	default:
		result := map[string]string{}
		if token != "" {
			u := a.config.PublicURL.JoinPath("blocklists", id)
			query := u.Query()
			query.Set("key", token)
			u.RawQuery = query.Encode()
			result["url"] = u.String()
		}
		reply(w, http.StatusOK, result)
	}
}

func (a *api) destinationDownload(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	token := r.URL.Query().Get("key")
	if token == "" {
		token, _ = strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	}
	if len(token) != 43 {
		replyError(w, http.StatusUnauthorized, "invalid or expired download key")
		return
	}
	hash := sha256.Sum256([]byte(token))
	values, format, err := a.store.destinationEntries(r.Context(), r.PathValue("id"), hash[:], time.Now().Unix())
	if errors.Is(err, sql.ErrNoRows) {
		replyError(w, http.StatusUnauthorized, "invalid or expired download key")
		return
	}
	if err != nil {
		failure(w, err)
		return
	}
	kind := "text/plain; charset=utf-8"
	if format == "cloudflare" {
		kind = "application/json"
	}
	w.Header().Set("Content-Type", kind)
	writeDestination(w, format, values)
}

func (s *Store) destinationEntries(ctx context.Context, id string, keyHash []byte, now int64) ([]string, string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", err
	}
	defer tx.Rollback()
	var format string
	var stored []byte
	if err := tx.QueryRowContext(ctx, "SELECT format, key_hash FROM blocklist_destinations WHERE id=? AND expires_at>?", id, now).Scan(&format, &stored); err != nil {
		return nil, "", err
	}
	if subtle.ConstantTimeCompare(stored, keyHash) != 1 {
		return nil, "", sql.ErrNoRows
	}
	values, err := expiries(ctx, tx, `SELECT e.value, MAX(e.expires_at) FROM feed_entries e
		JOIN destination_subscriptions s ON s.feed=e.feed
		WHERE s.destination=? AND e.expires_at>? AND e.feed<>'tor-exits'
		AND NOT EXISTS(SELECT 1 FROM feed_preferences p WHERE p.source=e.feed AND p.enabled=0)
		GROUP BY e.value`, id, now)
	if err != nil {
		return nil, "", err
	}
	allow, err := expiries(ctx, tx, "SELECT value, expires_at FROM policy WHERE action='allow' AND expires_at>?", now)
	if err != nil {
		return nil, "", err
	}
	dropAllowed(values, allow)
	unique := make(map[string]struct{}, len(values))
	for value := range values {
		if canonical, _ := address(value); canonical != "" {
			unique[canonical] = struct{}{}
		}
	}
	entries := make([]string, 0, len(unique))
	for value := range unique {
		entries = append(entries, value)
	}
	slices.Sort(entries)
	return entries, format, nil
}

func writeDestination(w io.Writer, format string, entries []string) {
	if format == "cloudflare" {
		type item struct {
			IP string `json:"ip"`
		}
		items := make([]item, 0, len(entries))
		for _, entry := range entries {
			items = append(items, item{IP: entry})
		}
		_ = json.NewEncoder(w).Encode(items)
		return
	}
	for _, entry := range entries {
		var err error
		switch format {
		case "mikrotik":
			family := "/ip"
			if strings.Contains(entry, ":") {
				family = "/ipv6"
			}
			_, err = fmt.Fprintf(w, "%s firewall address-list add list=crowdsec-cloud address=%s\n", family, entry)
		case "nginx":
			_, err = fmt.Fprintf(w, "deny %s;\n", entry)
		default:
			_, err = io.WriteString(w, entry+"\n")
		}
		if err != nil {
			return
		}
	}
}
