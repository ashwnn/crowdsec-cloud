package control

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"time"
)

const feedLimit = 2 << 20

type feedSnapshot struct {
	values   []string
	metadata json.RawMessage
}

// RefreshFeed downloads and atomically replaces one supported feed.
func (s *Store) RefreshFeed(ctx context.Context, name string) (int, error) {
	return s.refreshFeed(ctx, name, "")
}

func (s *Store) refreshFeed(ctx context.Context, name, actor string) (_ int, refreshErr error) {
	if _, known := thirdPartyFeeds[name]; known || name == "spamhaus-drop" || name == "tor-exits" {
		defer func() {
			if refreshErr != nil {
				_, _ = s.db.ExecContext(ctx, "INSERT OR REPLACE INTO feed_refresh_failures VALUES (?,?)", name, time.Now().Unix())
			} else {
				_, _ = s.db.ExecContext(ctx, "DELETE FROM feed_refresh_failures WHERE source=?", name)
			}
		}()
	}
	client := &http.Client{Timeout: 30 * time.Second}
	var snap feedSnapshot
	var ttl time.Duration
	switch name {
	case "spamhaus-drop":
		var metadata []json.RawMessage
		for _, family := range []int{4, 6} {
			raw, err := fetchFeed(ctx, client, fmt.Sprintf("https://www.spamhaus.org/drop/drop_v%d.json", family))
			if err != nil {
				return 0, err
			}
			part, err := parseDROP(raw, family)
			if err != nil {
				return 0, err
			}
			snap.values = append(snap.values, part.values...)
			metadata = append(metadata, part.metadata)
		}
		data, err := json.Marshal(metadata)
		if err != nil {
			return 0, err
		}
		snap.metadata, ttl = data, 48*time.Hour
	case "tor-exits":
		raw, err := fetchFeed(ctx, client, "https://check.torproject.org/torbulkexitlist")
		if err != nil {
			return 0, err
		}
		snap, err = parseTor(raw)
		if err != nil {
			return 0, err
		}
		ttl = 24 * time.Hour
	default:
		feed, found := thirdPartyFeeds[name]
		if !found {
			return 0, fmt.Errorf("unknown feed %q", name)
		}
		raw, err := fetchFeed(ctx, client, feed.url)
		if err != nil {
			return 0, err
		}
		snap, err = parseAddressFeed(raw)
		if err != nil {
			return 0, err
		}
		ttl = 48 * time.Hour
	}
	return s.replaceFeedAudit(ctx, name, snap, time.Now(), ttl, actor, "feed.refresh")
}

func fetchFeed(ctx context.Context, client *http.Client, address string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("feed returned HTTP %d", res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, feedLimit+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > feedLimit {
		return nil, fmt.Errorf("feed exceeds %d bytes", feedLimit)
	}
	return raw, nil
}

func parseDROP(raw []byte, family int) (feedSnapshot, error) {
	var snap feedSnapshot
	var count int
	scan := bufio.NewScanner(bytes.NewReader(raw))
	for scan.Scan() {
		line := bytes.TrimSpace(scan.Bytes())
		if len(line) == 0 {
			continue
		}
		if snap.metadata != nil {
			return snap, fmt.Errorf("unexpected DROP data after metadata")
		}
		var item struct {
			CIDR      string `json:"cidr"`
			Type      string `json:"type"`
			Records   int    `json:"records"`
			Timestamp int64  `json:"timestamp"`
			Copyright string `json:"copyright"`
		}
		if err := json.Unmarshal(line, &item); err != nil {
			return snap, err
		}
		if item.Type == "metadata" {
			if item.Records != count || item.Timestamp <= 0 || item.Copyright == "" {
				return snap, fmt.Errorf("invalid DROP metadata")
			}
			snap.metadata = bytes.Clone(line)
			continue
		}
		prefix, err := netip.ParsePrefix(item.CIDR)
		if err != nil || prefix.Bits() == 0 || prefix.Addr().Is4In6() || prefix.Addr().Is4() != (family == 4) {
			return snap, fmt.Errorf("invalid DROP IPv%d prefix at record %d", family, count+1)
		}
		snap.values = append(snap.values, prefix.Masked().String())
		count++
	}
	if err := scan.Err(); err != nil {
		return snap, err
	}
	if count == 0 || snap.metadata == nil {
		return snap, fmt.Errorf("incomplete DROP feed")
	}
	return snap, nil
}

func parseTor(raw []byte) (feedSnapshot, error) {
	snap := feedSnapshot{metadata: json.RawMessage(`{}`)}
	scan := bufio.NewScanner(bytes.NewReader(raw))
	for scan.Scan() {
		line := bytes.TrimSpace(scan.Bytes())
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		addr, err := netip.ParseAddr(string(line))
		if err != nil || addr.Zone() != "" {
			return snap, fmt.Errorf("invalid Tor exit address at record %d", len(snap.values)+1)
		}
		snap.values = append(snap.values, addr.Unmap().String())
	}
	if err := scan.Err(); err != nil {
		return snap, err
	}
	if len(snap.values) == 0 {
		return snap, fmt.Errorf("empty Tor exit feed")
	}
	return snap, nil
}

func (s *Store) replaceFeed(ctx context.Context, name string, snap feedSnapshot, now time.Time, ttl time.Duration) (int, error) {
	return s.replaceFeedAudit(ctx, name, snap, now, ttl, "", "")
}

func (s *Store) replaceFeedAudit(ctx context.Context, name string, snap feedSnapshot, now time.Time, ttl time.Duration, actor, action string) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, found := thirdPartyFeeds[name]; found {
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO feed_preferences VALUES (?, 0)", name); err != nil {
			return 0, err
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM feed_entries WHERE feed = ?", name); err != nil {
		return 0, err
	}
	seen := make(map[string]bool, len(snap.values))
	for _, value := range snap.values {
		if seen[value] {
			continue
		}
		seen[value] = true
		if _, err := tx.ExecContext(ctx, "INSERT INTO feed_entries VALUES (?, ?, ?)", name, value, now.Add(ttl).Unix()); err != nil {
			return 0, err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO feed_snapshots VALUES (?, ?, ?)
		ON CONFLICT(source) DO UPDATE SET fetched_at = excluded.fetched_at, metadata = excluded.metadata`, name, now.Unix(), string(snap.metadata)); err != nil {
		return 0, err
	}
	day := now.UTC().Unix() / 86400
	if _, err := tx.ExecContext(ctx, `INSERT INTO feed_size_history VALUES (?, ?, ?)
		ON CONFLICT(source, day) DO UPDATE SET size = excluded.size`, name, day, len(seen)); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM feed_size_history WHERE source = ? AND day < ?", name, day-29); err != nil {
		return 0, err
	}
	if actor != "" {
		if err := consoleAudit(ctx, tx, actor, action, name); err != nil {
			return 0, err
		}
	}
	return len(seen), tx.Commit()
}
