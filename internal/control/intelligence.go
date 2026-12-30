package control

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const feodoURL = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"

type feodoSnapshot struct {
	mu              sync.Mutex
	next, fetchedAt time.Time
	entries         map[netip.Addr]struct{}
}

func (s *feodoSnapshot) refresh(ctx context.Context, now time.Time, client *http.Client, url string) {
	s.mu.Lock()
	if now.Before(s.next) {
		s.mu.Unlock()
		return
	}
	s.next = now.Add(15 * time.Minute)
	s.mu.Unlock()
	raw, err := fetchFeed(ctx, client, url)
	if err != nil {
		return
	}
	entries := make(map[netip.Addr]struct{})
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ip, err := netip.ParseAddr(line)
		if err != nil || ip.Zone() != "" {
			return
		}
		entries[ip.Unmap()] = struct{}{}
	}
	if scanner.Err() == nil {
		s.mu.Lock()
		s.entries, s.fetchedAt = entries, now
		s.mu.Unlock()
	}
}

type intelligenceSource struct {
	Name      string     `json:"name"`
	Terms     string     `json:"terms"`
	License   string     `json:"license"`
	Status    string     `json:"status"`
	Detail    string     `json:"detail,omitempty"`
	FetchedAt *time.Time `json:"fetchedAt,omitempty"`
}

func (s *feodoSnapshot) lookup(ip netip.Addr, now time.Time) intelligenceSource {
	source := intelligenceSource{Name: "abuse.ch Feodo Tracker", Terms: "https://abuse.ch/terms-of-use/", License: "CC0", Status: "Unavailable"}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fetchedAt.IsZero() {
		return source
	}
	stamp := s.fetchedAt.UTC()
	source.FetchedAt = &stamp
	if now.Sub(stamp) > time.Hour {
		source.Status = "Stale"
	} else if _, match := s.entries[ip]; match {
		source.Status = "Matched"
	} else {
		source.Status = "No Match"
	}
	return source
}

func (s *Store) RunFeodoIntelligence(ctx context.Context) {
	client := &http.Client{Timeout: 10 * time.Second}
	for ctx.Err() == nil {
		s.feodo.refresh(ctx, time.Now(), client, feodoURL)
		timer := time.NewTimer(15 * time.Minute)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

type ipIntelligence struct {
	IP          string               `json:"ip"`
	AlertCount  int                  `json:"alertCount"`
	EngineCount int                  `json:"engineCount"`
	LastAlert   *time.Time           `json:"lastAlert,omitempty"`
	Feeds       []string             `json:"feeds"`
	TorExit     bool                 `json:"torExit"`
	Decisions   []policyRow          `json:"decisions"`
	Sources     []intelligenceSource `json:"sources"`
}

func (a *api) ipIntelligence(w http.ResponseWriter, r *http.Request, _ consoleIdentity) {
	ip, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil || ip.Zone() != "" {
		replyError(w, http.StatusBadRequest, "invalid IP address")
		return
	}
	now, ctx := time.Now(), r.Context()
	result := ipIntelligence{IP: ip.Unmap().String()}
	var stamp sql.NullInt64
	err = a.store.db.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(DISTINCT machine), MAX(received_at)
		FROM signals WHERE received_at >= ? AND received_at <= ? AND address_overlap(value, ?)`,
		now.Add(-7*24*time.Hour).Unix(), now.Unix(), result.IP).Scan(&result.AlertCount, &result.EngineCount, &stamp)
	if err != nil {
		failure(w, err)
		return
	}
	if stamp.Valid {
		t := time.Unix(stamp.Int64, 0).UTC()
		result.LastAlert = &t
	}
	result.Feeds, result.TorExit, result.Decisions, err = a.store.ipPolicy(ctx, now, result.IP)
	if err != nil {
		failure(w, err)
		return
	}
	if a.config.FeodoIntelligence {
		result.Sources = []intelligenceSource{a.store.feodo.lookup(ip.Unmap(), now)}
	}
	for _, provider := range a.intelligence.offline {
		result.Sources = append(result.Sources, provider.lookup(ip.Unmap()))
	}
	online := make([]intelligenceSource, len(a.intelligence.online))
	var lookups sync.WaitGroup
	for i, provider := range a.intelligence.online {
		lookups.Go(func() { online[i] = provider.lookup(ctx, ip.Unmap(), now) })
	}
	lookups.Wait()
	result.Sources = append(result.Sources, online...)
	reply(w, http.StatusOK, result)
}
