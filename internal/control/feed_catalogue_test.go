package control

import (
	"net/url"
	"slices"
	"testing"
	"time"
)

func TestCatalogueSnapshotOptIn(t *testing.T) {
	ctx, now := t.Context(), time.Now()
	s := newTestStore(t)
	feeds, err := s.consoleFeeds(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	for id, source := range thirdPartyFeeds {
		i := slices.IndexFunc(feeds, func(f feedRow) bool { return f.ID == id })
		if i < 0 || feeds[i].Enabled || feeds[i].Category != source.category || feeds[i].SourceURL != source.url {
			t.Fatalf("bad catalogue entry for %s", id)
		}
	}
	snap, err := parseAddressFeed([]byte("# fixture\n192.0.2.10\n198.51.100.7/24 # normalized\n"))
	if err != nil || !slices.Equal(snap.values, []string{"192.0.2.10", "198.51.100.0/24"}) {
		t.Fatalf("parse fixture: %v, %v", snap.values, err)
	}
	for _, raw := range []string{"# empty", "<html>error</html>", "0.0.0.0/0"} {
		if _, err := parseAddressFeed([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid input %q", raw)
		}
	}
	if _, err := s.replaceFeed(ctx, "greensnow", snap, now, 48*time.Hour); err != nil {
		t.Fatal(err)
	}
	assertFeedValue(t, s, now, "192.0.2.10", false)
	if err := s.updateConsoleFeed(ctx, "admin", url.Values{"source": {"greensnow"}, "operation": {"enable"}}); err != nil {
		t.Fatal(err)
	}
	assertFeedValue(t, s, now, "192.0.2.10", true)
}

func TestTorFeedBanMode(t *testing.T) {
	ctx, now := t.Context(), time.Now()
	s := newTestStore(t)
	snap, err := parseTor([]byte("192.0.2.20\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.replaceFeed(ctx, "tor-exits", snap, now, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	assertFeedValue(t, s, now, "192.0.2.20", false)
	for _, mode := range []string{"ban", "label"} {
		if err := s.updateConsoleFeed(ctx, "admin", url.Values{"source": {"tor-exits"}, "operation": {"mode"}, "mode": {mode}}); err != nil {
			t.Fatal(err)
		}
		assertFeedValue(t, s, now, "192.0.2.20", mode == "ban")
	}
}

func assertFeedValue(t *testing.T, s *Store, now time.Time, value string, want bool) {
	t.Helper()
	for _, engine := range []string{"", "engine"} {
		entries, err := s.engineListEntries(t.Context(), "ip", engine, now.Unix())
		_, got := entries[value]
		if err != nil || got != want {
			t.Fatalf("list membership of %s for %q = %t, want %t (%v)", value, engine, got, want, err)
		}
	}
}
