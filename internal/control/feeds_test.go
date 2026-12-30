package control

import (
	"testing"
	"time"
)

func TestFeedSnapshots(t *testing.T) {
	drop, err := parseDROP([]byte(`{"cidr":"192.0.2.255/24"}
{"type":"metadata","records":1,"timestamp":100,"copyright":"Spamhaus"}
`), 4)
	if err != nil || len(drop.values) != 1 || drop.values[0] != "192.0.2.0/24" {
		t.Fatalf("DROP: %+v %v", drop, err)
	}
	if _, err := parseDROP([]byte(`{"cidr":"192.0.2.0/24"}`), 4); err == nil {
		t.Fatal("truncated DROP feed accepted")
	}
	tor, err := parseTor([]byte("# comment\n203.0.113.8\n"))
	if err != nil || len(tor.values) != 1 {
		t.Fatalf("Tor: %+v %v", tor, err)
	}
	s := newTestStore(t)
	now := time.Now()
	if _, err := s.replaceFeed(t.Context(), "spamhaus-drop", drop, now, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := s.replaceFeed(t.Context(), "tor-exits", tor, now, time.Hour); err != nil {
		t.Fatal(err)
	}
	if entries, err := s.listEntries(t.Context(), "ip", now.Unix()); err != nil || len(entries) != 0 {
		t.Fatalf("Tor exits are not a blocklist: %v %v", entries, err)
	}
	if entries, err := s.listEntries(t.Context(), "range", now.Unix()); err != nil || entries["192.0.2.0/24"] != now.Add(time.Hour).Unix() {
		t.Fatalf("DROP range: %v %v", entries, err)
	}
	if entries, err := s.listEntries(t.Context(), "range", now.Add(time.Hour).Unix()); err != nil || len(entries) != 0 {
		t.Fatalf("expired DROP range: %v %v", entries, err)
	}
}
