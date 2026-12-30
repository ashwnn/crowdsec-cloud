package control

import (
	"testing"
	"time"
)

func TestCorrelationAndPolicy(t *testing.T) {
	s := newTestStore(t)
	h := newTestHandler(t, s, Config{})
	watcher := testAgent(t, s, h, "edge-01")
	testAgent(t, s, h, "edge-02")
	testAgent(t, s, h, "edge-03")
	now := time.Now().Unix()
	for _, machine := range []string{"edge-01", "edge-02", "edge-03"} {
		mustExec(t, s, "INSERT INTO signals VALUES (?, 'one', '192.0.2.7', 'scan', ?)", machine, now)
	}
	mustExec(t, s, "INSERT INTO signals VALUES ('edge-01', 'two', '198.51.100.7', 'scan', ?), ('edge-01', 'three', '198.51.100.7', 'scan', ?), ('edge-02', 'two', '198.51.100.7', 'scan', ?)", now, now, now)
	got := readStream(t, h, watcher, "?startup=true")
	if len(got.New) != 1 || len(got.New[0].Decisions) != 1 || got.New[0].Decisions[0].Value != "192.0.2.7" {
		t.Fatalf("expected only the corroborated IP; got %+v", got.New)
	}
	if err := s.SetPolicy(t.Context(), "allow", "192.0.2.255/24", "trusted", time.Hour); err != nil {
		t.Fatal(err)
	}
	got = readStream(t, h, watcher, "")
	if len(got.New) != 0 || len(got.Deleted) != 1 || got.Deleted[0].Decisions[0] != "192.0.2.7" {
		t.Fatalf("allow should withdraw the overlapping ban; got %+v", got)
	}
	if err := s.RemovePolicy(t.Context(), "allow", "192.0.2.0/24", "reviewed"); err != nil {
		t.Fatal(err)
	}
	got = readStream(t, h, watcher, "")
	if len(got.New) != 1 || got.New[0].Decisions[0].Value != "192.0.2.7" {
		t.Fatalf("ban did not return: %+v", got.New)
	}
	var count int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM policy_audit WHERE value = '192.0.2.0/24'").Scan(&count); err != nil || count != 2 {
		t.Fatalf("audit count: %d, %v", count, err)
	}
}
