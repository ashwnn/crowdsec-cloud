package control

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestDBIPIntelligence(t *testing.T) {
	for _, tc := range []struct {
		name, csv, detail string
		asn               bool
	}{
		{"country", "1.2.3.0,1.2.3.255,US\n2001:db8::,2001:db8::ffff,GB\n", "US", false},
		{"asn", "1.2.3.0,1.2.3.255,64501,Test Network\n", "AS64501 Test Network", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "fixture.csv")
			if err := os.WriteFile(file, []byte(tc.csv), 0600); err != nil {
				t.Fatal(err)
			}
			ranges, err := readDBIP(file, tc.asn)
			if err != nil {
				t.Fatal(err)
			}
			source := dbIPSource{tc.name, ranges}
			got := source.lookup(netip.MustParseAddr("1.2.3.255"))
			if got.Status != "Matched" || got.Detail != tc.detail || got.License != "CC BY 4.0" {
				t.Fatalf("offline match: %+v", got)
			}
			if got := source.lookup(netip.MustParseAddr("1.2.4.0")); got.Status != "No Match" {
				t.Fatalf("outside range: %+v", got)
			}
		})
	}
}

func TestOnlineIntelligenceProviders(t *testing.T) {
	const ip = "1.2.3.4"
	for _, tc := range []struct {
		id, path, header, payload, detail string
	}{
		{"greynoise", "/" + ip, "key", `{"ip":"1.2.3.4","noise":true,"classification":"benign"}`, "benign"},
		{"internetdb", "/" + ip, "", `{"ip":"1.2.3.4","ports":[443,80]}`, "2 observed services"},
		{"threatfox", "/", "Auth-Key", `{"query_status":"ok","data":[{"ioc":"1.2.3.4:443"}]}`, "Reported indicator"},
		{"otx", "/IPv4/" + ip + "/general", "X-OTX-API-KEY", `{"pulse_info":{"count":3}}`, "3 pulses"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.String() != tc.path {
					t.Errorf("request uri: %s", r.URL)
				}
				if tc.header != "" && r.Header.Get(tc.header) != "fixture-key" {
					t.Error("missing API key header")
				}
				if tc.id == "threatfox" {
					var q map[string]string
					if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&q) != nil || len(q) != 2 || q["query"] != "search_ioc" || q["search_term"] != ip {
						t.Errorf("invalid ThreatFox request: %v", q)
					}
				} else if r.Method != http.MethodGet {
					t.Errorf("method: %s", r.Method)
				}
				_, _ = fmt.Fprint(w, tc.payload)
			}))
			defer server.Close()
			provider := ipProvider{id: tc.id, url: server.URL + "/", key: "fixture-key", client: server.Client(), spacing: time.Minute, cache: make(map[netip.Addr]providerEntry)}
			now := time.Now()
			for range 2 {
				if got := provider.lookup(t.Context(), netip.MustParseAddr(ip), now); got.Status != "Matched" || got.Detail != tc.detail || got.FetchedAt == nil {
					t.Fatalf("lookup: %+v", got)
				}
			}
			if got := provider.lookup(t.Context(), netip.MustParseAddr("10.0.0.1"), now); got.Status != "Unsupported Address" {
				t.Fatalf("private IP: %+v", got)
			}
			if got := provider.lookup(t.Context(), netip.MustParseAddr("1.2.3.5"), now); got.Status != "Try Again Later" {
				t.Fatalf("throttle: %+v", got)
			}
			if calls.Load() != 1 {
				t.Fatalf("network calls: %d", calls.Load())
			}
		})
	}
}
