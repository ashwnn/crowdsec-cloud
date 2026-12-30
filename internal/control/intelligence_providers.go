package control

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type IntelligenceOptions struct {
	DBIPCountry, DBIPASN               string
	GreyNoise, InternetDB              bool
	GreyNoiseKey, ThreatFoxKey, OTXKey string
}

type intelligenceProviders struct {
	offline []dbIPSource
	online  []*ipProvider
}

type dbIPSource struct {
	name   string
	ranges []dbIPRange
}

type dbIPRange struct {
	start, end netip.Addr
	detail     string
}

func readDBIP(path string, asn bool) ([]dbIPRange, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var input io.Reader = file
	if strings.HasSuffix(path, ".gz") {
		z, err := gzip.NewReader(file)
		if err != nil {
			return nil, err
		}
		defer z.Close()
		input = z
	}
	reader := csv.NewReader(input)
	reader.FieldsPerRecord = 3
	if asn {
		reader.FieldsPerRecord = 4
	}
	var ranges []dbIPRange
	for {
		row, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		start, e1 := netip.ParseAddr(row[0])
		end, e2 := netip.ParseAddr(row[1])
		if e1 != nil || e2 != nil || start.Zone() != "" || end.Zone() != "" || start.BitLen() != end.BitLen() || start.Compare(end) > 0 {
			return nil, errors.New("invalid DB-IP address range")
		}
		detail := row[2]
		if asn {
			if _, err := strconv.ParseUint(row[2], 10, 32); err != nil {
				return nil, errors.New("invalid DB-IP ASN")
			}
			detail = "AS" + row[2] + " " + row[3]
		}
		ranges = append(ranges, dbIPRange{start, end, detail})
	}
	slices.SortFunc(ranges, func(a, b dbIPRange) int { return a.start.Compare(b.start) })
	for i := 1; i < len(ranges); i++ {
		if ranges[i-1].end.Compare(ranges[i].start) >= 0 {
			return nil, errors.New("overlapping DB-IP ranges")
		}
	}
	return ranges, nil
}

func (s dbIPSource) lookup(ip netip.Addr) intelligenceSource {
	result := intelligenceSource{Name: s.name, Terms: "https://db-ip.com/db/lite.php", License: "CC BY 4.0", Status: "No Match"}
	i, exact := slices.BinarySearchFunc(s.ranges, ip, func(r dbIPRange, ip netip.Addr) int { return r.start.Compare(ip) })
	if !exact {
		i--
	}
	if i >= 0 && ip.BitLen() == s.ranges[i].end.BitLen() && ip.Compare(s.ranges[i].end) <= 0 {
		result.Status, result.Detail = "Matched", s.ranges[i].detail
	}
	return result
}

type providerEntry struct {
	result intelligenceSource
	until  time.Time
}

type ipProvider struct {
	id, url, key string
	source       intelligenceSource
	client       *http.Client
	spacing      time.Duration
	mu           sync.Mutex
	next         time.Time
	cache        map[netip.Addr]providerEntry
}

func newIntelligenceProviders(o IntelligenceOptions) (intelligenceProviders, error) {
	var providers intelligenceProviders
	for _, db := range []struct {
		path, name string
		asn        bool
	}{
		{o.DBIPCountry, "DB-IP.com IP to Country Lite", false}, {o.DBIPASN, "DB-IP.com IP to ASN Lite", true},
	} {
		if db.path == "" {
			continue
		}
		ranges, err := readDBIP(db.path, db.asn)
		if err != nil {
			return providers, err
		}
		providers.offline = append(providers.offline, dbIPSource{db.name, ranges})
	}
	client := &http.Client{Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	add := func(id, name, endpoint, terms, key string, spacing time.Duration) {
		providers.online = append(providers.online, &ipProvider{id: id, url: endpoint, key: key, client: client, spacing: spacing, cache: make(map[netip.Addr]providerEntry),
			source: intelligenceSource{Name: name, Terms: terms, License: "Provider Terms"}})
	}
	if o.GreyNoise {
		add("greynoise", "GreyNoise Community", "https://api.greynoise.io/v3/community/", "https://docs.greynoise.io/docs/using-the-greynoise-community-api", o.GreyNoiseKey, 3*time.Hour)
	}
	if o.InternetDB {
		add("internetdb", "Shodan InternetDB", "https://internetdb.shodan.io/", "https://book.shodan.io/developer-apis/internetdb/", "", time.Second)
	}
	if o.ThreatFoxKey != "" {
		add("threatfox", "abuse.ch ThreatFox", "https://threatfox-api.abuse.ch/api/v1/", "https://threatfox.abuse.ch/api/", o.ThreatFoxKey, time.Second)
	}
	if o.OTXKey != "" {
		add("otx", "AlienVault OTX", "https://otx.alienvault.com/api/v1/indicators/", "https://otx.alienvault.com/api", o.OTXKey, time.Second)
	}
	return providers, nil
}

func (p *ipProvider) lookup(ctx context.Context, ip netip.Addr, now time.Time) intelligenceSource {
	result := p.source
	if !notificationPublicIP(ip) || (p.id == "greynoise" && !ip.Is4()) {
		result.Status = "Unsupported Address"
		return result
	}
	p.mu.Lock()
	if entry, ok := p.cache[ip]; ok && now.Before(entry.until) {
		p.mu.Unlock()
		return entry.result
	}
	if now.Before(p.next) {
		p.mu.Unlock()
		result.Status = "Try Again Later"
		return result
	}
	p.next = now.Add(p.spacing)
	p.mu.Unlock()
	result.Status, result.Detail = p.request(ctx, ip)
	ttl := 24 * time.Hour
	if result.Status == "Unavailable" {
		ttl = time.Minute
	} else {
		stamp := now.UTC()
		result.FetchedAt = &stamp
	}
	p.mu.Lock()
	if len(p.cache) >= 1024 {
		for key := range p.cache {
			delete(p.cache, key)
			break
		}
	}
	p.cache[ip] = providerEntry{result, now.Add(ttl)}
	p.mu.Unlock()
	return result
}

func (p *ipProvider) request(ctx context.Context, ip netip.Addr) (string, string) {
	method, endpoint := http.MethodGet, p.url+ip.String()
	var body io.Reader
	switch p.id {
	case "threatfox":
		raw, _ := json.Marshal(map[string]string{"query": "search_ioc", "search_term": ip.String()})
		method, endpoint, body = http.MethodPost, p.url, bytes.NewReader(raw)
	case "otx":
		family := "IPv6"
		if ip.Is4() {
			family = "IPv4"
		}
		endpoint = p.url + family + "/" + ip.String() + "/general"
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return "Unavailable", ""
	}
	switch p.id {
	case "threatfox":
		req.Header.Set("Auth-Key", p.key)
		req.Header.Set("Content-Type", "application/json")
	case "otx":
		req.Header.Set("X-OTX-API-KEY", p.key)
	case "greynoise":
		if p.key != "" {
			req.Header.Set("key", p.key)
		}
	}
	res, err := p.client.Do(req)
	if err != nil {
		return "Unavailable", ""
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusTooManyRequests {
		p.mu.Lock()
		p.next = time.Now().Add(time.Hour)
		p.mu.Unlock()
	}
	if res.StatusCode == http.StatusNotFound && (p.id == "internetdb" || p.id == "greynoise") {
		return "No Match", ""
	}
	if res.StatusCode != http.StatusOK {
		return "Unavailable", ""
	}
	var data struct {
		IP             string `json:"ip"`
		Noise          bool   `json:"noise"`
		RIOT           bool   `json:"riot"`
		Classification string `json:"classification"`
		Ports          []int  `json:"ports"`
		QueryStatus    string `json:"query_status"`
		Data           []struct {
			IOC string `json:"ioc"`
		} `json:"data"`
		Pulse *struct {
			Count int `json:"count"`
		} `json:"pulse_info"`
	}
	if json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&data) != nil {
		return "Unavailable", ""
	}
	switch p.id {
	case "greynoise":
		if data.IP != ip.String() {
			return "Unavailable", ""
		}
		if !data.Noise && !data.RIOT {
			return "No Match", ""
		}
		return "Matched", data.Classification
	case "internetdb":
		if data.IP != ip.String() {
			return "Unavailable", ""
		}
		return "Matched", strconv.Itoa(len(data.Ports)) + " observed services"
	case "threatfox":
		if data.QueryStatus != "ok" && data.QueryStatus != "no_result" {
			return "Unavailable", ""
		}
		for _, entry := range data.Data {
			address, err := netip.ParseAddrPort(entry.IOC)
			if (err == nil && address.Addr() == ip) || entry.IOC == ip.String() {
				return "Matched", "Reported indicator"
			}
		}
	case "otx":
		if data.Pulse == nil {
			return "Unavailable", ""
		}
		if data.Pulse.Count > 0 {
			return "Matched", strconv.Itoa(data.Pulse.Count) + " pulses"
		}
	}
	return "No Match", ""
}
