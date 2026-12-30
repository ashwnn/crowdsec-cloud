package control

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type signal struct {
	signalEvidence
	UUID     string `json:"uuid"`
	Scenario string `json:"scenario"`
	StartAt  string `json:"start_at"`
	StopAt   string `json:"stop_at"`
	Context  []struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	} `json:"context"`
	Source struct {
		Scope   string `json:"scope"`
		ASName  string `json:"as_name"`
		IP      string `json:"ip"`
		Range   string `json:"range"`
		Value   string `json:"value"`
		Country string `json:"cn"`
		ASN     string `json:"as_number"`
	} `json:"source"`
}

func address(raw string) (string, string) {
	if ip, err := netip.ParseAddr(raw); err == nil && ip.Zone() == "" {
		return ip.Unmap().String(), "ip"
	}
	if prefix, err := netip.ParsePrefix(raw); err == nil && !prefix.Addr().Is4In6() {
		return prefix.Masked().String(), "range"
	}
	return "", ""
}

func (s signal) target() string {
	for _, raw := range []string{s.Source.Value, s.Source.IP, s.Source.Range} {
		if target, _ := address(raw); target != "" {
			return target
		}
	}
	return ""
}

func (s signal) id(value string) string {
	if s.UUID != "" && len(s.UUID) <= 128 {
		return s.UUID
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{value, s.Scenario, s.StartAt, s.StopAt}, "\x00")))
	return hex.EncodeToString(sum[:])
}

func (a *api) signals(w http.ResponseWriter, r *http.Request, machine string) {
	var batch []signal
	if !readJSON(w, r, &batch, 6<<20) {
		return
	}
	if len(batch) > 200 {
		replyError(w, http.StatusBadRequest, "maximum 200 signals per request")
		return
	}
	n, err := a.store.saveSignals(r.Context(), machine, batch, time.Now(), a.config.AlertContextKeys)
	if err != nil {
		failure(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"message": "accepted", "accepted": n})
}

func (s *Store) saveSignals(ctx context.Context, machine string, batch []signal, now time.Time, contextKeys []string) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var total int64
	for _, alert := range batch {
		value := alert.target()
		if value == "" || alert.Scenario == "" || len(alert.Scenario) > 256 {
			continue
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO signals (machine, id, value, scenario, received_at)
			VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`, machine, alert.id(value), value, alert.Scenario, now.Unix())
		if err != nil {
			return 0, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return 0, err
		}
		total += n
		if n != 0 {
			if err := saveSourceMetadata(ctx, tx, machine, alert, value); err != nil {
				return 0, err
			}
			if err := saveSignalContext(ctx, tx, machine, alert, value, contextKeys); err != nil {
				return 0, err
			}
			if err := saveSignalEvidence(ctx, tx, machine, alert, value); err != nil {
				return 0, err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, "UPDATE machines SET last_seen = ? WHERE id = ?", now.Unix(), machine); err != nil {
		return 0, err
	}
	return total, tx.Commit()
}

func saveSourceMetadata(ctx context.Context, tx *sql.Tx, machine string, alert signal, value string) error {
	country := strings.ToUpper(alert.Source.Country)
	if len(country) != 2 || country[0] < 'A' || country[0] > 'Z' || country[1] < 'A' || country[1] > 'Z' {
		country = ""
	}
	asn, _ := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(alert.Source.ASN), "AS"), 10, 32)
	if country == "" && asn == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO signal_source_metadata VALUES (?, ?, ?, ?)", machine, alert.id(value), country, asn)
	return err
}

func (a *api) metrics(kind string) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, machine string) {
		var payload map[string]json.RawMessage
		if !readJSON(w, r, &payload, 6<<20) {
			return
		}
		if payload == nil {
			replyError(w, http.StatusBadRequest, "expected a metrics object")
			return
		}
		body, err := json.Marshal(payload)
		if err == nil {
			err = a.store.saveMetrics(r.Context(), machine, kind, string(body), time.Now().Unix())
		}
		if err != nil {
			failure(w, err)
			return
		}
		reply(w, http.StatusOK, map[string]string{"message": "accepted"})
	}
}

func (s *Store) saveMetrics(ctx context.Context, machine, kind, body string, now int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO metrics (machine, kind, payload, received_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (machine, kind) DO UPDATE SET payload = excluded.payload, received_at = excluded.received_at`, machine, kind, body, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE machines SET last_seen = ? WHERE id = ?", now, machine); err != nil {
		return err
	}
	if kind == "usage" {
		if err := saveRemediation(ctx, tx, machine, body, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}
