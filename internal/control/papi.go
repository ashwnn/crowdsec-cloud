package control

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

const papiPlan = "SECOPS"

type papiHeader struct {
	OperationType string            `json:"operation_type"`
	OperationCmd  string            `json:"operation_cmd"`
	Timestamp     time.Time         `json:"timestamp"`
	Source        map[string]string `json:"source"`
}

type papiEvent struct {
	Timestamp int64  `json:"timestamp"`
	Category  string `json:"category"`
	ID        string `json:"id"`
	Data      string `json:"data"`
}

type papiResponse struct {
	Events []papiEvent `json:"events,omitempty"`
	Error  string      `json:"error,omitempty"`
}

func markPAPIRevision(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, "UPDATE papi_revision SET stamp = MAX(stamp + 1, ?) WHERE id = 1", time.Now().UnixMilli())
	return err
}

func (a *api) papiPermissions(w http.ResponseWriter, _ *http.Request, _ string) {
	reply(w, http.StatusOK, map[string]any{"status": "ok", "plan": papiPlan, "categories": []string{"management"}})
}

func (a *api) papiPoll(w http.ResponseWriter, r *http.Request) {
	claims, err := a.parseToken(bearer(r), watcherAudience)
	if err != nil || !machinePattern.MatchString(claims.Subject) {
		replyError(w, http.StatusUnauthorized, "invalid access token")
		return
	}
	query := r.URL.Query()
	since, sinceErr := strconv.ParseInt(query.Get("since_time"), 10, 64)
	seconds, timeoutErr := strconv.Atoi(query.Get("timeout"))
	if sinceErr != nil || timeoutErr != nil || seconds < 1 || seconds > 45 {
		replyError(w, http.StatusBadRequest, "invalid PAPI cursor or timeout")
		return
	}
	// End each poll before the server's HTTP write deadline.
	deadline := time.NewTimer(time.Duration(min(seconds, 20)) * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if !a.activeMachine(w, r, claims.Subject, claims.ID) {
			return
		}
		var stamp int64
		if err := a.store.db.QueryRowContext(r.Context(), "SELECT stamp FROM papi_revision WHERE id = 1").Scan(&stamp); err != nil {
			failure(w, err)
			return
		}
		if stamp != 0 && stamp > since {
			writePAPIRefresh(w, stamp)
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-deadline.C:
			reply(w, http.StatusOK, papiResponse{Error: "no events before timeout"})
			return
		case <-tick.C:
		}
	}
}

func writePAPIRefresh(w http.ResponseWriter, stamp int64) {
	// Wake the stock CAPI reconciler rather than install a second copy of each decision.
	data, err := json.Marshal(struct {
		Header papiHeader     `json:"header"`
		Data   map[string]any `json:"data"`
	}{
		Header: papiHeader{"management", "force_pull", time.UnixMilli(stamp).UTC(), map[string]string{"user": issuer}},
		Data:   map[string]any{},
	})
	if err != nil {
		failure(w, err)
		return
	}
	var id [16]byte
	rand.Read(id[:])
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	reply(w, http.StatusOK, papiResponse{Events: []papiEvent{{
		Timestamp: stamp, Category: "management", ID: fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:]),
		Data: string(data),
	}}})
}
