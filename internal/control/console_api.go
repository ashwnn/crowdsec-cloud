package control

import (
	"database/sql"
	"errors"
	"mime"
	"net/http"
	"net/url"
)

func (a *api) consoleAPIRoutes(mux *http.ServeMux) {
	a.passkeyRoutes(mux)
	mux.HandleFunc("GET /api/console/login", a.consoleAPIChallenge)
	mux.HandleFunc("POST /api/console/login", a.consoleAPISignIn)
	mux.HandleFunc("GET /api/console/session", a.consoleAPIAccess(false, a.consoleAPIIdentity))
	mux.HandleFunc("POST /api/console/logout", a.consoleAPIAccess(false, a.consoleAPISignOut))
	mux.HandleFunc("GET /api/console/alerts", a.consoleAPIAccess(false, a.alertInvestigation))
	mux.HandleFunc("GET /api/console/alerts/export.csv", a.consoleAPIAccess(false, a.alertExport))
	mux.HandleFunc("GET /api/console/alerts/ip/{ip}", a.consoleAPIAccess(false, a.alertIP))
	mux.HandleFunc("GET /api/console/alerts/detail", a.consoleAPIAccess(false, a.alertDetail))
	mux.HandleFunc("GET /api/console/alerts/groups", a.consoleAPIAccess(false, a.alertGroups))
	mux.HandleFunc("GET /api/console/alerts/scenario", a.consoleAPIAccess(false, a.alertScenario))
	mux.HandleFunc("GET /api/console/intelligence/ip/{ip}", a.consoleAPIAccess(false, a.ipIntelligence))
	mux.HandleFunc("GET /api/console/remediation", a.consoleAPIAccess(false, a.remediationView))
	mux.HandleFunc("GET /api/console/stack-health", a.consoleAPIAccess(false, a.stackHealth))
	mux.HandleFunc("GET /api/console/notifications", a.consoleAPIAccess(true, a.notificationView))
	mux.HandleFunc("POST /api/console/notifications", a.consoleAPIAccess(true, a.notificationChange))
	mux.HandleFunc("GET /api/console/blocklist-destinations", a.consoleAPIAccess(true, a.destinationView))
	mux.HandleFunc("POST /api/console/blocklist-destinations", a.consoleAPIAccess(true, a.destinationChange))
	for _, page := range []string{"overview", "fleet", "decisions", "allowlists", "feeds", "topology"} {
		mux.HandleFunc("GET /api/console/"+page, a.consoleAPIAccess(false, a.consoleAPIPage(page)))
	}
	for _, page := range []string{"decisions", "allowlists", "feeds"} {
		mux.HandleFunc("POST /api/console/"+page, a.consoleAPIAccess(true, a.consoleAPIPolicy(page)))
	}
	mux.HandleFunc("POST /api/console/fleet", a.consoleAPIAccess(true, a.consoleAPIAgent))
	mux.HandleFunc("GET /api/console/fleet/{id}", a.consoleAPIAccess(false, a.engineDetail))
	mux.HandleFunc("POST /api/console/fleet/{id}", a.consoleAPIAccess(true, a.engineChange))
	mux.HandleFunc("GET /api/console/fleet/ca.crt", a.consoleAPIAccess(true, a.consoleAgentCA))
	mux.HandleFunc("GET /api/console/settings", a.consoleAPIAccess(true, a.consoleAPISettings))
	mux.HandleFunc("POST /api/console/settings", a.consoleAPIAccess(true, a.consoleAPIChangeSettings))
	mux.HandleFunc("GET /api/console/totp", a.consoleAPIAccess(false, a.consoleAPITOTP))
	mux.HandleFunc("POST /api/console/totp", a.consoleAPIAccess(false, a.consoleAPIChangeTOTP))
}

func (a *api) consoleAPIChallenge(w http.ResponseWriter, _ *http.Request) {
	consoleHeaders(w)
	token := randomConsoleToken()
	a.setConsoleCookie(w, "login", token, 600)
	reply(w, http.StatusOK, map[string]any{"csrf": consoleCSRF(token), "passkeys": a.passkeys != nil})
}

func (a *api) consoleAPISignIn(w http.ResponseWriter, r *http.Request) {
	consoleHeaders(w)
	token := a.consoleCookie(r, "login")
	var csrf string
	if token != "" {
		csrf = consoleCSRF(token)
	}
	if !a.consoleAPICSRF(w, r, csrf) {
		return
	}
	var credentials struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !readConsoleJSON(w, r, &credentials) {
		return
	}
	if a.consoleLoginLimited(w, r) {
		replyError(w, http.StatusTooManyRequests, "too many sign-in attempts")
		return
	}
	err := a.startConsoleSession(w, r.Context(), credentials.Username, credentials.Password, credentials.Code)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		replyError(w, http.StatusUnauthorized, "invalid credentials or authenticator code")
	case err != nil:
		failure(w, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func readConsoleJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		replyError(w, http.StatusUnsupportedMediaType, "expected application/json")
		return false
	}
	return readJSON(w, r, dst, 8192)
}

func consoleJSONValues(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	var fields map[string]string
	if !readConsoleJSON(w, r, &fields) {
		return nil, false
	}
	values := make(url.Values, len(fields))
	for key, value := range fields {
		values.Set(key, value)
	}
	return values, true
}

func (a *api) consoleAPIAccess(admin bool, next func(http.ResponseWriter, *http.Request, consoleIdentity)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		consoleHeaders(w)
		identity, err := a.consoleSession(r)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			replyError(w, http.StatusUnauthorized, "sign-in required")
		case err != nil:
			failure(w, err)
		case admin && !identity.Admin():
			replyError(w, http.StatusForbidden, "administrator access required")
		default:
			switch r.Method {
			case http.MethodGet, http.MethodHead:
			default:
				if !a.consoleAPICSRF(w, r, identity.CSRF) {
					return
				}
			}
			next(w, r, identity)
		}
	}
}

func (a *api) consoleAPICSRF(w http.ResponseWriter, r *http.Request, expected string) bool {
	if !a.consoleOrigin(r) || !validConsoleCSRF(r.Header.Get("X-CSRF-Token"), expected) {
		replyError(w, http.StatusForbidden, "invalid origin or CSRF token")
		return false
	}
	return true
}

func (a *api) consoleAPIIdentity(w http.ResponseWriter, _ *http.Request, identity consoleIdentity) {
	reply(w, http.StatusOK, map[string]string{"name": identity.Name, "role": identity.Role, "csrf": identity.CSRF})
}

func (a *api) consoleAPISignOut(w http.ResponseWriter, r *http.Request, _ consoleIdentity) {
	if err := a.endConsoleSession(w, r); err != nil {
		failure(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
