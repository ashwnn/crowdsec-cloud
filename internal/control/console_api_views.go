package control

import (
	"errors"
	"net"
	"net/http"
	"strings"
	"time"
)

func (a *api) consoleAPIPage(page string) func(http.ResponseWriter, *http.Request, consoleIdentity) {
	return func(w http.ResponseWriter, r *http.Request, _ consoleIdentity) {
		ctx, now := r.Context(), time.Now()
		data := make(map[string]any)
		var err error
		switch page {
		case "overview":
			a.consoleAPIOverview(w, r)
			return
		case "alerts":
			a.consoleAPIAlerts(w, r)
			return
		case "fleet":
			watchers, loadErr := a.store.consoleWatchers(ctx, now, 100)
			err = loadErr
			if err == nil {
				err = a.store.watcherTrends(ctx, watchers, now)
			}
			loopback := false
			if a.config.PublicURL != nil {
				host := a.config.PublicURL.Hostname()
				loopback = host == "localhost" || net.ParseIP(host).IsLoopback()
			}
			data["watchers"], data["agentConfigured"] = watchers, a.config.PublicURL != nil
			data["agentCA"], data["agentLoopback"] = len(a.config.ConsoleTLSCA) != 0, loopback
		case "decisions", "allowlists":
			data["policies"], err = a.store.consolePolicies(ctx, page, now)
		case "feeds":
			data["feeds"], err = a.store.consoleFeeds(ctx, now)
			if err == nil {
				data["entries"], err = a.store.consoleFeedEntries(ctx, r.URL.Query(), now)
			}
		case "topology":
			data["topology"], err = a.store.consoleTopology(ctx, now)
		}
		if err != nil {
			failure(w, err)
			return
		}
		reply(w, http.StatusOK, data)
	}
}

func (a *api) consoleAPIAlerts(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	tr, ok := consoleTimeRange(r, now)
	if !ok {
		replyError(w, http.StatusBadRequest, "invalid time range")
		return
	}
	q := r.URL.Query()
	alerts, err := a.store.consoleAlertsInRange(r.Context(), now, q.Get("scenario"), q.Get("watcher"), q.Get("source"), tr.Start, tr.End, 50)
	if err != nil {
		failure(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"alerts": alerts})
}

func (a *api) consoleAPIPolicy(page string) func(http.ResponseWriter, *http.Request, consoleIdentity) {
	return func(w http.ResponseWriter, r *http.Request, identity consoleIdentity) {
		values, ok := consoleJSONValues(w, r)
		if !ok {
			return
		}
		var err error
		if page == "feeds" {
			err = a.store.updateConsoleFeed(r.Context(), identity.Name, values)
		} else {
			err = a.store.updateConsolePolicy(r.Context(), identity.Name, page, values)
		}
		if err != nil {
			replyError(w, http.StatusBadRequest, "no changes saved; check the values or try again")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func (a *api) consoleAPIAgent(w http.ResponseWriter, r *http.Request, identity consoleIdentity) {
	if a.config.PublicURL == nil {
		replyError(w, http.StatusBadRequest, "set the public URL before adding an agent")
		return
	}
	values, ok := consoleJSONValues(w, r)
	if !ok {
		return
	}
	id := strings.TrimSpace(values.Get("machine"))
	password, err := a.store.provision(r.Context(), id, identity.Name)
	switch {
	case errors.Is(err, errInvalidCredentials):
		replyError(w, http.StatusBadRequest, "invalid agent name")
	case errors.Is(err, errMachineExists):
		replyError(w, http.StatusConflict, "an agent with that name already exists")
	case err != nil:
		failure(w, err)
	default:
		reply(w, http.StatusCreated, map[string]string{"credentials": OnlineCredentials(a.config.PublicURL, id, password)})
	}
}

func (a *api) consoleAPISettings(w http.ResponseWriter, r *http.Request, _ consoleIdentity) {
	settings, err := a.store.loadConsoleSettings(r.Context())
	if err != nil {
		failure(w, err)
		return
	}
	reply(w, http.StatusOK, settings)
}

func (a *api) consoleAPIChangeSettings(w http.ResponseWriter, r *http.Request, identity consoleIdentity) {
	values, ok := consoleJSONValues(w, r)
	if !ok {
		return
	}
	result, err := a.store.updateConsoleSettings(r.Context(), identity.Name, values)
	switch {
	case errors.Is(err, errLastConsoleAdmin):
		replyError(w, http.StatusConflict, errLastConsoleAdmin.Error())
	case err != nil:
		replyError(w, http.StatusBadRequest, "no changes saved; check the submitted values")
	default:
		if result.SignInRequired {
			a.setConsoleCookie(w, "session", "", -1)
		}
		reply(w, http.StatusOK, result)
	}
}

func (a *api) consoleAPITOTP(w http.ResponseWriter, r *http.Request, identity consoleIdentity) {
	enabled, err := a.store.consoleTOTPEnabled(r.Context(), identity.Name)
	if err != nil {
		failure(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]bool{"enabled": enabled})
}

func (a *api) consoleAPIChangeTOTP(w http.ResponseWriter, r *http.Request, identity consoleIdentity) {
	values, ok := consoleJSONValues(w, r)
	if !ok {
		return
	}
	enabled, err := a.store.consoleTOTPEnabled(r.Context(), identity.Name)
	if err != nil {
		failure(w, err)
		return
	}
	if values.Get("operation") == "start" && !enabled {
		reply(w, http.StatusOK, map[string]string{"seed": newConsoleTOTPSeed()})
		return
	}
	if err := a.changeConsoleTOTP(r.Context(), identity.Name, enabled, values); err != nil {
		replyError(w, http.StatusBadRequest, "no changes saved; check your password and authenticator code")
		return
	}
	a.setConsoleCookie(w, "session", "", -1)
	reply(w, http.StatusOK, map[string]bool{"signInRequired": true})
}
