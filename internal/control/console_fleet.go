package control

import (
	"errors"
	"net"
	"net/http"
	"strings"
)

func (a *api) consoleFleetConfig(data *consoleData) {
	data.AgentConfigured = a.config.PublicURL != nil
	if data.AgentConfigured {
		host := a.config.PublicURL.Hostname()
		data.AgentLoopback = host == "localhost" || net.ParseIP(host).IsLoopback()
	}
	data.AgentCA = len(a.config.ConsoleTLSCA) != 0
}

func (a *api) consoleAddAgent(w http.ResponseWriter, r *http.Request, identity consoleIdentity) {
	data, err := a.store.loadConsole(r, identity)
	if err != nil {
		failure(w, err)
		return
	}
	a.consoleFleetConfig(&data)
	if !data.AgentConfigured {
		data.Message = "Set the public URL before adding an agent."
		a.renderConsole(w, data, http.StatusBadRequest)
		return
	}
	id := strings.TrimSpace(r.PostForm.Get("machine"))
	password, err := a.store.provision(r.Context(), id, identity.Name)
	switch {
	case errors.Is(err, errInvalidCredentials):
		data.Message = "Use 1–128 letters, digits, dots, underscores, @ signs, or hyphens. Start with a letter or digit."
		a.renderConsole(w, data, http.StatusBadRequest)
	case errors.Is(err, errMachineExists):
		data.Message = "An agent with that name already exists. Choose a different name."
		a.renderConsole(w, data, http.StatusConflict)
	case err != nil:
		failure(w, err)
	default:
		data.Notice = "Agent created. Copy its credentials now; they cannot be shown again."
		data.AgentCredentials = OnlineCredentials(a.config.PublicURL, id, password)
		if len(data.Watchers) < 100 {
			data.Watchers = append(data.Watchers, watcherStatus{Name: id, Status: "Awaiting metrics", Age: "unknown"})
		}
		a.renderConsole(w, data, http.StatusCreated)
	}
}

func (a *api) consoleAgentCA(w http.ResponseWriter, r *http.Request, _ consoleIdentity) {
	if len(a.config.ConsoleTLSCA) == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="crowdsec-cloud-ca.crt"`)
	_, _ = w.Write(a.config.ConsoleTLSCA)
}
