package control

import "net/http"

func (a *api) consoleAgentCA(w http.ResponseWriter, r *http.Request, _ consoleIdentity) {
	if len(a.config.ConsoleTLSCA) == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="crowdsec-cloud-ca.crt"`)
	_, _ = w.Write(a.config.ConsoleTLSCA)
}
