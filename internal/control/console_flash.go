package control

import "net/http"

var consoleNotices = map[string]string{
	"signed-in":        "Signed in successfully.",
	"signed-out":       "Signed out successfully.",
	"policy-saved":     "Policy entry saved.",
	"policy-removed":   "Policy entry removed.",
	"feed-updated":     "Feed updated.",
	"user-created":     "User created.",
	"user-updated":     "User updated.",
	"user-deleted":     "User deleted.",
	"password-changed": "Password changed.",
	"password-sign-in": "Password changed. Sign in again.",
	"token-revoked":    "Automation token revoked.",
	"security-updated": "Two-step sign-in settings updated. Sign in again.",
}

func (a *api) consoleRedirect(w http.ResponseWriter, r *http.Request, path, notice string) {
	a.setConsoleCookie(w, "notice", notice, 60)
	http.Redirect(w, r, path, http.StatusSeeOther)
}

func (a *api) takeConsoleNotice(w http.ResponseWriter, r *http.Request) string {
	if r.Method != http.MethodGet {
		return ""
	}
	name, _ := a.consoleCookieName("notice")
	cookie, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	a.setConsoleCookie(w, "notice", "", -1)
	return consoleNotices[cookie.Value]
}
