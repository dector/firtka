package oidcserver

//go:generate go tool templ generate

import (
	_ "embed"
	"net/http"
	"time"

	"github.com/dector/firtka/internal/ephemeral"
	"github.com/dector/firtka/internal/users"
)

// Console redirects are restricted to known pages, not arbitrary URLs.
func consolePage(next string) string {
	switch next {
	case "services", "history":
		return next
	}
	return "users"
}

func (l *loginServer) adminOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		now := time.Now()
		session, found, err := l.users.FindSession(ctx, l.issuer, ephemeral.Cookie(r, sessionCookie), now)
		if err != nil {
			http.Error(w, "Could not check the sign-in session.", http.StatusInternalServerError)
			return
		}
		// OIDC session renewal must not extend the admin verification period.
		if !found || !session.AdminVerified || !now.Before(session.AuthTime.Add(users.SessionLifetime)) {
			l.notFound(w, r)
			return
		}
		admin, err := l.users.IsAdmin(ctx, session.UserUID)
		if err != nil {
			http.Error(w, "Could not check permissions.", http.StatusInternalServerError)
			return
		}
		if !admin {
			l.notFound(w, r)
			return
		}
		next(w, r)
	}
}

//go:embed management.css
var managementCSS string

func serveManagementCSS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write([]byte(managementCSS))
}
