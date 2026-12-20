package oidcserver

//go:generate go tool templ generate

import (
	"context"
	_ "embed"
	"net/http"
	"time"

	"github.com/a-h/templ"
	"github.com/dector/firtka/internal/ephemeral"
	"github.com/dector/firtka/internal/users"
)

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

func renderManagement(ctx context.Context, w http.ResponseWriter, status int, withScript bool, page templ.Component) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	csp := styledPageCSP
	if withScript {
		csp += "; script-src 'self'"
	}
	w.Header().Set("Content-Security-Policy", csp)
	w.WriteHeader(status)
	_ = page.Render(ctx, w)
}
