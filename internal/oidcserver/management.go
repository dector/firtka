package oidcserver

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

const managementShell = `{{define "head"}}
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <title>Firtka {{.}}</title>
  <link rel="icon" type="image/svg+xml" href="../favicon.svg">
  <link rel="stylesheet" href="./management.css">
{{end}}
{{define "header"}}
<header>
  <div class="shell header-inner">
    <span class="brand">
      <img src="../favicon.svg" width="20" height="20" alt="">
      Firtka <span class="protocol">OIDC</span>
    </span>
    <nav aria-label="Primary">
      <a href="./users"{{if eq . "users"}} aria-current="page"{{end}}>Users</a>
      <a href="./services"{{if eq . "services"}} aria-current="page"{{end}}>Services</a>
      <a href="./history"{{if eq . "history"}} aria-current="page"{{end}}>History</a>
    </nav>
  </div>
</header>
{{end}}
{{define "footer"}}
<footer>
  <div class="shell footer-inner">
    <span>Firtka</span>
    <span>OIDC / RFC 6749</span>
  </div>
</footer>
{{end}}`
