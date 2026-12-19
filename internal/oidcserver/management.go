package oidcserver

import (
	_ "embed"
	"net/http"
	"time"

	"firtka/internal/ephemeral"
)

func (l *loginServer) adminOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		session, found, err := l.users.FindSession(ctx, l.issuer, ephemeral.Cookie(r, sessionCookie), time.Now())
		if err != nil {
			http.Error(w, "Could not check the sign-in session.", http.StatusInternalServerError)
			return
		}
		if !found {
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
  ` + faviconLink + `
  <link rel="stylesheet" href="./management.css">
{{end}}
{{define "header"}}
<header>
  <div class="shell header-inner">
    <span class="brand">
      ` + brandIcon + `
      Firtka <span class="protocol">OIDC</span>
    </span>
    <nav aria-label="Primary">
      <a href="./users"{{if eq . "users"}} aria-current="page"{{end}}>Users</a>
      <a href="./services"{{if eq . "services"}} aria-current="page"{{end}}>Services</a>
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
