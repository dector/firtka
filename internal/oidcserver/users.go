package oidcserver

import (
	"context"
	_ "embed"
	"html/template"
	"net/http"
	"slices"
	"time"

	"firtka/internal/users"
)

type UserStore interface {
	List(ctx context.Context) ([]string, error)
	VerifyPassword(ctx context.Context, username string, password []byte) (string, error)
	StartSession(ctx context.Context, issuer, uid, oldToken, newToken string, now time.Time) error
	FindSession(ctx context.Context, issuer, token string, now time.Time) (users.Session, bool, error)
	RotateSession(ctx context.Context, issuer, oldToken, newToken string, now time.Time) (bool, error)
}

func (l *loginServer) listUsers(w http.ResponseWriter, r *http.Request) {
	names, err := l.users.List(r.Context())
	if err != nil {
		http.Error(w, "Could not list users.", http.StatusInternalServerError)
		return
	}
	slices.Sort(names)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", pageCSP+"; style-src 'self'")
	_ = usersPage.Execute(w, names)
}

//go:embed users.css
var usersCSS string

func serveUsersCSS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write([]byte(usersCSS))
}

var usersPage = template.Must(template.New("users").Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <title>Firtka users</title>
  ` + faviconLink + `
  <link rel="stylesheet" href="./users.css">
</head>
<body>
<header>
  <div class="shell header-inner">
    <span class="brand">
      <svg width="20" height="20" viewBox="0 0 20 20" fill="none" aria-hidden="true">
        <rect x="2" y="2" width="16" height="16" rx="2" stroke="currentColor" stroke-width="1.5"/>
        <path d="M7 10l2 2 4.5-4.5" stroke="currentColor" stroke-width="1.5"/>
      </svg>
      Firtka <span class="protocol">OAuth2</span>
    </span>
    <nav aria-label="Primary">
      <a href="./users" aria-current="page">Users</a>
      <a href="./services">Services</a>
    </nav>
  </div>
</header>
<main class="shell">
  <div>
    <h1>Users</h1>
    <p class="description">View registered Firtka accounts.</p>
  </div>
  <div class="user-list">
    {{if .}}
    <table aria-label="Registered users">
      <thead><tr><th scope="col">Username</th></tr></thead>
      <tbody>
        {{range .}}<tr><td>{{.}}</td></tr>{{end}}
      </tbody>
    </table>
    {{else}}<p class="empty">No users have been added yet.</p>{{end}}
  </div>
</main>
<footer>
  <div class="shell footer-inner">
    <span>Firtka</span>
    <span>OIDC / RFC 6749</span>
  </div>
</footer>
</body>
</html>`))
