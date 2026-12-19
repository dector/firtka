package oidcserver

import (
	"context"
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
	_ = usersPage.Execute(w, names)
}

var usersPage = template.Must(template.New("users").Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <title>Firtka users</title>
  ` + faviconLink + `
</head>
<body>
<main>
  <h1>Users</h1>
  {{if .}}
  <table>
    <thead><tr><th scope="col">Username</th></tr></thead>
    <tbody>
      {{range .}}<tr><td>{{.}}</td></tr>{{end}}
    </tbody>
  </table>
  {{else}}<p>No users have been added yet.</p>{{end}}
</main>
</body>
</html>`))
