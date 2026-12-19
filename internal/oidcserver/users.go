package oidcserver

import (
	"context"
	"html/template"
	"net/http"
	"slices"
)

// UserStore records usernames idempotently and lists them in a caller-owned slice.
type UserStore interface {
	Record(ctx context.Context, username string) error
	List(ctx context.Context) ([]string, error)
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
  {{else}}<p>No users have signed in yet.</p>{{end}}
</main>
</body>
</html>`))
