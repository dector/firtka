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
	RecordLogin(ctx context.Context, event users.LoginEvent) error
	LoginHistory(ctx context.Context, cursor int64, newer bool, limit int) ([]users.LoginEvent, bool, error)
	IsAdmin(ctx context.Context, uid string) (bool, error)
	CanAccessService(ctx context.Context, uid, clientID string) (bool, error)
	VerifyPassword(ctx context.Context, username string, password []byte) (string, error)
	InviteAvailable(ctx context.Context, token string) (bool, error)
	RedeemInvite(ctx context.Context, token, username string, password []byte) (string, error)
	InviteTOTP(ctx context.Context, uid string) (users.InviteTOTPState, error)
	CompleteInviteTOTP(ctx context.Context, login users.InviteTOTPLogin, now time.Time) error
	AdminTOTP(ctx context.Context, uid string) (users.AdminTOTPState, error)
	StartAdminSession(ctx context.Context, login users.AdminTOTPLogin, now time.Time) error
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
	w.Header().Set("Content-Security-Policy", styledPageCSP)
	_ = usersPage.Execute(w, names)
}

var usersPage = template.Must(template.New("users").Parse(`<!doctype html>
<html lang="en">
<head>{{template "head" "users"}}</head>
<body>
{{template "header" "users"}}
<main class="shell">
  <div>
    <h1>Users</h1>
    <p class="description">View registered Firtka accounts.</p>
  </div>
  <div class="table-panel">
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
{{template "footer"}}
</body>
</html>` + managementShell))
