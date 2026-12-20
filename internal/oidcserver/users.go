package oidcserver

import (
	"context"
	"html/template"
	"net/http"
	"time"

	"github.com/dector/firtka/internal/users"
)

type UserStore interface {
	ListAccounts(ctx context.Context) ([]users.AccountSummary, error)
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
	accounts, err := l.users.ListAccounts(r.Context())
	if err != nil {
		http.Error(w, "Could not list users.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", styledPageCSP)
	_ = usersPage.Execute(w, accounts)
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
  <div class="table-panel users-table">
    {{if .}}
    <table aria-label="Registered users">
      <thead><tr><th scope="col">Username</th><th scope="col">Last successful sign-in (UTC)</th><th scope="col">Service access</th></tr></thead>
      <tbody>
        {{range .}}
        <tr>
          <td>{{.Username}}{{if .IsAdmin}} <span class="admin-badge">Admin</span>{{end}}</td>
          <td>{{with .LastSignIn}}<time datetime="{{.Format "2006-01-02T15:04:05Z07:00"}}">{{.Format "2006-01-02 15:04:05"}}</time>{{else}}No recorded sign-in{{end}}</td>
          <td>{{if .ServiceNames}}<ul class="user-services">{{range .ServiceNames}}<li>{{.}}</li>{{end}}</ul>{{else}}None{{end}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
    {{else}}<p class="empty">No users have been added yet.</p>{{end}}
  </div>
</main>
{{template "footer"}}
</body>
</html>` + managementShell))
