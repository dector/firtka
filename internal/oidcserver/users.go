package oidcserver

import (
	"context"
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
	RedeemPasswordReset(ctx context.Context, token string, password []byte) error
	InviteTOTP(ctx context.Context, uid string) (users.InviteTOTPState, error)
	CompleteInviteTOTP(ctx context.Context, login users.InviteTOTPLogin, now time.Time) error
	AdminTOTP(ctx context.Context, uid string) (users.AdminTOTPState, error)
	StartAdminSession(ctx context.Context, login users.AdminTOTPLogin, now time.Time) error
	StartSession(ctx context.Context, issuer, uid, oldToken, newToken string, now time.Time) error
	FindSession(ctx context.Context, issuer, token string, now time.Time) (users.Session, bool, error)
	RotateSession(ctx context.Context, issuer, oldToken, newToken string, now time.Time) (bool, error)
	RevokeSession(ctx context.Context, issuer, token string, now time.Time) error
}

func (l *loginServer) listUsers(w http.ResponseWriter, r *http.Request) {
	accounts, err := l.users.ListAccounts(r.Context())
	if err != nil {
		http.Error(w, "Could not list users.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", styledPageCSP)
	_ = usersPage(accounts).Render(r.Context(), w)
}
