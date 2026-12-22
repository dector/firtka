package oidcserver

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/dector/firtka/internal/services"
	"github.com/dector/firtka/internal/users"
)

type UserStore interface {
	ListAccounts(ctx context.Context) ([]users.AccountSummary, error)
	AccountSettings(ctx context.Context, uid string) (users.AccountSettings, error)
	UpdateRegularAccount(ctx context.Context, uid string, active, all bool, clientIDs []string) error
	RecordLogin(ctx context.Context, event users.LoginEvent) error
	LoginHistory(ctx context.Context, cursor int64, newer bool, limit int) ([]users.LoginEvent, bool, error)
	IsAdmin(ctx context.Context, uid string) (bool, error)
	CanAccessService(ctx context.Context, uid, clientID string) (bool, error)
	AccessibleServices(ctx context.Context, uid string) ([]users.AccessibleService, error)
	RecordServiceSignIn(ctx context.Context, uid, clientID string, at time.Time) error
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
	renderManagement(r.Context(), w, http.StatusOK, false, usersPage(accounts))
}

func userEditURL(uid string) string {
	return "./user?id=" + url.QueryEscape(uid)
}

func (l *loginServer) showUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	uid := r.URL.Query().Get("id")
	account, err := l.users.AccountSettings(ctx, uid)
	if errors.Is(err, users.ErrUserNotFound) || (err == nil && account.Admin) {
		l.notFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "Could not load the user.", http.StatusInternalServerError)
		return
	}
	registered, err := l.store.services.List(ctx)
	if err != nil {
		http.Error(w, "Could not list services.", http.StatusInternalServerError)
		return
	}
	slices.SortStableFunc(registered, func(a, b services.Service) int { return strings.Compare(a.Name, b.Name) })
	renderManagement(ctx, w, http.StatusOK, false, editUserPage(uid, account, registered))
}

func (l *loginServer) updateUser(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid user form.", http.StatusBadRequest)
		return
	}
	uid := r.PostForm.Get("uid")
	status := r.PostForm.Get("status")
	if uid == "" || (status != "active" && status != "inactive") {
		http.Error(w, "Invalid user form.", http.StatusBadRequest)
		return
	}
	err := l.users.UpdateRegularAccount(r.Context(), uid, status == "active", r.PostForm.Get("all_services") == "yes", r.PostForm["service"])
	switch {
	case errors.Is(err, users.ErrUserNotFound):
		l.notFound(w, r)
	case errors.Is(err, users.ErrServiceNotFound):
		http.Error(w, "A selected service is no longer available. Reload the edit page and try again.", http.StatusConflict)
	case err != nil:
		http.Error(w, "Could not update the user.", http.StatusInternalServerError)
	default:
		http.Redirect(w, r, l.cookiePath+"admin/users", http.StatusSeeOther)
	}
}
