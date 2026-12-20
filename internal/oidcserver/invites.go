package oidcserver

import (
	"crypto/rand"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/dector/firtka/internal/ephemeral"
	"github.com/dector/firtka/internal/users"
)

const (
	inviteLoginCookie = "firtka_invite_login"
	inviteLoginTTL    = 5 * time.Minute
)

type inviteLogin struct {
	uid, username, requestID string
	accountPage              bool
	generation               int64
	reenrollRequired         bool
	setupKey                 *otp.Key
	expires                  time.Time
}

func (l *loginServer) showInvite(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	available, err := l.users.InviteAvailable(r.Context(), token)
	if err != nil {
		http.Error(w, "Could not check the invite.", http.StatusInternalServerError)
		return
	}
	if !available {
		http.Error(w, "This invite is invalid, expired, or already used.", http.StatusGone)
		return
	}
	l.renderLogin(w, loginForm{InviteToken: token}, http.StatusOK)
}

func (l *loginServer) submitInvite(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid invite form.", http.StatusBadRequest)
		return
	}
	form := loginForm{InviteToken: r.PostForm.Get("token"), Username: strings.TrimSpace(r.PostForm.Get("username"))}
	uid, err := l.users.RedeemInvite(r.Context(), form.InviteToken, form.Username, []byte(r.PostForm.Get("password")))
	switch {
	case err == nil:
		l.beginInviteTOTP(w, r, inviteLogin{uid: uid, username: form.Username}, users.InviteTOTPState{})
	case errors.Is(err, users.ErrInviteUnavailable):
		http.Error(w, "This invite is invalid, expired, or already used.", http.StatusGone)
	case errors.Is(err, users.ErrUsernameEmpty), errors.Is(err, users.ErrPasswordLength), errors.Is(err, users.ErrUsernameTaken):
		form.Message = err.Error() + "."
		l.renderLogin(w, form, http.StatusBadRequest)
	default:
		http.Error(w, "Could not create the account.", http.StatusInternalServerError)
	}
}

func (l *loginServer) beginInviteTOTP(w http.ResponseWriter, r *http.Request, login inviteLogin, state users.InviteTOTPState) {
	login.generation = state.Generation
	login.reenrollRequired = state.ReenrollRequired
	if !state.Enrolled {
		key, err := totp.Generate(totp.GenerateOpts{Issuer: "Firtka", AccountName: login.username, Period: users.TOTPPeriod})
		if err != nil {
			http.Error(w, "Could not generate an authenticator key. Sign in from your service to try again.", http.StatusInternalServerError)
			return
		}
		login.setupKey = key
	}
	l.inviteLogins.Take(ephemeral.Cookie(r, inviteLoginCookie))
	token := rand.Text()
	login.expires = time.Now().Add(inviteLoginTTL)
	l.inviteLogins.Put(token, login, inviteLoginTTL)
	ephemeral.SetCookie(w, inviteLoginCookie, token, l.loginPath, inviteLoginTTL, l.secure)
	http.Redirect(w, r, l.loginPath+"?invite-totp=1", http.StatusSeeOther)
}

func (l *loginServer) showInviteTOTP(w http.ResponseWriter, r *http.Request) {
	login, ok := l.inviteLogins.Get(ephemeral.Cookie(r, inviteLoginCookie))
	if !ok {
		expiredInviteLogin(w)
		return
	}
	if login.requestID != "" {
		if _, _, ok := l.request(r, login.requestID); !ok {
			expiredInviteLogin(w)
			return
		}
	}
	l.renderInviteTOTP(w, login, "", http.StatusOK)
}

func (l *loginServer) submitInviteTOTP(w http.ResponseWriter, r *http.Request) {
	token := ephemeral.Cookie(r, inviteLoginCookie)
	login, ok := l.inviteLogins.Take(token)
	if !ok {
		expiredInviteLogin(w)
		return
	}
	input := users.InviteTOTPLogin{
		UserUID: login.uid, Issuer: l.issuer, Generation: login.generation,
		Code: r.PostForm.Get("totp"), Skip: r.PostForm.Get("skip") == "1",
	}
	if login.setupKey != nil {
		input.SetupSecret = login.setupKey.Secret()
	}
	var target client
	if login.requestID != "" {
		req, registered, ok := l.request(r, login.requestID)
		if !ok {
			expiredInviteLogin(w)
			return
		}
		target = registered
		if !l.requireServiceAccess(w, r, login.uid, login.username, target) {
			return
		}
		allowLoginCallback(w, req)
	} else if login.accountPage {
		target.name = accountLoginName
	}
	if login.requestID != "" || login.accountPage {
		input.OldSessionToken = ephemeral.Cookie(r, sessionCookie)
		input.NewSessionToken = rand.Text()
	}
	now := time.Now()
	err := l.users.CompleteInviteTOTP(r.Context(), input, now)
	switch {
	case err == nil:
		ephemeral.SetCookie(w, inviteLoginCookie, "", l.loginPath, 0, l.secure)
		if login.accountPage {
			ephemeral.SetCookie(w, sessionCookie, input.NewSessionToken, l.cookiePath, users.SessionLifetime, l.secure)
			l.finishAccountLogin(w, r, login.username)
			return
		}
		if login.requestID == "" {
			l.renderLogin(w, loginForm{InviteComplete: true}, http.StatusOK)
			return
		}
		signedIn := users.Session{UserUID: login.uid, Username: login.username, AuthTime: now.Truncate(time.Second)}
		l.finish(w, r, login.requestID, signedIn, func() bool {
			ephemeral.SetCookie(w, sessionCookie, input.NewSessionToken, l.cookiePath, users.SessionLifetime, l.secure)
			return true
		})
	case errors.Is(err, users.ErrTOTPInvalid), errors.Is(err, users.ErrTOTPRateLimited):
		if login.requestID != "" || login.accountPage {
			l.recordLogin(r.Context(), login.username, target, false)
		}
		remaining := time.Until(login.expires)
		if remaining <= 0 {
			expiredInviteLogin(w)
			return
		}
		l.inviteLogins.Put(token, login, remaining)
		if errors.Is(err, users.ErrTOTPRateLimited) {
			l.renderInviteTOTP(w, login, "Too many attempts. Wait a few minutes before trying again.", http.StatusTooManyRequests)
			return
		}
		l.renderInviteTOTP(w, login, totpInvalidMessage, http.StatusUnauthorized)
	case errors.Is(err, users.ErrTOTPStale):
		ephemeral.SetCookie(w, inviteLoginCookie, "", l.loginPath, 0, l.secure)
		if login.requestID != "" {
			http.Redirect(w, r, l.loginPath+"?id="+url.QueryEscape(login.requestID), http.StatusSeeOther)
			return
		}
		if login.accountPage {
			http.Redirect(w, r, l.loginPath+"?next=me", http.StatusSeeOther)
			return
		}
		expiredInviteLogin(w)
	default:
		http.Error(w, "Could not complete the authenticator step.", http.StatusInternalServerError)
	}
}

func (l *loginServer) renderInviteTOTP(w http.ResponseWriter, login inviteLogin, message string, status int) {
	form := newTOTPForm(login.setupKey)
	form.Invite = true
	form.CanSkip = login.setupKey != nil && !login.reenrollRequired
	form.Onboarding = login.requestID == "" && !login.accountPage
	l.renderLogin(w, loginForm{Username: login.username, TOTP: form, Message: message}, status)
}

func expiredInviteLogin(w http.ResponseWriter) {
	http.Error(w, "This authenticator step expired or is no longer valid. Sign in from your service to continue.", http.StatusUnauthorized)
}
