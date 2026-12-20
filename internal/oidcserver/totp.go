package oidcserver

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"image/png"
	"net/http"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/a-h/templ"
	"github.com/dector/firtka/internal/ephemeral"
	"github.com/dector/firtka/internal/users"
)

const (
	adminLoginCookie   = "firtka_admin_login"
	adminLoginTTL      = 5 * time.Minute
	totpInvalidMessage = "That code wasn’t accepted. Check your authenticator app and try a fresh code."
)

type adminLogin struct {
	uid, username, next string
	generation          int64
	setupKey            *otp.Key
	expires             time.Time
}

type totpForm struct {
	Secret     string
	QR         templ.SafeURL
	Invite     bool
	CanSkip    bool
	Onboarding bool
}

func (l *loginServer) beginAdminTOTP(w http.ResponseWriter, r *http.Request, uid, username, next string) {
	state, err := l.users.AdminTOTP(r.Context(), uid)
	if errors.Is(err, users.ErrTOTPStale) {
		l.notFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "Could not check authenticator setup.", http.StatusInternalServerError)
		return
	}
	login := adminLogin{uid: uid, username: username, next: next, generation: state.Generation}
	if !state.Enrolled {
		login.setupKey, err = totp.Generate(totp.GenerateOpts{Issuer: "Firtka", AccountName: username, Period: users.TOTPPeriod})
		if err != nil {
			http.Error(w, "Could not generate an authenticator key.", http.StatusInternalServerError)
			return
		}
	}
	l.adminLogins.Take(ephemeral.Cookie(r, adminLoginCookie))
	token := rand.Text()
	login.expires = time.Now().Add(adminLoginTTL)
	l.adminLogins.Put(token, login, adminLoginTTL)
	ephemeral.SetCookie(w, adminLoginCookie, token, l.loginPath, adminLoginTTL, l.secure)
	http.Redirect(w, r, l.loginPath+"?totp=1", http.StatusSeeOther)
}

func (l *loginServer) showAdminTOTP(w http.ResponseWriter, r *http.Request) {
	login, ok := l.adminLogins.Get(ephemeral.Cookie(r, adminLoginCookie))
	if !ok {
		l.expiredAdminLogin(w, login.next)
		return
	}
	l.renderAdminTOTP(w, login, "", http.StatusOK)
}

func (l *loginServer) submitAdminTOTP(w http.ResponseWriter, r *http.Request) {
	token := ephemeral.Cookie(r, adminLoginCookie)
	login, ok := l.adminLogins.Take(token)
	if !ok {
		l.expiredAdminLogin(w, login.next)
		return
	}
	input := users.AdminTOTPLogin{
		UserUID: login.uid, Issuer: l.issuer, Generation: login.generation, Code: r.PostForm.Get("totp"),
		OldSessionToken: ephemeral.Cookie(r, sessionCookie), NewSessionToken: rand.Text(),
	}
	if login.setupKey != nil {
		input.SetupSecret = login.setupKey.Secret()
	}
	err := l.users.StartAdminSession(r.Context(), input, time.Now())
	switch {
	case err == nil:
		l.recordLogin(r.Context(), login.username, client{}, true)
		ephemeral.SetCookie(w, adminLoginCookie, "", l.loginPath, 0, l.secure)
		ephemeral.SetCookie(w, sessionCookie, input.NewSessionToken, l.cookiePath, users.SessionLifetime, l.secure)
		target := l.cookiePath + "admin/" + login.next
		if login.next == "me" {
			target = l.cookiePath + "me"
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
	case errors.Is(err, users.ErrTOTPInvalid), errors.Is(err, users.ErrTOTPRateLimited):
		l.recordLogin(r.Context(), login.username, client{}, false)
		remaining := time.Until(login.expires)
		if remaining <= 0 {
			l.expiredAdminLogin(w, login.next)
			return
		}
		l.adminLogins.Put(token, login, remaining)
		if errors.Is(err, users.ErrTOTPRateLimited) {
			l.renderAdminTOTP(w, login, "Too many attempts. Wait a few minutes before trying again.", http.StatusTooManyRequests)
			return
		}
		l.renderAdminTOTP(w, login, totpInvalidMessage, http.StatusUnauthorized)
	case errors.Is(err, users.ErrTOTPStale):
		ephemeral.SetCookie(w, adminLoginCookie, "", l.loginPath, 0, l.secure)
		l.expiredAdminLogin(w, login.next)
	default:
		http.Error(w, "Could not verify the authenticator code.", http.StatusInternalServerError)
	}
}

func (l *loginServer) expiredAdminLogin(w http.ResponseWriter, next string) {
	l.renderLogin(w, loginForm{Next: loginNextPage(next), Message: "This sign-in attempt expired or is no longer valid. Enter your password again."}, http.StatusUnauthorized)
}

func (l *loginServer) renderAdminTOTP(w http.ResponseWriter, login adminLogin, message string, status int) {
	l.renderLogin(w, loginForm{Username: login.username, TOTP: newTOTPForm(login.setupKey), Message: message}, status)
}

func newTOTPForm(key *otp.Key) *totpForm {
	form := &totpForm{}
	if key != nil {
		form.Secret = key.Secret()
		if image, err := key.Image(224, 224); err == nil {
			var buf bytes.Buffer
			if err := png.Encode(&buf, image); err == nil {
				form.QR = templ.SafeURL("data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()))
			}
		}
	}
	return form
}
