package oidcserver

import (
	"context"
	_ "embed"
	"net/http"
	"strings"
)

//go:embed login.css
var loginCSS string

//go:embed login.js
var loginJS string

func serveLoginCSS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write([]byte(loginCSS))
}

func serveLoginJS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	_, _ = w.Write([]byte(loginJS))
}

type loginForm struct {
	Path, ID, Next, Username, Message string
	InviteToken, InvitePath           string
	InviteComplete                    bool
	TOTP                              *totpForm
}

func (f loginForm) title() string {
	switch {
	case f.TOTP != nil && f.TOTP.Secret != "":
		return "Set up your authenticator"
	case f.TOTP != nil:
		return "Verify your sign-in"
	case f.InviteToken != "" || f.InviteComplete:
		return "Create an account"
	default:
		return "Sign in"
	}
}

func (f loginForm) action() string {
	if f.InviteToken != "" {
		return f.InvitePath
	}
	return f.Path
}

func (f loginForm) passwordAutocomplete() string {
	if f.InviteToken != "" {
		return "new-password"
	}
	return "current-password"
}

func (l *loginServer) renderLogin(w http.ResponseWriter, form loginForm, status int) {
	form.Path = l.loginPath
	form.InvitePath = l.cookiePath + "invite"
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	csp := w.Header().Get("Content-Security-Policy") + "; style-src 'self'"
	if form.TOTP == nil && !form.InviteComplete {
		csp += "; script-src 'self'"
	} else if form.TOTP != nil && form.TOTP.QR != "" {
		csp = strings.Replace(csp, "img-src 'self'", "img-src 'self' data:", 1)
	}
	w.Header().Set("Content-Security-Policy", csp)
	w.WriteHeader(status)
	_ = loginPage(form).Render(context.Background(), w)
}
