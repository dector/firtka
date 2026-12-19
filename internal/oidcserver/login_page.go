package oidcserver

import (
	_ "embed"
	"html/template"
	"net/http"
	"strings"
)

//go:embed login.html
var loginHTML string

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

var loginPage = template.Must(template.New("login").Parse(loginHTML))

type loginForm struct {
	Path, ID, Next, Username, Message string
	InviteToken, InvitePath           string
	InviteComplete                    bool
	TOTP                              *totpForm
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
	_ = loginPage.Execute(w, form)
}
