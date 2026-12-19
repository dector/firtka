package oidcserver

import (
	_ "embed"
	"html/template"
	"net/http"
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
}

func (l *loginServer) renderLogin(w http.ResponseWriter, form loginForm, status int) {
	form.Path = l.loginPath
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", w.Header().Get("Content-Security-Policy")+"; style-src 'self'; script-src 'self'")
	w.WriteHeader(status)
	_ = loginPage.Execute(w, form)
}
