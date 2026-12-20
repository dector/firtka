package main

import (
	"crypto/rand"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dector/firtka/client"
	"github.com/dector/firtka/internal/app"
	"github.com/dector/firtka/internal/ephemeral"
	"github.com/dector/firtka/internal/webui"
)

const (
	sessionCookie = "basic_session"
	sessionTTL    = time.Hour
)

type service struct {
	origin   *url.URL
	firtka   *client.Client
	sessions ephemeral.Store[client.Identity]
}

func (s *service) handler(proxy http.Handler) http.Handler {
	mux := http.NewServeMux()
	if proxy != nil {
		mux.Handle(issuerPrefix+"/", proxy)
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/me", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /me", s.me)
	mux.HandleFunc("GET /login", s.firtka.Login)
	mux.HandleFunc("GET /callback", s.callback)
	mux.HandleFunc("POST /logout", s.logout)
	protected := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowed := strings.EqualFold(s.origin.Host, r.Host)
		if proxy == nil {
			allowed = allowed || allowedHost(r.Host)
		}
		if !allowed {
			http.Error(w, "Unexpected host. Open "+s.origin.String()+"/me", http.StatusBadRequest)
			return
		}
		if proxy != nil && strings.HasPrefix(r.URL.Path, issuerPrefix+"/") {
			mux.ServeHTTP(w, r) // The issuer enforces its own headers and CSRF protection.
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'")
		protected.ServeHTTP(w, r)
	})
}

func allowedHost(authority string) bool {
	if authority == strings.TrimPrefix(app.DemoServiceURL, "http://") {
		return true
	}
	host := authority
	if name, _, err := net.SplitHostPort(authority); err == nil {
		host = name
	}
	name, ok := strings.CutSuffix(strings.ToLower(host), ".ts.net")
	return ok && name != "" && !strings.Contains(host, ":")
}

func (s *service) callback(w http.ResponseWriter, r *http.Request) {
	user, err := s.firtka.Complete(w, r)
	if err != nil {
		log.Print(err)
		http.Error(w, "Could not complete Firtka sign-in. Start again from /me.", http.StatusBadRequest)
		return
	}
	s.sessions.Take(ephemeral.Cookie(r, sessionCookie))
	session := rand.Text()
	s.sessions.Put(session, user, sessionTTL)
	ephemeral.SetCookie(w, sessionCookie, session, "/", sessionTTL, s.origin.Scheme == "https")
	http.Redirect(w, r, "/me", http.StatusSeeOther)
}

func (s *service) me(w http.ResponseWriter, r *http.Request) {
	user, ok := s.sessions.Get(ephemeral.Cookie(r, sessionCookie))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		_ = mePage.Execute(w, nil)
		return
	}
	_ = mePage.Execute(w, user)
}

func (s *service) logout(w http.ResponseWriter, r *http.Request) {
	s.sessions.Take(ephemeral.Cookie(r, sessionCookie))
	ephemeral.SetCookie(w, sessionCookie, "", "/", 0, s.origin.Scheme == "https")
	http.Redirect(w, r, "/me", http.StatusSeeOther)
}

var mePage = template.Must(template.New("me").Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Basic service: /me</title>
  ` + webui.DarkHead + `
</head>
<body>
<main>
  <p class="eyebrow">Firtka · Sample service</p>
  <h1>Basic service: /me</h1>
  {{if .}}
  <p>Signed in as <strong>{{.Username}}</strong>.</p>
  <dl>
    <dt>Firtka issuer</dt><dd>{{.Issuer}}</dd>
    <dt>Firtka user ID</dt><dd>{{.Subject}}</dd>
  </dl>
  <form method="post" action="/logout"><button class="button" type="submit">Clear this service session</button></form>
  <p class="muted">Firtka stays signed in. Log in again to see single sign-on.</p>
  {{else}}
  <p class="muted">You are not signed in to this service.</p>
  <a class="button" href="/login">Log in with Firtka</a>
  {{end}}
</main>
</body>
</html>`))
