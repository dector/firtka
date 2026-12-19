package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"firtka/internal/app"
	"firtka/internal/ephemeral"
	"firtka/internal/webui"
)

const (
	flowCookie    = "basic_login"
	sessionCookie = "basic_session"
	flowTTL       = 5 * time.Minute
	sessionTTL    = time.Hour
)

type signIn struct{ nonce, verifier string }
type serviceUser struct{ Issuer, Subject, Username string }

type service struct {
	origin      *url.URL
	backchannel *http.Client
	provider    *oidc.Provider
	verifier    *oidc.IDTokenVerifier
	oauth       oauth2.Config
	flows       ephemeral.Store[signIn]
	sessions    ephemeral.Store[serviceUser]
}

func newService(ctx context.Context, provider *oidc.Provider, origin *url.URL, backchannel *http.Client) *service {
	const clientID, clientSecret = "basic", "basic-demo-only"
	endpoint := provider.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	return &service{
		origin:      origin,
		backchannel: backchannel,
		provider:    provider,
		verifier:    provider.VerifierContext(ctx, &oidc.Config{ClientID: clientID}),
		oauth: oauth2.Config{
			ClientID: clientID, ClientSecret: clientSecret, RedirectURL: origin.String() + "/callback",
			Endpoint: endpoint, Scopes: []string{oidc.ScopeOpenID, "profile"},
		},
	}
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
	mux.HandleFunc("GET /login", s.login)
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

func (s *service) login(w http.ResponseWriter, r *http.Request) {
	s.flows.Take(ephemeral.Cookie(r, flowCookie))
	state, nonce, verifier := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
	s.flows.Put(state, signIn{nonce, verifier}, flowTTL)
	ephemeral.SetCookie(w, flowCookie, state, "/", flowTTL, s.origin.Scheme == "https")
	target := s.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (s *service) callback(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	state := query.Get("state")
	if state == "" || subtle.ConstantTimeCompare([]byte(state), []byte(ephemeral.Cookie(r, flowCookie))) != 1 {
		http.Error(w, "Invalid login state. Start again from /me.", http.StatusBadRequest)
		return
	}
	flow, ok := s.flows.Take(state)
	ephemeral.SetCookie(w, flowCookie, "", "/", 0, s.origin.Scheme == "https")
	if !ok || query.Get("error") != "" || query.Get("code") == "" {
		http.Error(w, "Sign-in failed or expired. Start again from /me.", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if s.backchannel != nil {
		ctx = oidc.ClientContext(ctx, s.backchannel)
	}
	token, err := s.oauth.Exchange(ctx, query.Get("code"), oauth2.VerifierOption(flow.verifier))
	if err != nil {
		log.Print("Firtka code exchange failed")
		http.Error(w, "Could not complete Firtka sign-in. Start again from /me.", http.StatusBadGateway)
		return
	}
	rawIDToken, _ := token.Extra("id_token").(string)
	idToken, err := s.verifier.Verify(ctx, rawIDToken)
	if err != nil || idToken.Subject == "" || idToken.Nonce != flow.nonce ||
		(idToken.AccessTokenHash != "" && idToken.VerifyAccessToken(token.AccessToken) != nil) {
		http.Error(w, "Firtka identity could not be verified.", http.StatusBadGateway)
		return
	}
	user := serviceUser{Issuer: idToken.Issuer, Subject: idToken.Subject}
	info, err := s.provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
	var profile struct {
		Username string `json:"preferred_username"`
	}
	if err != nil || info.Subject != idToken.Subject || info.Claims(&profile) != nil {
		http.Error(w, "Firtka profile could not be verified.", http.StatusBadGateway)
		return
	}
	user.Username = profile.Username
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
