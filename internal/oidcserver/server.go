package oidcserver

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/dector/firtka/internal/ephemeral"
	"github.com/dector/firtka/internal/users"
)

const (
	browserCookie = "firtka_browser"
	sessionCookie = "firtka_session"
	browserTTL    = 8 * time.Hour
	pageCSP       = "default-src 'none'; img-src 'self'; frame-ancestors 'none'; form-action 'self'"
	styledPageCSP = pageCSP + "; style-src 'self'"
)

//go:embed favicon.svg
var faviconSVG string

type browserKey struct{}

type loginServer struct {
	issuer           string
	loginPath        string
	cookiePath       string
	secure           bool
	provider         *op.Provider
	store            *storage
	users            UserStore
	adminLogins      ephemeral.Store[adminLogin]
	inviteLogins     ephemeral.Store[inviteLogin]
	passwordThrottle passwordThrottle
}

func New(issuer string, services ServiceStore, users UserStore) (http.Handler, error) {
	public, err := url.Parse(issuer)
	if err != nil || !isDemoURL(public) {
		return nil, errors.New("issuer must be a loopback URL or an HTTPS .ts.net URL")
	}
	prefix := strings.TrimSuffix(public.Path, "/")
	loginPath := prefix + "/login"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	s := &storage{services: services, users: users, loginPath: loginPath, key: key, kid: rand.Text()}
	var cryptoKey [32]byte
	rand.Read(cryptoKey[:])
	cfg := &op.Config{
		CryptoKey: cryptoKey, CryptoKeyId: rand.Text(), CodeMethodS256: true,
		SupportedScopes: []string{oidc.ScopeOpenID, oidc.ScopeProfile},
		SupportedClaims: []string{"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "preferred_username"},
	}
	provider, err := op.NewProvider(cfg, s, op.StaticIssuer(issuer), op.WithAllowInsecure(), op.WithCORSOptions(nil))
	if err != nil {
		return nil, err
	}
	login := &loginServer{
		issuer: issuer, provider: provider, store: s, users: users, loginPath: loginPath,
		cookiePath: prefix + "/", secure: public.Scheme == "https",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", login.notFound)
	mux.HandleFunc("GET /admin", login.adminOnly(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, login.cookiePath+"admin/users", http.StatusSeeOther)
	}))
	mux.HandleFunc("GET /admin/users", login.adminOnly(login.listUsers))
	mux.HandleFunc("GET /admin/user", login.adminOnly(login.showUser))
	mux.HandleFunc("POST /admin/users", login.adminOnly(login.updateUser))
	mux.HandleFunc("GET /admin/history", login.adminOnly(login.listLoginHistory))
	mux.HandleFunc("GET /admin/services", login.adminOnly(login.listServices))
	mux.HandleFunc("GET /admin/service", login.adminOnly(login.showService))
	mux.HandleFunc("POST /admin/services", login.adminOnly(login.manageService))
	mux.HandleFunc("GET /admin/new-service", login.adminOnly(login.showNewService))
	mux.HandleFunc("POST /admin/new-service", login.adminOnly(login.createService))
	mux.HandleFunc("GET /admin/service-callbacks.js", login.adminOnly(serveServiceCallbacksJS))
	mux.HandleFunc("GET /admin/management.css", login.adminOnly(serveManagementCSS))
	mux.HandleFunc("GET /not-found.css", serveNotFoundCSS)
	mux.HandleFunc("GET /favicon.svg", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		_, _ = w.Write([]byte(faviconSVG))
	})
	mux.HandleFunc("GET /login", login.show)
	mux.HandleFunc("POST /login", login.submit)
	mux.HandleFunc("GET /me", login.me)
	mux.HandleFunc("POST /logout", login.logout)
	mux.HandleFunc("GET /invite", login.showInvite)
	mux.HandleFunc("POST /invite", login.submitInvite)
	mux.HandleFunc("GET /reset-password", showPasswordReset)
	mux.HandleFunc("POST /reset-password", login.submitPasswordReset)
	mux.HandleFunc("GET /reset-password.js", servePasswordResetJS)
	mux.HandleFunc("GET /login.css", serveLoginCSS)
	mux.HandleFunc("GET /login.js", serveLoginJS)
	mux.HandleFunc("GET "+provider.AuthorizationEndpoint().Relative(), login.authorize)
	mux.HandleFunc("POST "+provider.TokenEndpoint().Relative(), func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), tokenExchangeKey{}, new(tokenExchange))
		provider.ServeHTTP(w, r.WithContext(ctx))
	})
	mux.Handle("GET "+provider.KeysEndpoint().Relative(), provider)
	mux.Handle("GET "+oidc.DiscoveryEndpoint, provider)
	mux.Handle("GET "+provider.UserinfoEndpoint().Relative(), provider)
	mux.Handle("POST "+provider.UserinfoEndpoint().Relative(), provider)
	var routes http.Handler = mux
	if prefix != "" {
		mounted := http.StripPrefix(prefix, mux)
		routes = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				if r.URL.Path == prefix {
					http.Redirect(w, r, login.cookiePath, http.StatusPermanentRedirect)
					return
				}
				if !strings.HasPrefix(r.URL.Path, login.cookiePath) {
					login.notFound(w, r)
					return
				}
			}
			mounted.ServeHTTP(w, r)
		})
	}
	protected := http.NewCrossOriginProtection().Handler(http.MaxBytesHandler(routes, 16<<10))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		if !strings.EqualFold(r.Host, public.Host) {
			serveWrongOrigin(w)
			return
		}
		w.Header().Set("Content-Security-Policy", pageCSP)
		protected.ServeHTTP(w, r)
	}), nil
}

func isDemoURL(u *url.URL) bool {
	if u.User != nil || u.Fragment != "" {
		return false
	}
	if isLoopback(u.Hostname()) {
		return u.Scheme == "http" || u.Scheme == "https"
	}
	host, ok := strings.CutSuffix(strings.ToLower(u.Hostname()), ".ts.net")
	return u.Scheme == "https" && ok && host != ""
}

func isLoopback(host string) bool { return host == "localhost" || net.ParseIP(host).IsLoopback() }

func (l *loginServer) authorize(w http.ResponseWriter, r *http.Request) {
	browser := ephemeral.Cookie(r, browserCookie)
	if browser == "" {
		browser = rand.Text()
		ephemeral.SetCookie(w, browserCookie, browser, l.cookiePath, browserTTL, l.secure)
	}
	ctx := context.WithValue(r.Context(), browserKey{}, browser)
	l.provider.ServeHTTP(w, r.WithContext(ctx))
}

func (l *loginServer) request(r *http.Request, id string) (authRequest, client, bool) {
	req, ok := l.store.pending.Get(id)
	if !ok || req.browser != ephemeral.Cookie(r, browserCookie) {
		return req, client{}, false
	}
	registered, current := l.store.clientForRequest(r.Context(), req)
	return req, registered, current
}

// Allow the login form to redirect only to this request's registered callback origin.
func allowLoginCallback(w http.ResponseWriter, req authRequest) {
	callback, err := url.Parse(req.GetRedirectURI())
	if err == nil {
		w.Header().Set("Content-Security-Policy", pageCSP+" "+callback.Scheme+"://"+callback.Host)
	}
}

// Login redirects are restricted to known pages, not arbitrary URLs.
func loginNextPage(next string) string {
	switch next {
	case "users", "services", "history":
		return next
	}
	return "me"
}

func (l *loginServer) show(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if !query.Has("id") {
		if query.Has("invite-totp") {
			l.showInviteTOTP(w, r)
			return
		}
		if query.Has("totp") {
			l.showAdminTOTP(w, r)
			return
		}
		l.renderLogin(w, loginForm{Next: loginNextPage(query.Get("next"))}, http.StatusOK)
		return
	}
	req, _, ok := l.request(r, query.Get("id"))
	if !ok {
		http.Error(w, "Sign-in request expired or unknown. Start again from the service.", http.StatusBadRequest)
		return
	}
	form := loginForm{ID: req.id, Username: req.LoginHint}
	if !slices.Contains(req.Prompt, oidc.PromptLogin) && !slices.Contains(req.Prompt, oidc.PromptSelectAccount) {
		now := time.Now()
		existing, found, err := l.users.FindSession(r.Context(), l.issuer, ephemeral.Cookie(r, sessionCookie), now)
		if err != nil {
			http.Error(w, "Could not check the sign-in session.", http.StatusInternalServerError)
			return
		}
		if found && (req.MaxAge == nil || now.Sub(existing.AuthTime) < time.Duration(*req.MaxAge)*time.Second) {
			allowed, err := l.users.CanAccessService(r.Context(), existing.UserUID, req.ClientID)
			if err != nil {
				http.Error(w, "Could not check service access.", http.StatusInternalServerError)
				return
			}
			if allowed {
				l.finish(w, r, req.id, existing, nil)
				return
			}
			form.Message = "Your current account does not have access to this service. Sign in with a different account."
		}
	}
	if slices.Contains(req.Prompt, oidc.PromptNone) {
		l.store.pending.Take(req.id)
		ctx := op.ContextWithIssuer(r.Context(), l.issuer)
		op.AuthRequestError(w, r.WithContext(ctx), req, oidc.ErrLoginRequired(), l.provider)
		return
	}
	allowLoginCallback(w, req)
	l.renderLogin(w, form, http.StatusOK)
}

func (l *loginServer) submit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid login form", http.StatusBadRequest)
		return
	}
	if r.PostForm.Has("invite-totp") {
		l.submitInviteTOTP(w, r)
		return
	}
	if !r.PostForm.Has("id") && r.PostForm.Has("totp") {
		l.submitAdminTOTP(w, r)
		return
	}
	form := loginForm{Username: strings.TrimSpace(r.PostForm.Get("username"))}
	var target client
	if r.PostForm.Has("id") {
		req, registered, ok := l.request(r, r.PostForm.Get("id"))
		if !ok {
			http.Error(w, "Sign-in request expired or unknown. Start again from the service.", http.StatusBadRequest)
			return
		}
		target = registered
		form.ID = req.id
		allowLoginCallback(w, req)
	} else {
		form.Next = loginNextPage(r.PostForm.Get("next"))
		if form.Next == "me" {
			target.name = accountLoginName
		}
	}
	password := r.PostForm.Get("password")
	if form.Username == "" || password == "" {
		form.Message = "Enter a username and password."
		l.renderLogin(w, form, http.StatusBadRequest)
		return
	}
	uid, retryAfter, err := l.verifyPassword(r.Context(), form.Username, []byte(password))
	if retryAfter > 0 {
		seconds := (retryAfter + time.Second - 1) / time.Second
		w.Header().Set("Retry-After", strconv.Itoa(int(seconds)))
		form.Message = "Too many sign-in attempts. Try again shortly."
		l.renderLogin(w, form, http.StatusTooManyRequests)
		return
	}
	if err != nil {
		http.Error(w, "Could not verify credentials.", http.StatusInternalServerError)
		return
	}
	if uid == "" {
		l.recordLogin(r.Context(), form.Username, target, false)
		form.Message = "Invalid username or password."
		l.renderLogin(w, form, http.StatusUnauthorized)
		return
	}
	accountPage := form.Next == "me"
	if form.ID == "" {
		if !accountPage {
			l.beginAdminTOTP(w, r, uid, form.Username, form.Next)
			return
		}
		admin, err := l.users.IsAdmin(r.Context(), uid)
		if err != nil {
			http.Error(w, "Could not check permissions.", http.StatusInternalServerError)
			return
		}
		if admin {
			l.beginAdminTOTP(w, r, uid, form.Username, form.Next)
			return
		}
	} else if !l.requireServiceAccess(w, r, uid, form.Username, target) {
		return
	}
	state, err := l.users.InviteTOTP(r.Context(), uid)
	if err != nil {
		http.Error(w, "Could not check authenticator setup.", http.StatusInternalServerError)
		return
	}
	if state.Invited {
		l.beginInviteTOTP(w, r, inviteLogin{
			uid: uid, username: form.Username, requestID: form.ID, accountPage: accountPage,
		}, state)
		return
	}
	signedIn := users.Session{UserUID: uid, Username: form.Username, AuthTime: time.Now().Truncate(time.Second)}
	if accountPage {
		if l.startSession(w, r, signedIn) {
			l.finishAccountLogin(w, r, signedIn.Username)
		}
		return
	}
	l.finish(w, r, form.ID, signedIn, func() bool { return l.startSession(w, r, signedIn) })
}

func (l *loginServer) requireServiceAccess(w http.ResponseWriter, r *http.Request, uid, username string, target client) bool {
	allowed, err := l.users.CanAccessService(r.Context(), uid, target.id)
	if err != nil {
		http.Error(w, "Could not check service access.", http.StatusInternalServerError)
		return false
	}
	if !allowed {
		l.recordLogin(r.Context(), username, target, false)
		http.Error(w, "This account does not have access to this service.", http.StatusForbidden)
		return false
	}
	return true
}

func (l *loginServer) startSession(w http.ResponseWriter, r *http.Request, signedIn users.Session) bool {
	token := rand.Text()
	oldToken := ephemeral.Cookie(r, sessionCookie)
	if err := l.users.StartSession(r.Context(), l.issuer, signedIn.UserUID, oldToken, token, signedIn.AuthTime); err != nil {
		http.Error(w, "Could not start the sign-in session.", http.StatusInternalServerError)
		return false
	}
	ephemeral.SetCookie(w, sessionCookie, token, l.cookiePath, users.SessionLifetime, l.secure)
	return true
}

func (l *loginServer) finish(w http.ResponseWriter, r *http.Request, id string, signedIn users.Session, newSession func() bool) {
	req, ok := l.store.pending.Take(id)
	if !ok {
		http.Error(w, "Sign-in request expired. Start again from the service.", http.StatusBadRequest)
		return
	}
	target, current := l.store.clientForRequest(r.Context(), req)
	if !current {
		http.Error(w, "This sign-in is no longer available. Start again from the service.", http.StatusBadRequest)
		return
	}
	if !l.requireServiceAccess(w, r, signedIn.UserUID, signedIn.Username, target) {
		return
	}
	if newSession != nil {
		if !newSession() {
			return
		}
		l.recordLogin(r.Context(), signedIn.Username, target, true)
	} else if now := time.Now(); signedIn.Current && !signedIn.ExpiresAt.After(now.Add(users.RenewalWindow)) {
		oldToken := ephemeral.Cookie(r, sessionCookie)
		token := rand.Text()
		rotated, err := l.users.RotateSession(r.Context(), l.issuer, oldToken, token, now)
		if err != nil {
			http.Error(w, "Could not renew the sign-in session.", http.StatusInternalServerError)
			return
		}
		if rotated {
			ephemeral.SetCookie(w, sessionCookie, token, l.cookiePath, users.SessionLifetime, l.secure)
		}
	}
	// Keep the same subject for each username across upgrades and sign-ins.
	sum := sha256.Sum256([]byte(signedIn.Username))
	req.user = identity{uid: signedIn.UserUID, subject: base64.RawURLEncoding.EncodeToString(sum[:]), username: signedIn.Username}
	req.authTime = signedIn.AuthTime
	l.store.approved.Put(req.id, req, codeTTL)
	ctx := op.ContextWithIssuer(r.Context(), l.issuer)
	op.AuthResponse(req, l.provider, w, r.WithContext(ctx))
}
