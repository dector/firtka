package oidcserver

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"errors"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"firtka/internal/ephemeral"
	"firtka/internal/users"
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

const faviconLink = `<link rel="icon" type="image/svg+xml" href="./favicon.svg">`
const brandIcon = `<img src="./favicon.svg" width="20" height="20" alt="">`

type browserKey struct{}

type loginServer struct {
	issuer     string
	loginPath  string
	cookiePath string
	secure     bool
	provider   *op.Provider
	store      *storage
	users      UserStore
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
	s := &storage{services: services, issuerHost: public.Host, loginPath: loginPath, key: key, kid: rand.Text()}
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
	mux.HandleFunc("GET /not-found.css", serveNotFoundCSS)
	mux.HandleFunc("GET /favicon.svg", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		_, _ = w.Write([]byte(faviconSVG))
	})
	mux.HandleFunc("GET /users", login.adminOnly(login.listUsers))
	mux.HandleFunc("GET /services", login.adminOnly(login.listServices))
	mux.HandleFunc("GET /management.css", serveManagementCSS)
	mux.HandleFunc("GET /login", login.show)
	mux.HandleFunc("POST /login", login.submit)
	mux.HandleFunc("GET /login.css", serveLoginCSS)
	mux.HandleFunc("GET "+provider.AuthorizationEndpoint().Relative(), login.authorize)
	mux.Handle("POST "+provider.TokenEndpoint().Relative(), provider)
	mux.Handle("GET "+provider.KeysEndpoint().Relative(), provider)
	mux.Handle("GET "+oidc.DiscoveryEndpoint, provider)
	mux.Handle("GET "+provider.UserinfoEndpoint().Relative(), provider)
	mux.Handle("POST "+provider.UserinfoEndpoint().Relative(), provider)
	var routes http.Handler = mux
	if prefix != "" {
		mounted := http.StripPrefix(prefix, mux)
		routes = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
				r.URL.Path != prefix && !strings.HasPrefix(r.URL.Path, login.cookiePath) {
				login.notFound(w, r)
				return
			}
			mounted.ServeHTTP(w, r)
		})
	}
	protected := http.NewCrossOriginProtection().Handler(http.MaxBytesHandler(routes, 16<<10))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Host, public.Host) {
			http.Error(w, "Unexpected host", http.StatusBadRequest)
			return
		}
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", pageCSP)
		w.Header().Set("Cache-Control", "no-store")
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

func (l *loginServer) request(r *http.Request, id string) (authRequest, bool) {
	req, ok := l.store.pending.Get(id)
	return req, ok && req.browser == ephemeral.Cookie(r, browserCookie)
}

// Allow the login form to redirect only to this request's registered callback origin.
func allowLoginCallback(w http.ResponseWriter, req authRequest) {
	callback, err := url.Parse(req.GetRedirectURI())
	if err == nil {
		w.Header().Set("Content-Security-Policy", pageCSP+" "+callback.Scheme+"://"+callback.Host)
	}
}

func (l *loginServer) show(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		l.notFound(w, r)
		return
	}
	req, ok := l.request(r, id)
	if !ok {
		http.Error(w, "Sign-in request expired or unknown. Start again from the service.", http.StatusBadRequest)
		return
	}
	if !slices.Contains(req.Prompt, oidc.PromptLogin) && !slices.Contains(req.Prompt, oidc.PromptSelectAccount) {
		now := time.Now()
		existing, found, err := l.users.FindSession(r.Context(), l.issuer, ephemeral.Cookie(r, sessionCookie), now)
		if err != nil {
			http.Error(w, "Could not check the sign-in session.", http.StatusInternalServerError)
			return
		}
		if found && (req.MaxAge == nil || now.Sub(existing.AuthTime) < time.Duration(*req.MaxAge)*time.Second) {
			l.finish(w, r, req.id, existing, false)
			return
		}
	}
	if slices.Contains(req.Prompt, oidc.PromptNone) {
		l.store.pending.Take(req.id)
		ctx := op.ContextWithIssuer(r.Context(), l.issuer)
		op.AuthRequestError(w, r.WithContext(ctx), req, oidc.ErrLoginRequired(), l.provider)
		return
	}
	allowLoginCallback(w, req)
	l.renderLogin(w, req.id, req.LoginHint, "", http.StatusOK)
}

func (l *loginServer) submit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid login form", http.StatusBadRequest)
		return
	}
	req, ok := l.request(r, r.PostForm.Get("id"))
	if !ok {
		http.Error(w, "Sign-in request expired or unknown. Start again from the service.", http.StatusBadRequest)
		return
	}
	allowLoginCallback(w, req)
	username := strings.TrimSpace(r.PostForm.Get("username"))
	password := r.PostForm.Get("password")
	if username == "" || password == "" {
		l.renderLogin(w, req.id, username, "Enter a username and password.", http.StatusBadRequest)
		return
	}
	uid, err := l.users.VerifyPassword(r.Context(), username, []byte(password))
	if err != nil {
		http.Error(w, "Could not verify credentials.", http.StatusInternalServerError)
		return
	}
	if uid == "" {
		l.renderLogin(w, req.id, username, "Invalid username or password.", http.StatusUnauthorized)
		return
	}
	l.finish(w, r, req.id, users.Session{UserUID: uid, Username: username, AuthTime: time.Now().Truncate(time.Second)}, true)
}

func (l *loginServer) finish(w http.ResponseWriter, r *http.Request, id string, signedIn users.Session, newSession bool) {
	req, ok := l.store.pending.Take(id)
	if !ok {
		http.Error(w, "Sign-in request expired. Start again from the service.", http.StatusBadRequest)
		return
	}
	oldToken := ephemeral.Cookie(r, sessionCookie)
	if newSession {
		token := rand.Text()
		if err := l.users.StartSession(r.Context(), l.issuer, signedIn.UserUID, oldToken, token, signedIn.AuthTime); err != nil {
			http.Error(w, "Could not start the sign-in session.", http.StatusInternalServerError)
			return
		}
		ephemeral.SetCookie(w, sessionCookie, token, l.cookiePath, users.SessionLifetime, l.secure)
	} else if now := time.Now(); signedIn.Current && !signedIn.ExpiresAt.After(now.Add(users.RenewalWindow)) {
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
	req.user = identity{base64.RawURLEncoding.EncodeToString(sum[:]), signedIn.Username}
	req.authTime = signedIn.AuthTime
	l.store.approved.Put(req.id, req, codeTTL)
	ctx := op.ContextWithIssuer(r.Context(), l.issuer)
	op.AuthResponse(req, l.provider, w, r.WithContext(ctx))
}

//go:embed login.css
var loginCSS string

func serveLoginCSS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write([]byte(loginCSS))
}

var loginPage = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <title>Sign in to Firtka</title>
  ` + faviconLink + `
  <link rel="stylesheet" href="./login.css">
</head>
<body>
<main>
  <header class="brand">
    ` + brandIcon + `
    Firtka <span class="protocol">OIDC</span>
  </header>
  <section class="card" aria-labelledby="login-heading">
    <div>
      <h1 id="login-heading">Sign in</h1>
      <p class="description">Enter your Firtka username and password.</p>
    </div>
    <form method="post" action="{{.Path}}">
      <input type="hidden" name="id" value="{{.ID}}">
      <div class="field">
        <label for="username">Username</label>
        <input id="username" name="username" value="{{.Username}}" autocomplete="username" required>
      </div>
      <div class="field">
        <label for="password">Password</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required>
      </div>
      {{if .Message}}<p class="notice" role="alert">{{.Message}}</p>{{end}}
      <button type="submit">Sign in</button>
    </form>
  </section>
  <footer>OIDC / RFC 6749</footer>
</main>
</body>
</html>`))

func (l *loginServer) renderLogin(w http.ResponseWriter, id, username, message string, status int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", w.Header().Get("Content-Security-Policy")+"; style-src 'self'")
	w.WriteHeader(status)
	_ = loginPage.Execute(w, struct{ Path, ID, Username, Message string }{l.loginPath, id, username, message})
}
