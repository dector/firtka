// Package client signs users in through Firtka without managing app sessions.
package client

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/dector/firtka/internal/ephemeral"
)

const (
	flowTTL         = 5 * time.Minute
	callbackTimeout = 5 * time.Second
)

// Config contains the service's Firtka registration and client options.
type Config struct {
	IssuerURL    string
	ClientID     string
	ClientSecret string
	RedirectURL  string // Exact registered callback URL.

	FetchProfile bool         // Fetch preferred_username from UserInfo.
	HTTPClient   *http.Client // Optional; nil uses http.DefaultClient.
}

// Identity represents a verified Firtka user. Use (Issuer, Subject) as the account key.
type Identity struct {
	Issuer   string
	Subject  string
	Username string // Optional display name. Not an account key.
}

type signIn struct{ nonce, verifier string }

// Client handles Firtka sign-in. Pending sign-ins are stored in memory, so Login
// and Complete must use the same Client instance, even across requests.
type Client struct {
	provider     *oidc.Provider
	verifier     *oidc.IDTokenVerifier
	oauth        oauth2.Config
	httpClient   *http.Client
	fetchProfile bool
	cookieName   string
	secureCookie bool
	flows        ephemeral.Store[signIn]
}

// New discovers the issuer and prepares a client for the service registration.
func New(ctx context.Context, cfg Config) (*Client, error) {
	if cfg.ClientID == "" || cfg.ClientSecret == "" {
		return nil, errors.New("Firtka client ID and secret are required")
	}
	issuer, err := endpointURL(cfg.IssuerURL)
	if err != nil || issuer.ForceQuery || issuer.RawQuery != "" {
		return nil, errors.New("Firtka issuer must be an HTTPS URL without a query (HTTP is allowed on loopback)")
	}
	redirect, err := endpointURL(cfg.RedirectURL)
	if err != nil {
		return nil, errors.New("Firtka redirect must be an HTTPS URL (HTTP is allowed on loopback)")
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	ctx = oidc.ClientContext(ctx, httpClient)
	provider, err := oidc.NewProvider(ctx, cfg.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("discover Firtka: %w", err)
	}
	endpoint := provider.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	scopes := []string{oidc.ScopeOpenID}
	if cfg.FetchProfile {
		scopes = append(scopes, "profile")
	}

	// Separate registrations on the same host have independent sign-in cookies.
	cookieID := sha256.Sum256([]byte(cfg.IssuerURL + "\x00" + cfg.ClientID + "\x00" + cfg.RedirectURL))
	return &Client{
		provider: provider,
		verifier: provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
		oauth: oauth2.Config{
			ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, RedirectURL: cfg.RedirectURL,
			Endpoint: endpoint, Scopes: scopes,
		},
		httpClient:   httpClient,
		fetchProfile: cfg.FetchProfile,
		cookieName:   fmt.Sprintf("firtka_login_%x", cookieID[:12]),
		secureCookie: redirect.Scheme == "https",
	}, nil
}

func endpointURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err == nil && u.Hostname() != "" && u.User == nil && !strings.Contains(raw, "#") {
		host := u.Hostname()
		if u.Scheme == "https" || (u.Scheme == "http" && (strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback())) {
			return u, nil
		}
	}
	return nil, errors.New("invalid endpoint URL")
}

// Login starts sign-in and redirects the browser to Firtka.
func (c *Client) Login(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	c.flows.Take(ephemeral.Cookie(r, c.cookieName))
	state, nonce, verifier := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
	c.flows.Put(state, signIn{nonce, verifier}, flowTTL)
	ephemeral.SetCookie(w, c.cookieName, state, "/", flowTTL, c.secureCookie)
	target := c.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// Complete verifies the callback and clears the matching temporary login cookie.
// It does not create an app session, redirect, or write an error response.
func (c *Client) Complete(w http.ResponseWriter, r *http.Request) (Identity, error) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	query := r.URL.Query()
	state := query.Get("state")
	if state == "" || subtle.ConstantTimeCompare([]byte(state), []byte(ephemeral.Cookie(r, c.cookieName))) != 1 {
		return Identity{}, errors.New("invalid Firtka login state")
	}
	flow, ok := c.flows.Take(state)
	ephemeral.SetCookie(w, c.cookieName, "", "/", 0, c.secureCookie)
	if !ok || query.Get("error") != "" || query.Get("code") == "" {
		return Identity{}, errors.New("Firtka sign-in failed or expired")
	}

	ctx, cancel := context.WithTimeout(r.Context(), callbackTimeout)
	defer cancel()
	ctx = oidc.ClientContext(ctx, c.httpClient)
	token, err := c.oauth.Exchange(ctx, query.Get("code"), oauth2.VerifierOption(flow.verifier))
	if err != nil {
		return Identity{}, errors.New("Firtka code exchange failed")
	}
	rawIDToken, _ := token.Extra("id_token").(string)
	idToken, err := c.verifier.Verify(ctx, rawIDToken)
	if err != nil || idToken.Subject == "" || idToken.Nonce != flow.nonce ||
		(idToken.AccessTokenHash != "" && idToken.VerifyAccessToken(token.AccessToken) != nil) {
		return Identity{}, errors.New("Firtka identity could not be verified")
	}
	id := Identity{Issuer: idToken.Issuer, Subject: idToken.Subject}
	if !c.fetchProfile {
		return id, nil
	}
	info, err := c.provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
	var profile struct {
		Username string `json:"preferred_username"`
	}
	if err != nil || info.Subject != id.Subject || info.Claims(&profile) != nil {
		return Identity{}, errors.New("Firtka profile could not be verified")
	}
	id.Username = profile.Username
	return id, nil
}
