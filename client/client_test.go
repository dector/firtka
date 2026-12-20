package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"
)

func TestCompletePendingLogin(t *testing.T) {
	type attempt struct {
		cookieValue   string
		wantClear     bool
		wantExchanges int
	}
	tests := []struct {
		name     string
		ttl      time.Duration
		attempts []attempt
	}{
		{
			name: "requires matching browser state",
			ttl:  flowTTL,
			attempts: []attempt{
				{cookieValue: "other"},
				{cookieValue: "pending", wantClear: true, wantExchanges: 1},
			},
		},
		{
			name: "rejects expired state",
			ttl:  -time.Second,
			attempts: []attempt{
				{cookieValue: "pending", wantClear: true},
			},
		},
		{
			name: "consumes state even if exchange fails",
			ttl:  flowTTL,
			attempts: []attempt{
				{cookieValue: "pending", wantClear: true, wantExchanges: 1},
				{cookieValue: "pending", wantClear: true, wantExchanges: 1},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exchanges := 0
			c := &Client{
				cookieName: "firtka_login_test",
				oauth: oauth2.Config{Endpoint: oauth2.Endpoint{
					TokenURL:  "https://issuer.example/token",
					AuthStyle: oauth2.AuthStyleInHeader,
				}},
				httpClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					exchanges++
					return nil, errors.New("test token exchange failure")
				})},
			}
			c.flows.Put("pending", signIn{nonce: "nonce", verifier: "verifier"}, tt.ttl)

			for i, a := range tt.attempts {
				r := httptest.NewRequest(http.MethodGet, "/callback?state=pending&code=example", nil)
				r.AddCookie(&http.Cookie{Name: c.cookieName, Value: a.cookieValue})
				w := httptest.NewRecorder()
				if _, err := c.Complete(w, r); err == nil {
					t.Fatalf("attempt %d: Complete unexpectedly succeeded", i+1)
				}
				if exchanges != a.wantExchanges {
					t.Fatalf("attempt %d: got %d token exchanges, want %d", i+1, exchanges, a.wantExchanges)
				}
				resp := w.Result()
				cookies := resp.Cookies()
				_ = resp.Body.Close()
				if a.wantClear {
					if len(cookies) != 1 || cookies[0].Name != c.cookieName || cookies[0].MaxAge >= 0 {
						t.Fatalf("attempt %d: expected the login cookie to be cleared, got %v", i+1, cookies)
					}
				} else if len(cookies) != 0 {
					t.Fatalf("attempt %d: mismatched state should leave cookies alone, got %v", i+1, cookies)
				}
			}
		})
	}
}

func TestCompleteReturnsVerifiedIdentity(t *testing.T) {
	const (
		issuer   = "https://issuer.example"
		clientID = "example-app"
		subject  = "user-123"
		username = "Example User"
	)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: privateKey}, nil)
	if err != nil {
		t.Fatal(err)
	}

	var idToken string
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var payload any
		switch r.URL.String() {
		case issuer + "/.well-known/openid-configuration":
			payload = map[string]any{
				"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
				"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/jwks",
				"userinfo_endpoint": issuer + "/userinfo", "id_token_signing_alg_values_supported": []string{"EdDSA"},
			}
		case issuer + "/token":
			payload = map[string]string{"access_token": "test-access-token", "token_type": "Bearer", "id_token": idToken}
		case issuer + "/jwks":
			payload = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: publicKey}}}
		case issuer + "/userinfo":
			payload = map[string]string{"sub": subject, "preferred_username": username}
		default:
			return nil, fmt.Errorf("unexpected request: %s %s", r.Method, r.URL)
		}
		body, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(bytes.NewReader(body)),
		}, nil
	})
	c, err := New(t.Context(), Config{
		IssuerURL: issuer, ClientID: clientID, ClientSecret: "test-secret",
		RedirectURL: "https://app.example/callback", FetchProfile: true,
		HTTPClient: &http.Client{Transport: transport},
	})
	if err != nil {
		t.Fatal(err)
	}

	login := httptest.NewRecorder()
	c.Login(login, httptest.NewRequest(http.MethodGet, "/login", nil))
	resp := login.Result()
	defer resp.Body.Close()
	location, err := resp.Location()
	if err != nil {
		t.Fatal(err)
	}
	query, cookies := location.Query(), resp.Cookies()
	if len(cookies) != 1 || query.Get("state") == "" || query.Get("nonce") == "" {
		t.Fatal("login did not set a flow cookie, state, and nonce")
	}
	idToken, err = jwt.Signed(signer).Claims(jwt.Claims{
		Issuer: issuer, Subject: subject, Audience: jwt.Audience{clientID},
		IssuedAt: jwt.NewNumericDate(time.Now()), Expiry: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}).Claims(map[string]any{"nonce": query.Get("nonce")}).Serialize()
	if err != nil {
		t.Fatal(err)
	}

	callback := url.Values{"state": {query.Get("state")}, "code": {"example"}}
	r := httptest.NewRequest(http.MethodGet, "/callback?"+callback.Encode(), nil)
	r.AddCookie(cookies[0])
	got, err := c.Complete(httptest.NewRecorder(), r)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Identity{Issuer: issuer, Subject: subject, Username: username}); got != want {
		t.Fatalf("Complete returned %+v, want %+v", got, want)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
