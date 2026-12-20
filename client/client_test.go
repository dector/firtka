package client

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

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

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
