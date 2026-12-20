package oidcserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dector/firtka/internal/services"
	"github.com/dector/firtka/internal/users"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func TestPasswordThrottleWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var throttle passwordThrottle
		for range passwordAttempts {
			allowPasswordCheck(t, &throttle, "alice")
		}
		time.Sleep(passwordWindow - time.Second)
		if got := throttle.acquire("alice"); got != time.Second {
			t.Fatalf("retry after %s, want 1s", got)
		}
		allowPasswordCheck(t, &throttle, "bob")
		time.Sleep(time.Second)
		allowPasswordCheck(t, &throttle, "alice")
	})
}

func TestPasswordThrottleCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var throttle passwordThrottle
		for i := range passwordMaxTracked {
			allowPasswordCheck(t, &throttle, strconv.Itoa(i))
		}
		if got := throttle.acquire("overflow"); got != passwordWindow {
			t.Fatalf("retry after %s, want %s", got, passwordWindow)
		}
		for range passwordAttempts - 1 {
			allowPasswordCheck(t, &throttle, "0")
		}
		if got := throttle.acquire("0"); got != passwordWindow {
			t.Fatalf("retry after %s, want %s; existing windows must not be evicted", got, passwordWindow)
		}
		time.Sleep(passwordWindow)
		allowPasswordCheck(t, &throttle, "overflow")
	})
}

func TestPasswordThrottleConcurrentChecks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var throttle passwordThrottle
		started := make(chan time.Duration, passwordMaxRunning)
		finish := make(chan struct{})
		defer close(finish)
		for i := range passwordMaxRunning {
			go func() {
				retryAfter := throttle.acquire(strconv.Itoa(i))
				started <- retryAfter
				if retryAfter == 0 {
					<-finish
					throttle.release()
				}
			}()
		}
		for range passwordMaxRunning {
			if got := <-started; got != 0 {
				t.Fatalf("initial check throttled for %s", got)
			}
		}
		for range passwordAttempts {
			if got := throttle.acquire("waiting"); got != time.Second {
				t.Fatalf("busy check: retry after %s, want 1s", got)
			}
		}
		finish <- struct{}{}
		synctest.Wait()
		for range passwordAttempts {
			allowPasswordCheck(t, &throttle, "waiting")
		}
	})
}

func allowPasswordCheck(t *testing.T, throttle *passwordThrottle, username string) {
	t.Helper()
	if got := throttle.acquire(username); got != 0 {
		t.Fatalf("%q unexpectedly throttled for %s", username, got)
	}
	throttle.release()
}

func TestSubmitSharesPasswordThrottle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const requestID, browser, clientID = "request", "browser", "service"
		accounts := &rejectingPasswords{}
		l := &loginServer{
			loginPath: "/login", cookiePath: "/", users: accounts,
			store: &storage{services: throttleTestService{}},
		}
		l.store.pending.Put(requestID, authRequest{
			id: requestID, browser: browser,
			AuthRequest: oidc.AuthRequest{ClientID: clientID, RedirectURI: "https://example.com/callback"},
		}, requestTTL)
		submit := func(username, id string) *httptest.ResponseRecorder {
			form := url.Values{"username": {username}, "password": {"wrong password"}}
			if id != "" {
				form.Set("id", id)
			}
			r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.AddCookie(&http.Cookie{Name: browserCookie, Value: browser})
			w := httptest.NewRecorder()
			l.submit(w, r)
			return w
		}
		for range passwordAttempts {
			if w := submit("unknown", ""); w.Code != http.StatusUnauthorized {
				t.Fatalf("console login status %d, want 401", w.Code)
			}
		}
		w := submit(" unknown ", requestID)
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "300" {
			t.Fatalf("OIDC login status %d, Retry-After %q; want 429 and 300", w.Code, w.Header().Get("Retry-After"))
		}
		if accounts.checks != passwordAttempts {
			t.Fatalf("password checks = %d, want %d", accounts.checks, passwordAttempts)
		}
	})
}

type rejectingPasswords struct {
	UserStore
	checks int
}

func (u *rejectingPasswords) VerifyPassword(context.Context, string, []byte) (string, error) {
	u.checks++
	return "", nil
}

func (*rejectingPasswords) RecordLogin(context.Context, users.LoginEvent) error { return nil }

type throttleTestService struct{ ServiceStore }

func (throttleTestService) Lookup(context.Context, string) (services.Service, string, error) {
	return services.Service{Callbacks: services.CallbackConfig{
		Origins: []string{"https://example.com"},
		Rules:   []services.CallbackRule{{Endpoint: "/callback"}},
	}}, "", nil
}
