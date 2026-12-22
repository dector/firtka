package oidcserver

import (
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dector/firtka/internal/database"
	"github.com/dector/firtka/internal/services"
	"github.com/dector/firtka/internal/users"
	"github.com/pquerna/otp/totp"
)

func TestEnrolledInvitedAccountSignIn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			issuer   = "http://localhost:18080"
			username = "inviteduser"
			password = "test account password"
			secret   = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
			badCode  = "000000"
		)
		ctx := t.Context()
		db, err := database.Open(filepath.Join(t.TempDir(), "accounts.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		registry, err := services.New(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		accounts, err := users.New(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		invite, err := accounts.CreateInvite(ctx)
		if err != nil {
			t.Fatal(err)
		}
		uid, err := accounts.RedeemInvite(ctx, invite, username, []byte(password))
		if err != nil {
			t.Fatal(err)
		}
		codeAt := func(now time.Time) string {
			t.Helper()
			code, err := totp.GenerateCode(secret, now)
			if err != nil {
				t.Fatal(err)
			}
			return code
		}
		now := time.Now()
		enrolledAt := now.Add(-time.Hour)
		if err := accounts.CompleteInviteTOTP(ctx, users.InviteTOTPLogin{
			UserUID: uid, Issuer: issuer, SetupSecret: secret, Code: codeAt(enrolledAt),
		}, enrolledAt); err != nil {
			t.Fatal(err)
		}
		step := time.Duration(users.TOTPPeriod) * time.Second
		for _, when := range []time.Time{now.Add(-step), now, now.Add(step)} {
			if codeAt(when) == badCode {
				t.Fatal("bad-code fixture matches an accepted time step")
			}
		}

		handler, err := New(issuer, registry, accounts)
		if err != nil {
			t.Fatal(err)
		}
		jar, _ := cookiejar.New(nil)
		request := func(method, path string, form url.Values) *httptest.ResponseRecorder {
			t.Helper()
			r := httptest.NewRequest(method, issuer+path, strings.NewReader(form.Encode()))
			if method == http.MethodPost {
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.Header.Set("Origin", issuer)
			}
			for _, c := range jar.Cookies(r.URL) {
				r.AddCookie(c)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			jar.SetCookies(r.URL, w.Result().Cookies())
			return w
		}
		wantRedirect := func(w *httptest.ResponseRecorder, path string) {
			t.Helper()
			if w.Code != http.StatusSeeOther || w.Header().Get("Location") != path {
				t.Fatalf("got status %d and Location %q, want 303 to %s", w.Code, w.Header().Get("Location"), path)
			}
		}
		begin := func() {
			t.Helper()
			wantRedirect(request(http.MethodPost, "/login", url.Values{
				"username": {username}, "password": {password}, "next": {"me"},
			}), "/login?invite-totp=1")
			if w := request(http.MethodGet, "/login?invite-totp=1", nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Verify your sign-in") {
				t.Fatalf("got status %d, want the enrolled authenticator prompt", w.Code)
			}
		}
		submitCode := func(code string) *httptest.ResponseRecorder {
			return request(http.MethodPost, "/login", url.Values{"invite-totp": {"1"}, "totp": {code}})
		}

		begin()
		w := submitCode(badCode)
		if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "That code wasn’t accepted.") {
			t.Errorf("non-matching code: got status %d, want 401 with a message that doesn't imply reuse", w.Code)
		}
		fresh := codeAt(now)
		wantRedirect(submitCode(fresh), "/me")
		if w := request(http.MethodGet, "/me", nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), username) {
			t.Fatalf("signed-in account page: got status %d, want 200 with the account name", w.Code)
		}

		jar, _ = cookiejar.New(nil)
		begin()
		if w := submitCode(fresh); w.Code != http.StatusUnauthorized {
			t.Fatalf("reused code: got status %d, want 401", w.Code)
		}
		wantRedirect(request(http.MethodGet, "/me", nil), "/login?next=me")
	})
}
