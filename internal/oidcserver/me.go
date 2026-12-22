package oidcserver

import (
	"net/http"
	"time"

	"github.com/dector/firtka/internal/ephemeral"
)

const accountLoginName = "Firtka account"

func (l *loginServer) me(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	w.Header().Set("Cache-Control", "no-store")
	session, found, err := l.users.FindSession(ctx, l.issuer, ephemeral.Cookie(r, sessionCookie), time.Now())
	if err != nil {
		http.Error(w, "Could not check the sign-in session.", http.StatusInternalServerError)
		return
	}
	if !found {
		http.Redirect(w, r, l.loginPath+"?next=me", http.StatusSeeOther)
		return
	}
	services, err := l.users.AccessibleServices(ctx, session.UserUID)
	if err != nil {
		http.Error(w, "Could not load service access.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", styledPageCSP)
	_ = mePage(session.Username, services).Render(ctx, w)
}

func (l *loginServer) finishAccountLogin(w http.ResponseWriter, r *http.Request, username string) {
	l.recordLogin(r.Context(), username, client{name: accountLoginName}, true)
	http.Redirect(w, r, l.cookiePath+"me", http.StatusSeeOther)
}

func (l *loginServer) logout(w http.ResponseWriter, r *http.Request) {
	if err := l.users.RevokeSession(r.Context(), l.issuer, ephemeral.Cookie(r, sessionCookie), time.Now()); err != nil {
		http.Error(w, "Could not sign out of Firtka. Please try again.", http.StatusInternalServerError)
		return
	}
	ephemeral.SetCookie(w, sessionCookie, "", l.cookiePath, 0, l.secure)
	http.Redirect(w, r, l.cookiePath+"me", http.StatusSeeOther)
}
