package oidcserver

import (
	_ "embed"
	"errors"
	"net/http"

	"github.com/dector/firtka/internal/users"
)

//go:embed reset-password.js
var passwordResetJS string

func servePasswordResetJS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	_, _ = w.Write([]byte(passwordResetJS))
}

func showPasswordReset(w http.ResponseWriter, r *http.Request) {
	renderPasswordReset(w, r, http.StatusOK, "", "", false)
}

func (l *loginServer) submitPasswordReset(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid password reset form.", http.StatusBadRequest)
		return
	}
	token := r.PostForm.Get("token")
	password := []byte(r.PostForm.Get("password"))
	defer clear(password)
	err := l.users.RedeemPasswordReset(r.Context(), token, password)
	switch {
	case err == nil:
		renderPasswordReset(w, r, http.StatusOK, "", "", true)
	case errors.Is(err, users.ErrPasswordResetUnavailable):
		http.Error(w, "This password reset link is invalid, expired, or already used.", http.StatusGone)
	case errors.Is(err, users.ErrPasswordLength):
		renderPasswordReset(w, r, http.StatusBadRequest, token, err.Error()+".", false)
	default:
		http.Error(w, "Could not reset the password.", http.StatusInternalServerError)
	}
}

func renderPasswordReset(w http.ResponseWriter, r *http.Request, status int, token, message string, complete bool) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", styledPageCSP+"; script-src 'self'")
	w.WriteHeader(status)
	_ = passwordResetPage(token, message, complete).Render(r.Context(), w)
}
