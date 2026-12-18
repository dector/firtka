package ephemeral

import (
	"net/http"
	"time"
)

func Cookie(r *http.Request, name string) string {
	if c, err := r.Cookie(name); err == nil {
		return c.Value
	}
	return ""
}

// SetCookie leaves Domain unset so cookies are scoped to the current host.
func SetCookie(w http.ResponseWriter, name, value, path string, ttl time.Duration, secure bool) {
	maxAge := int(ttl / time.Second)
	if ttl <= 0 {
		maxAge = -1
	}
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: path, MaxAge: maxAge,
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode,
	})
}
