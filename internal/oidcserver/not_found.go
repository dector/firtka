package oidcserver

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"net/http"
)

//go:embed not_found.css
var notFoundCSS string

type errorPageData struct {
	Title, Message, AssetPath string
	InlineStyle               bool
}

func (l *loginServer) notFound(w http.ResponseWriter, r *http.Request) {
	serveErrorPage(r.Context(), w, http.StatusNotFound, styledPageCSP, errorPageData{
		Title:     "There is nothing here",
		Message:   "This address does not serve a public page. You can close this tab.",
		AssetPath: l.cookiePath,
	})
}

var wrongOriginCSP = func() string {
	sum := sha256.Sum256([]byte(notFoundCSS))
	return pageCSP + "; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}()

func serveWrongOrigin(w http.ResponseWriter) {
	// Asset requests on the rejected host would also fail the host check.
	serveErrorPage(context.Background(), w, http.StatusBadRequest, wrongOriginCSP, errorPageData{
		Title:       "Wrong origin detected.",
		InlineStyle: true,
	})
}

func serveErrorPage(ctx context.Context, w http.ResponseWriter, status int, csp string, data errorPageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", csp)
	w.WriteHeader(status)
	_ = errorPage(data).Render(ctx, w)
}

func serveNotFoundCSS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write([]byte(notFoundCSS))
}
