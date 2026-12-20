package oidcserver

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"html/template"
	"net/http"
)

//go:embed not_found.html
var notFoundHTML string

//go:embed not_found.css
var notFoundCSS string

var notFoundPage = template.Must(template.New("not-found").Parse(notFoundHTML))

type errorPageData struct {
	Title, Message, AssetPath string
	InlineCSS                 template.CSS
}

func (l *loginServer) notFound(w http.ResponseWriter, _ *http.Request) {
	serveErrorPage(w, http.StatusNotFound, styledPageCSP, errorPageData{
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
	serveErrorPage(w, http.StatusBadRequest, wrongOriginCSP, errorPageData{
		Title:     "Wrong origin detected.",
		InlineCSS: template.CSS(notFoundCSS), // Embedded static stylesheet.
	})
}

func serveErrorPage(w http.ResponseWriter, status int, csp string, data errorPageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", csp)
	w.WriteHeader(status)
	_ = notFoundPage.Execute(w, data)
}

func serveNotFoundCSS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write([]byte(notFoundCSS))
}
