package oidcserver

import (
	_ "embed"
	"html/template"
	"net/http"
)

//go:embed not_found.html
var notFoundHTML string

//go:embed not_found.css
var notFoundCSS string

var notFoundPage = template.Must(template.New("not-found").Parse(notFoundHTML))

func (l *loginServer) notFound(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", styledPageCSP)
	w.WriteHeader(http.StatusNotFound)
	_ = notFoundPage.Execute(w, l.cookiePath)
}

func serveNotFoundCSS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write([]byte(notFoundCSS))
}
