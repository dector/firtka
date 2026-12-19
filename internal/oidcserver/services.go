package oidcserver

import (
	"context"
	"html/template"
	"net/http"

	"firtka/internal/services"
)

type ServiceStore interface {
	Lookup(ctx context.Context, id string) (services.Service, string, error)
	List(ctx context.Context) ([]services.Service, error)
}

func (l *loginServer) listServices(w http.ResponseWriter, r *http.Request) {
	registered, err := l.store.services.List(r.Context())
	if err != nil {
		http.Error(w, "Could not list services.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = servicesPage.Execute(w, registered)
}

var servicesPage = template.Must(template.New("services").Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <title>Firtka services</title>
  ` + faviconLink + `
</head>
<body>
<main>
  <h1>Services</h1>
  {{if .}}
  <table>
    <thead><tr><th scope="col">Client ID</th><th scope="col">Callback URL</th></tr></thead>
    <tbody>
      {{range .}}<tr><td>{{.ClientID}}</td><td>{{.RedirectURI}}</td></tr>{{end}}
    </tbody>
  </table>
  {{else}}<p>No services are registered yet.</p>{{end}}
</main>
</body>
</html>`))
