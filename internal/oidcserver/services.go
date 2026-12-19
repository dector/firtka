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
	w.Header().Set("Content-Security-Policy", styledPageCSP)
	_ = servicesPage.Execute(w, registered)
}

var servicesPage = template.Must(template.New("services").Parse(`<!doctype html>
<html lang="en">
<head>{{template "head" "services"}}</head>
<body>
{{template "header" "services"}}
<main class="shell">
  <div>
    <h1>Services</h1>
    <p class="description">View registered OIDC clients and their callback URLs.</p>
  </div>
  <div class="table-panel">
    {{if .}}
    <table class="services-table" aria-label="Registered services">
      <thead><tr><th scope="col">Client ID</th><th scope="col">Callback URL</th></tr></thead>
      <tbody>
        {{range .}}<tr><td>{{.ClientID}}</td><td>{{.RedirectURI}}</td></tr>{{end}}
      </tbody>
    </table>
    {{else}}<p class="empty">No services are registered yet.</p>{{end}}
  </div>
</main>
{{template "footer"}}
</body>
</html>` + managementShell))
