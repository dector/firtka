package oidcserver

import (
	"context"
	"database/sql"
	"errors"
	"html/template"
	"net/http"
	"strings"
	"unicode/utf8"

	"firtka/internal/services"
)

type ServiceStore interface {
	Lookup(ctx context.Context, id string) (services.Service, string, error)
	List(ctx context.Context) ([]services.Service, error)
	Update(ctx context.Context, id, name, redirectURI string) error
	SetActive(ctx context.Context, id string, active, revokeUserInfo bool) error
	SoftDelete(ctx context.Context, id string, revokeUserInfo bool) error
	UserInfoVersion(ctx context.Context, id string) (int64, error)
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

func (l *loginServer) manageService(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || r.PostForm.Get("client_id") == "" {
		http.Error(w, "Invalid service form.", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	id := r.PostForm.Get("client_id")
	revoke := r.PostForm.Get("revoke_user_info") == "yes"
	var err error
	switch r.PostForm.Get("action") {
	case "edit":
		name := strings.TrimSpace(r.PostForm.Get("name"))
		callback := strings.TrimSpace(r.PostForm.Get("redirect_uri"))
		if !utf8.ValidString(name) || utf8.RuneCountInString(name) > 120 {
			http.Error(w, "Enter a valid display name of at most 120 characters.", http.StatusBadRequest)
			return
		}
		if !l.store.validServiceCallback(callback) {
			http.Error(w, "Use a loopback callback URL or HTTPS on the issuer's .ts.net host, without credentials or a fragment.", http.StatusBadRequest)
			return
		}
		err = l.store.services.Update(ctx, id, name, callback)
	case "deactivate":
		err = l.store.services.SetActive(ctx, id, false, revoke)
	case "reactivate":
		err = l.store.services.SetActive(ctx, id, true, false)
	case "delete":
		err = l.store.services.SoftDelete(ctx, id, revoke)
	default:
		http.Error(w, "Unknown service action.", http.StatusBadRequest)
		return
	}
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "The service is no longer available for that action. Reload the Services page.", http.StatusConflict)
		return
	}
	if err != nil {
		http.Error(w, "Could not update the service.", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, l.cookiePath+"admin/services", http.StatusSeeOther)
}

var servicesPage = template.Must(template.New("services").Parse(`<!doctype html>
<html lang="en">
<head>{{template "head" "services"}}</head>
<body>
{{template "header" "services"}}
<main class="shell">
  <div>
    <h1>Services</h1>
    <p class="description">Manage registered OIDC clients. Client IDs cannot be changed.</p>
  </div>
  {{range .}}
  <article class="service-panel">
    <h2>{{.Name}}</h2>
    <p class="description">Client ID: <code>{{.ClientID}}</code> · {{if .Active}}Active{{else}}Inactive{{end}}</p>
    <form method="post" class="service-form">
      <input type="hidden" name="client_id" value="{{.ClientID}}">
      <label>Display name <input type="text" name="name" value="{{.Name}}" maxlength="120" placeholder="Defaults to the client ID"></label>
      <label>Callback URL <input type="url" name="redirect_uri" value="{{.RedirectURI}}" required></label>
      <button name="action" value="edit">Save changes</button>
    </form>
    {{if .Active}}
    <details>
      <summary>Deactivate service</summary>
      <form method="post" class="service-form">
        <input type="hidden" name="client_id" value="{{.ClientID}}">
        <p>Block new and unfinished sign-ins. You can reactivate this service later.</p>
        {{template "revokeUserInfo"}}
        <button name="action" value="deactivate">Deactivate service</button>
      </form>
    </details>
    {{else}}
    <form method="post" class="service-form">
      <input type="hidden" name="client_id" value="{{.ClientID}}">
      <button name="action" value="reactivate">Reactivate service</button>
    </form>
    {{end}}
    <details>
      <summary>Delete service</summary>
      <form method="post" class="service-form">
        <input type="hidden" name="client_id" value="{{.ClientID}}">
        <p>Block new and unfinished sign-ins and remove this service from the list. Its client ID stays reserved, and it cannot be restored from this console.</p>
        {{template "revokeUserInfo"}}
        <button name="action" value="delete">Delete service</button>
      </form>
    </details>
  </article>
  {{else}}<div class="table-panel"><p class="empty">No services to manage.</p></div>{{end}}
</main>
{{template "footer"}}
</body>
</html>
{{define "revokeUserInfo"}}
  <label><input type="checkbox" name="revoke_user_info" value="yes"> Also revoke existing UserInfo access immediately</label>
  <p class="description">Otherwise, issued tokens can access UserInfo until they expire. This does not sign users out of the client app.</p>
{{end}}` + managementShell))
