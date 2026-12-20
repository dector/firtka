package oidcserver

import (
	"context"
	"crypto/rand"
	"database/sql"
	_ "embed"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/a-h/templ"
	"github.com/dector/firtka/internal/services"
)

type ServiceStore interface {
	Lookup(ctx context.Context, id string) (services.Service, string, error)
	List(ctx context.Context) ([]services.Service, error)
	Get(ctx context.Context, id string) (services.Service, error)
	Create(ctx context.Context, secret, name string, callbacks services.CallbackConfig) (string, error)
	Update(ctx context.Context, id, name string, callbacks services.CallbackConfig) error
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
	renderServices(r.Context(), w, http.StatusOK, false, servicesPage(registered))
}

const invalidServiceName = "Enter a valid display name of at most 120 characters."

type serviceForm struct {
	services.CallbackConfig
	NameInput string
	Error     string
}

func (f serviceForm) OriginsInput() string         { return strings.Join(f.Origins, "\n") }
func (f serviceForm) HasOrigin(origin string) bool { return slices.Contains(f.Origins, origin) }

func parseServiceForm(values url.Values) serviceForm {
	form := serviceForm{NameInput: strings.TrimSpace(values.Get("name"))}
	for _, line := range strings.Split(values.Get("allowed_origins"), "\n") {
		if origin := strings.TrimSpace(line); origin != "" && !form.HasOrigin(origin) {
			form.Origins = append(form.Origins, origin)
		}
	}
	origins, endpoints := values["rule_origin"], values["rule_endpoint"]
	if len(origins) != len(endpoints) {
		form.Error = "Each callback rule needs a path and origin selection."
		return form
	}
	for i, endpoint := range endpoints {
		form.Rules = append(form.Rules, services.CallbackRule{
			Origin: origins[i], Endpoint: strings.TrimSpace(endpoint),
		})
	}
	return form
}

func (l *loginServer) showNewService(w http.ResponseWriter, r *http.Request) {
	renderServices(r.Context(), w, http.StatusOK, true, newServicePage(serviceForm{}))
}

func (l *loginServer) createService(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid service form.", http.StatusBadRequest)
		return
	}
	form := parseServiceForm(r.PostForm)
	switch {
	case form.Error != "":
	case form.NameInput == "":
		form.Error = "Enter a display name."
	case !validServiceName(form.NameInput):
		form.Error = invalidServiceName
	}
	redirectURIs, err := form.RedirectURIs()
	if form.Error == "" && err != nil {
		form.Error = err.Error()
	}
	if form.Error != "" {
		renderServices(r.Context(), w, http.StatusBadRequest, true, newServicePage(form))
		return
	}

	secret := rand.Text()
	id, err := l.store.services.Create(r.Context(), secret, form.NameInput, form.CallbackConfig)
	if err != nil {
		http.Error(w, "Could not create the service.", http.StatusInternalServerError)
		return
	}

	// Render directly so the secret is never part of a URL or available on a later GET.
	renderServices(r.Context(), w, http.StatusCreated, false, serviceCreatedPage(serviceCreatedData{
		Issuer: l.issuer, ClientID: id, Secret: secret, RedirectURIs: redirectURIs,
	}))
}

type serviceCreatedData struct {
	Issuer, ClientID, Secret string
	RedirectURIs             []string
}

func validServiceName(name string) bool {
	return utf8.ValidString(name) && utf8.RuneCountInString(name) <= 120
}

type serviceDetails struct {
	services.Service
	Confirm string
	Form    serviceForm
}

func (l *loginServer) showService(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	confirm := query.Get("confirm")
	if confirm != "" && confirm != "deactivate" && confirm != "delete" {
		l.notFound(w, r)
		return
	}
	service, found := l.serviceForConsole(w, r, query.Get("id"))
	if !found {
		return
	}
	if confirm == "deactivate" && !service.Active {
		http.Redirect(w, r, l.cookiePath+"admin/service?id="+url.QueryEscape(service.ClientID), http.StatusSeeOther)
		return
	}
	renderServices(r.Context(), w, http.StatusOK, true, servicePage(serviceDetails{
		Service: service, Confirm: confirm, Form: serviceForm{NameInput: service.Name, CallbackConfig: service.Callbacks},
	}))
}

func (l *loginServer) serviceForConsole(w http.ResponseWriter, r *http.Request, id string) (services.Service, bool) {
	service, err := l.store.services.Get(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		l.notFound(w, r)
		return service, false
	}
	if err != nil {
		http.Error(w, "Could not load the service.", http.StatusInternalServerError)
		return service, false
	}
	return service, true
}

func (l *loginServer) invalidServiceEdit(w http.ResponseWriter, r *http.Request, id string, form serviceForm) {
	service, found := l.serviceForConsole(w, r, id)
	if found {
		renderServices(r.Context(), w, http.StatusBadRequest, true, servicePage(serviceDetails{
			Service: service, Form: form,
		}))
	}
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
		form := parseServiceForm(r.PostForm)
		if form.Error == "" && !validServiceName(form.NameInput) {
			form.Error = invalidServiceName
		}
		if form.Error == "" {
			if _, err := form.RedirectURIs(); err != nil {
				form.Error = err.Error()
			}
		}
		if form.Error != "" {
			l.invalidServiceEdit(w, r, id, form)
			return
		}
		err = l.store.services.Update(ctx, id, form.NameInput, form.CallbackConfig)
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
	if r.PostForm.Get("action") == "edit" {
		http.Redirect(w, r, l.cookiePath+"admin/service?id="+url.QueryEscape(id), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, l.cookiePath+"admin/services", http.StatusSeeOther)
}

func serviceEditURL(id string) string {
	return "./service?id=" + url.QueryEscape(id)
}

//go:embed service-callbacks.js
var serviceCallbacksJS string

func serveServiceCallbacksJS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	_, _ = w.Write([]byte(serviceCallbacksJS))
}

func renderServices(ctx context.Context, w http.ResponseWriter, status int, withScript bool, page templ.Component) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	csp := styledPageCSP
	if withScript {
		csp += "; script-src 'self'"
	}
	w.Header().Set("Content-Security-Policy", csp)
	w.WriteHeader(status)
	_ = page.Render(ctx, w)
}
