package oidcserver

import (
	"context"
	"crypto/rand"
	"database/sql"
	_ "embed"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"firtka/internal/services"
)

type ServiceStore interface {
	Lookup(ctx context.Context, id string) (services.Service, string, error)
	List(ctx context.Context) ([]services.Service, error)
	Get(ctx context.Context, id string) (services.Service, error)
	Create(ctx context.Context, id, secret, name, redirectURI string) error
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
	renderServices(w, http.StatusOK, "services", registered)
}

const (
	invalidServiceName     = "Enter a valid display name of at most 120 characters."
	invalidServiceCallback = "Use a loopback callback URL or HTTPS on the issuer's .ts.net host, without credentials or a fragment."
)

var serviceClientID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,80}$`)

type newServiceForm struct {
	ClientID string
	Name     string
	Callback string
	Error    string
}

func (l *loginServer) showNewService(w http.ResponseWriter, _ *http.Request) {
	renderServices(w, http.StatusOK, "newService", newServiceForm{})
}

func (l *loginServer) createService(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid service form.", http.StatusBadRequest)
		return
	}
	form := newServiceForm{
		ClientID: strings.TrimSpace(r.PostForm.Get("client_id")),
		Name:     strings.TrimSpace(r.PostForm.Get("name")),
		Callback: strings.TrimSpace(r.PostForm.Get("redirect_uri")),
	}
	switch {
	case !serviceClientID.MatchString(form.ClientID):
		form.Error = "Enter a client ID of 1–80 characters using only letters A–Z, digits, dots, underscores, or hyphens."
	case !validServiceName(form.Name):
		form.Error = invalidServiceName
	case !l.store.validServiceCallback(form.Callback):
		form.Error = invalidServiceCallback
	}
	if form.Error != "" {
		renderServices(w, http.StatusBadRequest, "newService", form)
		return
	}

	secret := rand.Text()
	err := l.store.services.Create(r.Context(), form.ClientID, secret, form.Name, form.Callback)
	if errors.Is(err, services.ErrClientIDTaken) {
		form.Error = "This client ID is already in use or reserved by a deleted service. Choose another."
		renderServices(w, http.StatusConflict, "newService", form)
		return
	}
	if err != nil {
		http.Error(w, "Could not create the service.", http.StatusInternalServerError)
		return
	}

	// Render directly so the secret is never part of a URL or available on a later GET.
	renderServices(w, http.StatusCreated, "serviceCreated", struct {
		Issuer, ClientID, Secret, Callback string
	}{Issuer: l.issuer, ClientID: form.ClientID, Secret: secret, Callback: form.Callback})
}

func validServiceName(name string) bool {
	return utf8.ValidString(name) && utf8.RuneCountInString(name) <= 120
}

type serviceDetails struct {
	services.Service
	Confirm       string
	NameInput     string
	CallbackInput string
	Error         string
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
	renderServices(w, http.StatusOK, "service", serviceDetails{
		Service: service, Confirm: confirm, NameInput: service.Name, CallbackInput: service.RedirectURI,
	})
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

func (l *loginServer) invalidServiceEdit(w http.ResponseWriter, r *http.Request, id, name, callback, message string) {
	service, found := l.serviceForConsole(w, r, id)
	if found {
		renderServices(w, http.StatusBadRequest, "service", serviceDetails{
			Service: service, NameInput: name, CallbackInput: callback, Error: message,
		})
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
		name := strings.TrimSpace(r.PostForm.Get("name"))
		callback := strings.TrimSpace(r.PostForm.Get("redirect_uri"))
		if !validServiceName(name) {
			l.invalidServiceEdit(w, r, id, name, callback, invalidServiceName)
			return
		}
		if !l.store.validServiceCallback(callback) {
			l.invalidServiceEdit(w, r, id, name, callback, invalidServiceCallback)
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

//go:embed services.html
var servicesHTML string

var servicesPages = template.Must(template.New("admin services").Parse(servicesHTML + managementShell))

func renderServices(w http.ResponseWriter, status int, page string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", styledPageCSP)
	w.WriteHeader(status)
	_ = servicesPages.ExecuteTemplate(w, page, data)
}
