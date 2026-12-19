package oidcserver

import (
	_ "embed"
	"net/http"
)

//go:embed management.css
var managementCSS string

func serveManagementCSS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write([]byte(managementCSS))
}

const managementCSP = pageCSP + "; style-src 'self'"

const managementShell = `{{define "head"}}
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <title>Firtka {{.}}</title>
  ` + faviconLink + `
  <link rel="stylesheet" href="./management.css">
{{end}}
{{define "header"}}
<header>
  <div class="shell header-inner">
    <span class="brand">
      <svg width="20" height="20" viewBox="0 0 20 20" fill="none" aria-hidden="true">
        <rect x="2" y="2" width="16" height="16" rx="2" stroke="currentColor" stroke-width="1.5"/>
        <path d="M7 10l2 2 4.5-4.5" stroke="currentColor" stroke-width="1.5"/>
      </svg>
      Firtka <span class="protocol">OAuth2</span>
    </span>
    <nav aria-label="Primary">
      <a href="./users"{{if eq . "users"}} aria-current="page"{{end}}>Users</a>
      <a href="./services"{{if eq . "services"}} aria-current="page"{{end}}>Services</a>
    </nav>
  </div>
</header>
{{end}}
{{define "footer"}}
<footer>
  <div class="shell footer-inner">
    <span>Firtka</span>
    <span>OIDC / RFC 6749</span>
  </div>
</footer>
{{end}}`
