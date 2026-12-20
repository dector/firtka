package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/dector/firtka/internal/app"
)

const issuerPrefix = "/firtka"

func tailscaleOrigin(ctx context.Context, port int) (*url.URL, error) {
	if port < 1 || port > 65535 {
		return nil, errors.New("invalid Tailscale HTTPS port")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	data, err := exec.CommandContext(ctx, "tailscale", "status", "--json").Output()
	if err != nil {
		return nil, fmt.Errorf("read local Tailscale status: %w", err)
	}
	var status struct {
		BackendState string
		Self         struct{ DNSName string }
	}
	if err := json.Unmarshal(data, &status); err != nil {
		return nil, fmt.Errorf("parse Tailscale status: %w", err)
	}
	name := strings.ToLower(strings.TrimSuffix(status.Self.DNSName, "."))
	if status.BackendState != "Running" || !allowedHost(name) || !strings.HasSuffix(name, ".ts.net") {
		return nil, errors.New("Tailscale must be running with a .ts.net hostname")
	}
	host := name
	if port != 443 {
		host = net.JoinHostPort(name, strconv.Itoa(port))
	}
	return &url.URL{Scheme: "https", Host: host}, nil
}

func issuerProxy(cfg *app.AppCfg) *httputil.ReverseProxy {
	backend := &url.URL{Scheme: "http", Host: cfg.Addr()}
	return &httputil.ReverseProxy{Rewrite: func(req *httputil.ProxyRequest) {
		req.SetURL(backend)
		req.Out.Host = req.In.Host
	}}
}

// Keep OIDC backchannel calls on loopback while using the public issuer in
// discovery, browser redirects and token verification.
type issuerTransport struct {
	origin *url.URL
	addr   string
}

func (t issuerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != t.origin.Scheme || req.URL.Host != t.origin.Host ||
		!strings.HasPrefix(req.URL.Path, issuerPrefix+"/") {
		return nil, errors.New("unexpected OIDC backchannel endpoint")
	}
	local := req.Clone(req.Context())
	local.Host = t.origin.Host
	local.URL.Scheme, local.URL.Host = "http", t.addr
	return http.DefaultTransport.RoundTrip(local)
}
