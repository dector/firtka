package services

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type CallbackConfig struct {
	Origins []string       `json:"origins"`
	Rules   []CallbackRule `json:"rules"`
}

type CallbackRule struct {
	Origin   string `json:"origin,omitempty"` // Empty means all configured origins.
	Endpoint string `json:"endpoint"`
}

const maxCallbackEntries = 32

// RedirectURIs validates the config and returns the exact registered OIDC redirect URIs.
func (c CallbackConfig) RedirectURIs() ([]string, error) {
	if len(c.Origins) == 0 || len(c.Origins) > maxCallbackEntries {
		return nil, fmt.Errorf("Enter between 1 and %d allowed origins.", maxCallbackEntries)
	}
	if len(c.Rules) == 0 || len(c.Rules) > maxCallbackEntries {
		return nil, fmt.Errorf("Enter between 1 and %d callback rules.", maxCallbackEntries)
	}
	for i, origin := range c.Origins {
		if !validOrigin(origin) {
			return nil, fmt.Errorf("Origin %d must be an exact HTTPS origin or HTTP on loopback, without a path, query, or fragment.", i+1)
		}
	}
	unique := make(map[string]struct{})
	for i, rule := range c.Rules {
		if err := validateEndpoint(rule.Endpoint); err != nil {
			return nil, fmt.Errorf("Callback rule %d: %s", i+1, err)
		}
		if rule.Origin != "" && !slices.Contains(c.Origins, rule.Origin) {
			return nil, fmt.Errorf("Callback rule %d must target All origins or an origin in the list.", i+1)
		}
		for _, origin := range c.Origins {
			if rule.Origin == "" || rule.Origin == origin {
				unique[origin+rule.Endpoint] = struct{}{}
			}
		}
	}
	uris := make([]string, 0, len(unique))
	for uri := range unique {
		uris = append(uris, uri)
	}
	slices.Sort(uris)
	return uris, nil
}

var dnsLabel = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func validOrigin(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || raw != u.Scheme+"://"+u.Host {
		return false
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	authority := host
	if strings.Contains(host, ":") {
		if ip == nil {
			return false
		}
		authority = "[" + host + "]"
	} else if ip == nil {
		for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
			if !dnsLabel.MatchString(label) {
				return false
			}
		}
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return false
		}
		authority += ":" + port
	}
	if u.Host != authority {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" && (strings.EqualFold(host, "localhost") || ip.IsLoopback())
}

func validateEndpoint(raw string) error {
	u, err := url.ParseRequestURI(raw)
	if err != nil || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") ||
		strings.ContainsAny(raw, "#\\") || u.RequestURI() != raw || strings.ContainsFunc(raw, func(r rune) bool {
		return r <= ' ' || r >= 127
	}) {
		return errors.New("Enter a path starting with one slash, with an optional query and no fragment.")
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return errors.New("Enter a valid URL query string.")
	}
	for _, key := range []string{"code", "state", "iss", "error", "error_description", "error_uri"} {
		if query.Has(key) {
			return fmt.Errorf("The query parameter %q is reserved for the sign-in response.", key)
		}
	}
	return nil
}

func legacyCallback(raw string) (CallbackConfig, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return CallbackConfig{}, errors.New("invalid callback URL")
	}
	origin := u.Scheme + "://" + u.Host
	endpoint, ok := strings.CutPrefix(raw, origin)
	if !ok {
		return CallbackConfig{}, errors.New("callback URL cannot be split without changing it")
	}
	config := CallbackConfig{Origins: []string{origin}, Rules: []CallbackRule{{Origin: origin, Endpoint: endpoint}}}
	uris, err := config.RedirectURIs()
	if err != nil {
		return CallbackConfig{}, err
	}
	if uris[0] != raw {
		return CallbackConfig{}, errors.New("callback URL is not preserved exactly")
	}
	return config, nil
}
