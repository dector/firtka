package oidcserver

import (
	"net/url"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

type client struct {
	id, secret, loginPath          string
	redirectURIs                   []string
	signInVersion, userInfoVersion int64
}

func (c client) GetID() string                                          { return c.id }
func (c client) RedirectURIs() []string                                 { return c.redirectURIs }
func (client) PostLogoutRedirectURIs() []string                         { return nil }
func (client) ApplicationType() op.ApplicationType                      { return op.ApplicationTypeWeb }
func (client) AuthMethod() oidc.AuthMethod                              { return oidc.AuthMethodBasic }
func (client) ResponseTypes() []oidc.ResponseType                       { return []oidc.ResponseType{oidc.ResponseTypeCode} }
func (client) GrantTypes() []oidc.GrantType                             { return []oidc.GrantType{oidc.GrantTypeCode} }
func (c client) LoginURL(id string) string                              { return c.loginPath + "?id=" + url.QueryEscape(id) }
func (client) AccessTokenType() op.AccessTokenType                      { return op.AccessTokenTypeBearer }
func (client) IDTokenLifetime() time.Duration                           { return 5 * time.Minute }
func (client) DevMode() bool                                            { return false }
func (client) RestrictAdditionalIdTokenScopes() func([]string) []string { return noAdditionalScopes }
func (client) RestrictAdditionalAccessTokenScopes() func([]string) []string {
	return noAdditionalScopes
}
func (client) IsScopeAllowed(string) bool           { return false }
func (client) IDTokenUserinfoClaimsAssertion() bool { return false }
func (client) ClockSkew() time.Duration             { return 0 }

func noAdditionalScopes([]string) []string { return nil }
