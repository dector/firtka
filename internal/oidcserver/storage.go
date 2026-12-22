package oidcserver

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"errors"
	"log"
	"slices"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/dector/firtka/internal/ephemeral"
)

const (
	requestTTL = 5 * time.Minute
	codeTTL    = time.Minute
	accessTTL  = 5 * time.Minute
)

var errUnsupported = errors.New("not supported by the demo issuer")

type identity struct{ uid, subject, username string }

type authRequest struct {
	oidc.AuthRequest
	id            string
	browser       string
	user          identity
	authTime      time.Time
	signInVersion int64
}

func (r authRequest) GetID() string          { return r.id }
func (r authRequest) GetACR() string         { return "" }
func (r authRequest) GetAMR() []string       { return []string{"pwd"} }
func (r authRequest) GetAudience() []string  { return []string{r.ClientID} }
func (r authRequest) GetAuthTime() time.Time { return r.authTime }
func (r authRequest) GetClientID() string    { return r.ClientID }
func (r authRequest) GetCodeChallenge() *oidc.CodeChallenge {
	return &oidc.CodeChallenge{Challenge: r.CodeChallenge, Method: r.CodeChallengeMethod}
}
func (r authRequest) GetNonce() string                   { return r.Nonce }
func (r authRequest) GetRedirectURI() string             { return r.RedirectURI }
func (r authRequest) GetResponseType() oidc.ResponseType { return r.ResponseType }
func (r authRequest) GetResponseMode() oidc.ResponseMode { return r.ResponseMode }
func (r authRequest) GetScopes() []string                { return r.Scopes }
func (r authRequest) GetState() string                   { return r.State }
func (r authRequest) GetSubject() string                 { return r.user.subject }
func (r authRequest) Done() bool                         { return r.user.subject != "" }

type accessGrant struct {
	user            identity
	profile         bool
	clientID        string
	userInfoVersion int64
}

type tokenExchangeKey struct{}

type tokenExchange struct {
	requestID, userUID, clientID string
}

type storage struct {
	services  ServiceStore
	users     UserStore
	loginPath string
	key       *rsa.PrivateKey
	kid       string
	pending   ephemeral.Store[authRequest]
	approved  ephemeral.Store[authRequest]
	codes     ephemeral.Store[authRequest]
	access    ephemeral.Store[accessGrant]
}

var _ op.Storage = (*storage)(nil)

func (s *storage) CreateAuthRequest(ctx context.Context, req *oidc.AuthRequest, _ string) (op.AuthRequest, error) {
	if req.CodeChallengeMethod != oidc.CodeChallengeMethodS256 || len(req.CodeChallenge) != 43 {
		return nil, oidc.ErrInvalidRequest().WithDescription("S256 PKCE is required")
	}
	if req.ResponseMode != "" && req.ResponseMode != oidc.ResponseModeQuery {
		return nil, oidc.ErrInvalidRequest().WithDescription("only query response mode is supported")
	}
	if !slices.Contains(req.Scopes, oidc.ScopeOpenID) {
		return nil, oidc.ErrInvalidScope().WithDescription("openid scope is required")
	}
	for _, scope := range req.Scopes {
		if scope != oidc.ScopeOpenID && scope != oidc.ScopeProfile {
			return nil, oidc.ErrInvalidScope().WithDescription("only openid and profile scopes are supported")
		}
	}
	browser, _ := ctx.Value(browserKey{}).(string)
	if browser == "" {
		return nil, errors.New("missing browser binding")
	}
	registered, err := s.lookupClient(ctx, req.ClientID)
	if err != nil || !slices.Contains(registered.redirectURIs, req.RedirectURI) {
		return nil, unavailableService()
	}
	r := authRequest{AuthRequest: *req, id: rand.Text(), browser: browser, signInVersion: registered.signInVersion}
	s.pending.Put(r.id, r, requestTTL)
	return r, nil
}

func (s *storage) clientForRequest(ctx context.Context, req authRequest) (client, bool) {
	registered, err := s.lookupClient(ctx, req.ClientID)
	return registered, err == nil && registered.signInVersion == req.signInVersion && slices.Contains(registered.redirectURIs, req.RedirectURI)
}

func unavailableService() *oidc.Error {
	return oidc.ErrInvalidRequestRedirectURI().WithDescription("the service or callback is no longer available")
}

func (s *storage) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	if req, ok := s.pending.Get(id); ok {
		if _, current := s.clientForRequest(ctx, req); current {
			return req, nil
		}
	}
	return nil, errors.New("authorization request expired or unknown")
}

func (s *storage) SaveAuthCode(ctx context.Context, id, code string) error {
	req, ok := s.approved.Take(id)
	if !ok {
		return errors.New("authorization request was not approved")
	}
	if _, current := s.clientForRequest(ctx, req); !current {
		return unavailableService()
	}
	if !s.userCanAccess(ctx, req.user, req.ClientID) {
		return oidc.ErrAccessDenied()
	}
	s.codes.Put(code, req, codeTTL)
	return nil
}

func (s *storage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	// Consume atomically so concurrent exchanges cannot reuse a code.
	if req, ok := s.codes.Take(code); ok {
		if _, current := s.clientForRequest(ctx, req); current && s.userCanAccess(ctx, req.user, req.ClientID) {
			return req, nil
		}
	}
	return nil, oidc.ErrInvalidGrant()
}

func (s *storage) DeleteAuthRequest(ctx context.Context, id string) error {
	s.pending.Take(id)
	s.approved.Take(id)
	// The provider finalizes the code exchange here, after creating both tokens.
	if exchange, ok := ctx.Value(tokenExchangeKey{}).(*tokenExchange); ok && exchange.requestID == id {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		if err := s.users.RecordServiceSignIn(ctx, exchange.userUID, exchange.clientID, time.Now()); err != nil {
			log.Printf("Could not record service sign-in: %v", err)
		}
	}
	return nil
}

func (s *storage) CreateAccessToken(ctx context.Context, request op.TokenRequest) (string, time.Time, error) {
	req, ok := request.(authRequest)
	if !ok {
		return "", time.Time{}, errUnsupported
	}
	registered, current := s.clientForRequest(ctx, req)
	if !current || !s.userCanAccess(ctx, req.user, req.ClientID) {
		return "", time.Time{}, oidc.ErrInvalidGrant()
	}
	id := rand.Text()
	s.access.Put(id, accessGrant{
		user: req.user, profile: slices.Contains(req.Scopes, oidc.ScopeProfile),
		clientID: req.ClientID, userInfoVersion: registered.userInfoVersion,
	}, accessTTL)
	if exchange, ok := ctx.Value(tokenExchangeKey{}).(*tokenExchange); ok {
		*exchange = tokenExchange{requestID: req.id, userUID: req.user.uid, clientID: req.ClientID}
	}
	return id, time.Now().Add(accessTTL), nil
}

func (s *storage) lookupClient(ctx context.Context, id string) (client, error) {
	service, secret, err := s.services.Lookup(ctx, id)
	if err != nil {
		return client{}, errors.New("service lookup failed")
	}
	redirectURIs, err := service.Callbacks.RedirectURIs()
	if err != nil {
		return client{}, err
	}
	return client{
		id: id, name: service.Name, secret: secret, redirectURIs: redirectURIs, loginPath: s.loginPath,
		signInVersion: service.SignInVersion, userInfoVersion: service.UserInfoVersion,
	}, nil
}

func (s *storage) GetClientByClientID(ctx context.Context, id string) (op.Client, error) {
	registered, err := s.lookupClient(ctx, id)
	if err != nil {
		return nil, unavailableService()
	}
	return registered, nil
}

func (s *storage) AuthorizeClientIDSecret(ctx context.Context, id, secret string) error {
	registered, err := s.lookupClient(ctx, id)
	if err != nil || subtle.ConstantTimeCompare([]byte(secret), []byte(registered.secret)) != 1 {
		return errors.New("invalid client credentials")
	}
	return nil
}

func (*storage) SetUserinfoFromScopes(context.Context, *oidc.UserInfo, string, string, []string) error {
	return nil
}
func (s *storage) SetUserinfoFromToken(ctx context.Context, info *oidc.UserInfo, id, subject, _ string) error {
	grant, ok := s.access.Get(id)
	if !ok || grant.user.subject != subject {
		return errors.New("invalid access token")
	}
	version, err := s.services.UserInfoVersion(ctx, grant.clientID)
	if err != nil || version != grant.userInfoVersion || !s.userCanAccess(ctx, grant.user, grant.clientID) {
		return errors.New("invalid access token")
	}
	info.Subject = subject
	if grant.profile {
		info.PreferredUsername = grant.user.username
	}
	return nil
}

func (s *storage) userCanAccess(ctx context.Context, user identity, clientID string) bool {
	allowed, err := s.users.CanAccessService(ctx, user.uid, clientID)
	return err == nil && allowed
}

func (s *storage) SigningKey(context.Context) (op.SigningKey, error) {
	return key{s.kid, s.key}, nil
}
func (*storage) SignatureAlgorithms(context.Context) ([]jose.SignatureAlgorithm, error) {
	return []jose.SignatureAlgorithm{jose.RS256}, nil
}
func (s *storage) KeySet(context.Context) ([]op.Key, error) {
	return []op.Key{key{s.kid, &s.key.PublicKey}}, nil
}

type key struct {
	id    string
	value any
}

func (k key) ID() string                                  { return k.id }
func (k key) Key() any                                    { return k.value }
func (key) Algorithm() jose.SignatureAlgorithm            { return jose.RS256 }
func (k key) SignatureAlgorithm() jose.SignatureAlgorithm { return k.Algorithm() }
func (key) Use() string                                   { return "sig" }

func (*storage) Health(context.Context) error { return nil }
func (*storage) CreateAccessAndRefreshTokens(context.Context, op.TokenRequest, string) (string, string, time.Time, error) {
	return "", "", time.Time{}, errUnsupported
}
func (*storage) TokenRequestByRefreshToken(context.Context, string) (op.RefreshTokenRequest, error) {
	return nil, op.ErrInvalidRefreshToken
}
func (*storage) GetRefreshTokenInfo(context.Context, string, string) (string, string, error) {
	return "", "", op.ErrInvalidRefreshToken
}
func (*storage) TerminateSession(context.Context, string, string) error { return errUnsupported }
func (*storage) RevokeToken(context.Context, string, string, string) *oidc.Error {
	return oidc.ErrInvalidRequest().WithDescription("revocation is not supported by the demo issuer")
}
func (*storage) SetIntrospectionFromToken(context.Context, *oidc.IntrospectionResponse, string, string, string) error {
	return errUnsupported
}
func (*storage) GetPrivateClaimsFromScopes(context.Context, string, string, []string) (map[string]any, error) {
	return nil, nil
}
func (*storage) GetKeyByIDAndClientID(context.Context, string, string) (*jose.JSONWebKey, error) {
	return nil, errUnsupported
}
func (*storage) ValidateJWTProfileScopes(context.Context, string, []string) ([]string, error) {
	return nil, errUnsupported
}
