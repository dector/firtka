# Integrate a service with Firtka

Firtka is an OpenID Connect (OIDC) provider. An admin registers the service in Firtka, and the service uses its own backend to complete sign-in and manage its users’ sessions.

## 1. Register the service in Firtka

1. Sign in as a Firtka admin at `<issuer>/admin/services` and choose **New service**. Keep any path prefix in the issuer URL.
2. Enter a **Display name**, such as `Example App`.
3. Under **Allowed origins**, enter the service’s origin, such as `https://app.example.com`. Include the scheme and any port, but no path, trailing slash, query, or fragment. Use HTTPS except for local development on loopback, such as `http://localhost:3000`.
4. Add a **Callback rule** with the path your service handles, such as `/auth/callback`. Use **All origins** to apply the rule to every listed origin, or select a specific origin. In this example the registered redirect URI is `https://app.example.com/auth/callback`. Your app must use that exact URI, including any port, trailing slash, or fixed query you registered.
5. Choose **Create service**. Copy the **Issuer URL**, **Client ID**, **Client secret**, and **Callback URLs** from the confirmation page. The secret is only shown once. Store it in the service’s backend secret store, not in browser code or source control.

Creating a service does not automatically grant users access. For an existing user, look up their UID and grant access to this client ID on the Firtka host:

```sh
firtka ctl users lookup USERNAME
firtka ctl access grant UID CLIENT_ID
```

If running from the repository, use `go run ./cmd/cli` in place of `firtka`. The CLI must use the same database as the running server (the same `FIRTKA_DATABASE_PATH`, if set). Global admins and users with an all-services grant already have access. Test with a non-admin account to verify the per-service grant.

## 2. Add “Sign in with Firtka” to the external service

### Use the Go client

`github.com/dector/firtka/client` handles OIDC discovery, the sign-in redirect, and callback verification. Your app still owns its routes, accounts, sessions, and logout.

Once the module is available on GitHub, add the client to your app:

```sh
go get github.com/dector/firtka/client
```

To use a local checkout instead, run:

```sh
go mod edit -require=github.com/dector/firtka@v0.0.0 -replace=github.com/dector/firtka=/absolute/path/to/firtka
```

Register the routes at startup. Set the issuer, client ID, and client secret from your backend configuration, and use the exact registered redirect URL. Run `go mod tidy` after adding the import.

```go
package web

import (
	"context"
	"net/http"
	"os"

	"github.com/dector/firtka/client"
)

func registerFirtka(ctx context.Context, mux *http.ServeMux,
	startSession func(http.ResponseWriter, *http.Request, client.Identity),
) error {
	auth, err := client.New(ctx, client.Config{
		IssuerURL:    os.Getenv("FIRTKA_ISSUER_URL"),
		ClientID:     os.Getenv("FIRTKA_CLIENT_ID"),
		ClientSecret: os.Getenv("FIRTKA_CLIENT_SECRET"),
		RedirectURL:  "https://app.example.com/auth/callback",
		FetchProfile: true, // Optional: fetch the display username.
	})
	if err != nil {
		return err
	}

	mux.HandleFunc("GET /login", auth.Login)
	mux.HandleFunc("GET /auth/callback", func(w http.ResponseWriter, r *http.Request) {
		id, err := auth.Complete(w, r)
		if err != nil {
			http.Error(w, "Sign-in failed. Please try again.", http.StatusBadRequest)
			return
		}
		// App code: look up the account by (id.Issuer, id.Subject), then start a session.
		startSession(w, r, id)
	})
	return nil
}
```

Reuse the same client instance for both routes. Pending sign-ins are stored in memory, so if you run multiple replicas, route each browser's callback to the replica that started its sign-in. `Identity.Username` is for display, not account lookup.

See the [Go sample](../sample/basic/service.go) for an example that creates an app session after sign-in.

### Use another OIDC library

Use an OIDC library that supports a confidential web client with these settings:

| Setting | Value |
| --- | --- |
| Issuer | The exact **Issuer URL** from Firtka, including any path prefix |
| Client ID and secret | The values generated when you registered the service |
| Redirect URI | An exact registered callback URL, e.g. `https://app.example.com/auth/callback` |
| Flow | Authorization Code (`response_type=code`), with the callback parameters in the query string |
| PKCE | Required, `S256` |
| Token endpoint authentication | `client_secret_basic` (HTTP Basic, sent by the backend) |
| Scopes | `openid` is required; add `profile` for `preferred_username` |

Use OIDC discovery at `<issuer>/.well-known/openid-configuration` rather than hard-coding the authorization, token, UserInfo, or signing-key endpoints. Both the user’s browser and your backend need to reach the issuer. Firtka currently accepts loopback issuer URLs or HTTPS `.ts.net` issuer URLs. A loopback issuer is for local development, not for browsers or backends on other machines. This restriction is for the issuer; the service callback can use another HTTPS domain.

1. **Start sign-in.** Generate a fresh `state`, `nonce`, and PKCE verifier. Keep them in a short-lived sign-in record tied to that browser. Redirect to Firtka with `state`, `nonce`, and the `S256` challenge. The user enters their Firtka credentials on Firtka, not in your service.
2. **Handle the callback.** Match `state` to the browser’s pending sign-in and consume it once. If Firtka returns an error, stop the flow. Otherwise, exchange the code from your backend using the same redirect URI, the original PKCE verifier, and HTTP Basic client authentication.
3. **Verify the identity.** Have your library validate the ID token signature, issuer, audience, and expiration against your configured issuer and client ID. Check that the token’s `nonce` matches and its `sub` is nonempty. Use `(iss, sub)` as the account key, not the display username. If you need `preferred_username`, request `profile` and call UserInfo with the access token; verify that its `sub` matches the ID token before using the profile.
4. **Create your own session.** After verification, sign the user into your service with a session cookie. Firtka does not issue refresh tokens or support OIDC logout. Clearing your service’s session does not sign the user out of Firtka, and revoking a Firtka grant does not clear a session your service already issued.

### Copy-paste sign-in button

Replace `%FIRTKA_LOGIN%` with your app’s own route that starts Firtka sign-in, such as `/login`. Don’t use the callback URL. The logo is embedded, so no separate image or JavaScript is needed.

```html
<a href="%FIRTKA_LOGIN%" style="display:inline-flex;align-items:center;gap:8px;
  padding:10px 14px;border:1px solid #444;border-radius:8px;
  background:#1b1b1b;color:#fff;text-decoration:none;
  font:600 16px system-ui,sans-serif;">
  <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20"
       viewBox="0 0 20 20" fill="none" stroke="#ffc174"
       stroke-width="1.25" stroke-linejoin="round"
       aria-hidden="true" focusable="false">
    <path d="M3 4L8.5 5.5V16L3 17.5V4Z"/>
    <path d="M17 4L11.5 5.5V16L17 17.5V4Z"/>
  </svg>
  Enter with Firtka
</a>
```
