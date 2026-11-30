package manager

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/tinfoilsh/confidential-model-router/config"
)

type backendTarget struct{ model, host string }

// Published once at startup; never mutated or serialized.
type backendCredentials map[backendTarget]string

type backendCredentialsKey struct{}
type originalIdentityKey struct{}
type backendRequestCredentials struct {
	credentials backendCredentials
	model       string
}

func loadBackendCredentials(cfg *config.Config) (backendCredentials, error) {
	credentials := make(backendCredentials)
	values := make(map[string]string)
	for model, c := range cfg.Models {
		if c.BackendAuthEnv == "" {
			continue
		}
		if len(c.Hostnames) == 0 {
			return nil, fmt.Errorf("model %s: backend_auth_env requires an enclave hostname", model)
		}
		value, ok := values[c.BackendAuthEnv]
		if !ok {
			value = os.Getenv(c.BackendAuthEnv)
			if value == "" || strings.TrimSpace(value) != value || len(value) > 512 || strings.IndexFunc(value, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
				return nil, fmt.Errorf("model %s: backend_auth_env %s must contain a nonempty bearer credential", model, c.BackendAuthEnv)
			}
			values[c.BackendAuthEnv] = value
		}
		for _, host := range c.Hostnames {
			u, err := url.Parse("https://" + host)
			if err != nil || u.Host != host || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
				return nil, fmt.Errorf("model %s: invalid backend_auth_env target hostname", model)
			}
			credentials[backendTarget{model, host}] = "Bearer " + value
		}
	}
	return credentials, nil
}

func (c backendCredentials) hasModel(model string) bool {
	for target := range c {
		if target.model == model {
			return true
		}
	}
	return false
}

func withBackendCredentials(ctx context.Context, credentials backendCredentials, model string) context.Context {
	return context.WithValue(ctx, backendCredentialsKey{}, backendRequestCredentials{credentials, model})
}

func withOriginalIdentity(ctx context.Context, authorization string) context.Context {
	if _, ok := ctx.Value(originalIdentityKey{}).(string); ok {
		return ctx
	}
	return context.WithValue(ctx, originalIdentityKey{}, authorization)
}

func applyBackendAuthorization(req *http.Request) {
	state, ok := req.Context().Value(backendCredentialsKey{}).(backendRequestCredentials)
	if !ok || req.URL.Scheme != "https" {
		return
	}
	if authorization := state.credentials[backendTarget{state.model, req.URL.Host}]; authorization != "" {
		req.Header.Set("Authorization", authorization)
		return
	}
	// A model with scoped credentials has one for each backend host of the
	// image. A host with none is not one of them, and the caller's own
	// credential must not go to it.
	if state.credentials.hasModel(state.model) {
		req.Header.Del("Authorization")
	}
}

// AuthorizationProvider supplies a caller credential for internal dispatches.
// Scoped backend credentials replace it on the wire; billing keeps the original.
type AuthorizationProvider interface {
	Authorization(context.Context) (string, error)
}

type authorizationProviderKey struct{}

func WithAuthorizationProvider(ctx context.Context, provider AuthorizationProvider) context.Context {
	return context.WithValue(ctx, authorizationProviderKey{}, provider)
}

func authorizationFromContext(ctx context.Context) (string, bool, error) {
	provider, ok := ctx.Value(authorizationProviderKey{}).(AuthorizationProvider)
	if !ok {
		return "", false, nil
	}
	authorization, err := provider.Authorization(ctx)
	if err != nil {
		return "", true, err
	}
	return authorization, true, nil
}

type backendAuthTripper struct{ base http.RoundTripper }

func (t *backendAuthTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	out := req.Clone(req.Context())
	if authorization, ok, err := authorizationFromContext(out.Context()); err != nil {
		return nil, fmt.Errorf("resolve delegated authorization: %w", err)
	} else if ok {
		out.Header.Set("Authorization", authorization)
	}
	applyBackendAuthorization(out)
	return t.base.RoundTrip(out)
}
