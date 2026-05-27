package compose_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/access/jwt"
	"github.com/meigma/authkit/http/auth"
	"github.com/meigma/authkit/http/compose"
	authkitmocks "github.com/meigma/authkit/mocks/authkit"
	"github.com/meigma/authkit/store/memory"
)

func TestNewHTTPValidatesInputs(t *testing.T) {
	boom := errors.New("boom")
	tests := []struct {
		name      string
		setupOpts func(t *testing.T) compose.HTTPOptions
		want      string
		wantIs    error
	}{
		{
			name: "requires at least one principal authenticator",
			setupOpts: func(t *testing.T) compose.HTTPOptions {
				t.Helper()
				return compose.HTTPOptions{
					Authorizer: authkitmocks.NewAuthorizer(t),
				}
			},
			want: "compose: at least one principal authenticator is required",
		},
		{
			name: "rejects nil principal authenticator spec",
			setupOpts: func(t *testing.T) compose.HTTPOptions {
				t.Helper()
				return compose.HTTPOptions{
					PrincipalAuthenticators: []compose.PrincipalAuthenticatorSpec{nil},
					Authorizer:              authkitmocks.NewAuthorizer(t),
				}
			},
			want: "compose: principal authenticator spec 0 is required",
		},
		{
			name: "wraps principal authenticator build errors",
			setupOpts: func(t *testing.T) compose.HTTPOptions {
				t.Helper()
				return compose.HTTPOptions{
					PrincipalAuthenticators: []compose.PrincipalAuthenticatorSpec{
						func() (authkit.PrincipalAuthenticator, error) {
							return nil, boom
						},
					},
					Authorizer: authkitmocks.NewAuthorizer(t),
				}
			},
			want:   "compose: build principal authenticator 0: boom",
			wantIs: boom,
		},
		{
			name: "rejects nil built principal authenticator",
			setupOpts: func(t *testing.T) compose.HTTPOptions {
				t.Helper()
				return compose.HTTPOptions{
					PrincipalAuthenticators: []compose.PrincipalAuthenticatorSpec{
						func() (authkit.PrincipalAuthenticator, error) {
							var authenticator authkit.PrincipalAuthenticator

							return authenticator, nil
						},
					},
					Authorizer: authkitmocks.NewAuthorizer(t),
				}
			},
			want: "compose: principal authenticator 0 built nil authenticator",
		},
		{
			name: "wraps missing authorizer error",
			setupOpts: func(t *testing.T) compose.HTTPOptions {
				t.Helper()
				authenticator := authkitmocks.NewPrincipalAuthenticator(t)
				return compose.HTTPOptions{
					PrincipalAuthenticators: []compose.PrincipalAuthenticatorSpec{
						func() (authkit.PrincipalAuthenticator, error) {
							return authenticator, nil
						},
					},
				}
			},
			want: "compose: create pipeline: authkit: authorizer is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := compose.NewHTTP(tt.setupOpts(t))

			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
			if tt.wantIs != nil {
				assert.ErrorIs(t, err, tt.wantIs)
			}
		})
	}
}

func TestNewHTTPWithAccessJWTAuthenticatesPrincipals(t *testing.T) {
	ctx := context.Background()
	store := memory.NewStore()
	principal, err := store.CreatePrincipal(ctx, authkit.CreatePrincipalRequest{
		Kind:        authkit.PrincipalKindService,
		DisplayName: "paste service",
	})
	require.NoError(t, err)
	issuer, verifier := newAccessJWTIssuerAndVerifier(t)
	issued, err := issuer.IssueToken(ctx, jwt.IssueRequest{
		PrincipalID: principal.ID,
	})
	require.NoError(t, err)
	kit, err := compose.NewHTTP(compose.HTTPOptions{
		PrincipalAuthenticators: []compose.PrincipalAuthenticatorSpec{
			compose.AccessJWT(verifier, store),
		},
		Authorizer: authkitmocks.NewAuthorizer(t),
	})
	require.NoError(t, err)

	authentication, err := kit.Pipeline.Authenticate(ctx, requestWithBearer(issued.JWT))

	require.NoError(t, err)
	assert.Equal(t, principal.ID, authentication.Principal.ID)
}

func TestNewHTTPPreservesPrincipalAuthenticatorOrder(t *testing.T) {
	first := authkitmocks.NewPrincipalAuthenticator(t)
	first.EXPECT().
		AuthenticatePrincipal(mock.Anything, mock.Anything).
		Return(nil, fmt.Errorf("%w: first denies", authkit.ErrUnauthenticated)).
		Once()

	second := authkitmocks.NewPrincipalAuthenticator(t)
	second.EXPECT().Name().Return("second")
	second.EXPECT().
		AuthenticatePrincipal(mock.Anything, mock.Anything).
		Return(&authkit.PrincipalAuthentication{
			Principal: authkit.Principal{
				ID:   "principal_second",
				Kind: authkit.PrincipalKindService,
			},
		}, nil).
		Once()

	kit, err := compose.NewHTTP(compose.HTTPOptions{
		PrincipalAuthenticators: []compose.PrincipalAuthenticatorSpec{
			func() (authkit.PrincipalAuthenticator, error) {
				return first, nil
			},
			func() (authkit.PrincipalAuthenticator, error) {
				return second, nil
			},
		},
		Authorizer: authkitmocks.NewAuthorizer(t),
	})
	require.NoError(t, err)

	authentication, err := kit.Pipeline.Authenticate(
		context.Background(),
		httptest.NewRequest(http.MethodGet, "/", nil),
	)

	require.NoError(t, err)
	assert.Equal(t, "second", authentication.AuthenticatorName)
	assert.Equal(t, "principal_second", authentication.Principal.ID)
}

func TestNewHTTPReturnsUsableMiddleware(t *testing.T) {
	authenticator := authkitmocks.NewPrincipalAuthenticator(t)
	authenticator.EXPECT().Name().Return("test")
	authenticator.EXPECT().
		AuthenticatePrincipal(mock.Anything, mock.Anything).
		Return(&authkit.PrincipalAuthentication{
			Principal: authkit.Principal{
				ID:   "principal_test",
				Kind: authkit.PrincipalKindService,
			},
		}, nil)

	kit, err := compose.NewHTTP(compose.HTTPOptions{
		PrincipalAuthenticators: []compose.PrincipalAuthenticatorSpec{
			func() (authkit.PrincipalAuthenticator, error) {
				return authenticator, nil
			},
		},
		Authorizer: authkitmocks.NewAuthorizer(t),
	})
	require.NoError(t, err)

	var principal authkit.Principal
	var ok bool
	handler := kit.Middleware.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		principal, ok = auth.PrincipalFromContext(req.Context())

		_, _ = w.Write([]byte(principal.ID))
	}))
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))

	assert.Equal(t, http.StatusOK, recorder.Code)
	require.True(t, ok)
	assert.Equal(t, "principal_test", recorder.Body.String())
}

func TestNewHTTPAppliesMiddlewareOptions(t *testing.T) {
	authenticator := authkitmocks.NewPrincipalAuthenticator(t)
	authenticator.EXPECT().
		AuthenticatePrincipal(mock.Anything, mock.Anything).
		Return(nil, fmt.Errorf("%w: deny", authkit.ErrUnauthenticated))

	kit, err := compose.NewHTTP(compose.HTTPOptions{
		PrincipalAuthenticators: []compose.PrincipalAuthenticatorSpec{
			func() (authkit.PrincipalAuthenticator, error) {
				return authenticator, nil
			},
		},
		Authorizer: authkitmocks.NewAuthorizer(t),
		MiddlewareOptions: []auth.Option{
			auth.WithErrorRenderer(func(w http.ResponseWriter, _ *http.Request, _ error) {
				http.Error(w, "custom auth error", http.StatusTeapot)
			}),
		},
	})
	require.NoError(t, err)

	handler := kit.Middleware.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))

	assert.Equal(t, http.StatusTeapot, recorder.Code)
	assert.Contains(t, recorder.Body.String(), "custom auth error")
}

func TestAccessJWTSpecWrapsConstructorErrors(t *testing.T) {
	_, verifier := newAccessJWTIssuerAndVerifier(t)
	store := memory.NewStore()

	tests := []struct {
		name string
		spec compose.PrincipalAuthenticatorSpec
		want string
	}{
		{
			name: "verifier is required",
			spec: compose.AccessJWT(nil, store),
			want: "compose: build principal authenticator 0: middleware: verifier is required",
		},
		{
			name: "principal finder is required",
			spec: compose.AccessJWT(verifier, nil),
			want: "compose: build principal authenticator 0: middleware: principal finder is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := compose.NewHTTP(compose.HTTPOptions{
				PrincipalAuthenticators: []compose.PrincipalAuthenticatorSpec{tt.spec},
				Authorizer:              authkitmocks.NewAuthorizer(t),
			})

			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
		})
	}
}
