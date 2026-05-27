package role_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/access/jwt"
	"github.com/meigma/authkit/access/middleware"
	"github.com/meigma/authkit/authz/role"
	"github.com/meigma/authkit/http/auth"
	"github.com/meigma/authkit/internal/authtest"
	authkitmocks "github.com/meigma/authkit/mocks/authkit"
	"github.com/meigma/authkit/store/memory"
)

const (
	testAction      = "notes:read"
	testPrincipalID = "principal_1"
	testRoleID      = "notes-reader"
)

func TestNewAuthorizerValidatesResolver(t *testing.T) {
	authorizer, err := role.NewAuthorizer(nil)

	require.Error(t, err)
	assert.Nil(t, authorizer)
}

func TestAuthorizerCan(t *testing.T) {
	resolverErr := errors.New("resolver failed")

	tests := []struct {
		name        string
		setupMock   func(resolver *authkitmocks.PrincipalActionResolver)
		check       authkit.AuthorizationCheck
		assertError func(t *testing.T, err error)
		want        authkit.Decision
	}{
		{
			name: "allows granted action",
			setupMock: func(resolver *authkitmocks.PrincipalActionResolver) {
				resolver.EXPECT().ResolvePrincipalActions(mock.Anything, testPrincipalID).
					Return([]string{"notes:write", testAction}, nil)
			},
			check: testCheck(),
			assertError: func(t *testing.T, err error) {
				require.NoError(t, err)
			},
			want: authkit.Decision{Allowed: true},
		},
		{
			name: "denies ungranted action",
			setupMock: func(resolver *authkitmocks.PrincipalActionResolver) {
				resolver.EXPECT().ResolvePrincipalActions(mock.Anything, testPrincipalID).
					Return([]string{"notes:write"}, nil)
			},
			check: testCheck(),
			assertError: func(t *testing.T, err error) {
				require.NoError(t, err)
			},
			want: authkit.Decision{
				Allowed: false,
				Reason:  "action not granted",
			},
		},
		{
			name:      "rejects missing principal ID",
			setupMock: func(_ *authkitmocks.PrincipalActionResolver) {},
			check: authkit.AuthorizationCheck{
				Action: testAction,
			},
			assertError: func(t *testing.T, err error) {
				require.ErrorContains(t, err, "principal ID is required")
			},
		},
		{
			name:      "rejects missing action",
			setupMock: func(_ *authkitmocks.PrincipalActionResolver) {},
			check: authkit.AuthorizationCheck{
				Principal: testPrincipal(),
			},
			assertError: func(t *testing.T, err error) {
				require.ErrorContains(t, err, "action is required")
			},
		},
		{
			name: "propagates resolver error",
			setupMock: func(resolver *authkitmocks.PrincipalActionResolver) {
				resolver.EXPECT().ResolvePrincipalActions(mock.Anything, testPrincipalID).
					Return(nil, resolverErr)
			},
			check: testCheck(),
			assertError: func(t *testing.T, err error) {
				require.ErrorIs(t, err, resolverErr)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolver := authkitmocks.NewPrincipalActionResolver(t)
			tt.setupMock(resolver)
			authorizer, err := role.NewAuthorizer(resolver)
			require.NoError(t, err)

			decision, err := authorizer.Can(context.Background(), tt.check)

			tt.assertError(t, err)
			assert.Equal(t, tt.want, decision)
		})
	}
}

func TestAuthorizerRespectsContextCancellation(t *testing.T) {
	resolver := authkitmocks.NewPrincipalActionResolver(t)
	authorizer, err := role.NewAuthorizer(resolver)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	decision, err := authorizer.Can(ctx, testCheck())

	require.ErrorIs(t, err, context.Canceled)
	assert.Empty(t, decision)
}

func TestAuthorizerAllowsHTTPMiddlewareThroughAccessJWT(t *testing.T) {
	ctx := context.Background()
	store := memory.NewStore()
	principal, err := store.CreatePrincipal(ctx, authkit.CreatePrincipalRequest{
		Kind:        authkit.PrincipalKindUser,
		DisplayName: "Ada Lovelace",
	})
	require.NoError(t, err)
	_, err = store.CreateRole(ctx, authkit.CreateRoleRequest{
		ID:          testRoleID,
		DisplayName: "Notes reader",
	})
	require.NoError(t, err)
	require.NoError(t, store.GrantRoleAction(ctx, authkit.GrantRoleActionRequest{
		RoleID: testRoleID,
		Action: testAction,
	}))
	require.NoError(t, store.AssignPrincipalRole(ctx, authkit.AssignPrincipalRoleRequest{
		PrincipalID: principal.ID,
		RoleID:      testRoleID,
	}))
	issuer, verifier := authtest.NewAccessJWTIssuerAndVerifier(t)
	issued, err := issuer.IssueToken(ctx, jwt.IssueRequest{
		PrincipalID: principal.ID,
	})
	require.NoError(t, err)
	authenticator, err := middleware.NewAuthenticator(verifier, store)
	require.NoError(t, err)
	authorizer, err := role.NewAuthorizer(store)
	require.NoError(t, err)
	pipeline, err := authkit.NewPipeline(authkit.PipelineOptions{
		PrincipalAuthenticators: []authkit.PrincipalAuthenticator{authenticator},
		Authorizer:              authorizer,
	})
	require.NoError(t, err)
	middleware, err := auth.NewMiddleware(pipeline)
	require.NoError(t, err)
	handler := middleware.RequireFunc(testAction, func(req *http.Request) (authkit.Resource, error) {
		return authkit.Resource{
			Type: "note",
			ID:   req.PathValue("noteID"),
		}, nil
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	mux := http.NewServeMux()
	mux.Handle("GET /notes/{noteID}", handler)
	req := httptest.NewRequest(http.MethodGet, "/notes/42", nil)
	req.Header.Set("Authorization", "Bearer "+issued.JWT)

	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, req)

	assert.Equal(t, http.StatusNoContent, recorder.Code)
}

func testCheck() authkit.AuthorizationCheck {
	return authkit.AuthorizationCheck{
		Principal: testPrincipal(),
		Action:    testAction,
	}
}

func testPrincipal() authkit.Principal {
	return authkit.Principal{
		ID:          testPrincipalID,
		Kind:        authkit.PrincipalKindUser,
		DisplayName: "Ada Lovelace",
	}
}
