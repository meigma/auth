package auth_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/http/auth"
)

func newMiddleware(t *testing.T, pipeline *authkit.Pipeline) *auth.Middleware {
	t.Helper()

	middleware, err := auth.NewMiddleware(pipeline)
	require.NoError(t, err)

	return middleware
}

func newTestPipeline(t *testing.T, decision authkit.Decision) *authkit.Pipeline {
	t.Helper()

	return newTestPipelineWithAuthorizer(t, testAuthorizer{
		can: func(context.Context, authkit.AuthorizationCheck) (authkit.Decision, error) {
			return decision, nil
		},
	})
}

func newTestPipelineWithAuthorizer(t *testing.T, authorizer authkit.Authorizer) *authkit.Pipeline {
	t.Helper()

	return newTestPipelineWithOptions(t, authkit.PipelineOptions{
		PrincipalAuthenticators: []authkit.PrincipalAuthenticator{allowPrincipalAuthenticator()},
		Authorizer:              authorizer,
	})
}

func newTestPipelineWithPrincipalAuthenticator(
	t *testing.T,
	authenticator authkit.PrincipalAuthenticator,
	authorizer authkit.Authorizer,
) *authkit.Pipeline {
	t.Helper()

	return newTestPipelineWithOptions(t, authkit.PipelineOptions{
		PrincipalAuthenticators: []authkit.PrincipalAuthenticator{authenticator},
		Authorizer:              authorizer,
	})
}

func newTestPipelineWithOptions(t *testing.T, opts authkit.PipelineOptions) *authkit.Pipeline {
	t.Helper()

	pipeline, err := authkit.NewPipeline(opts)
	require.NoError(t, err)

	return pipeline
}

func assertAuthenticationContext(ctx context.Context, t *testing.T) {
	t.Helper()

	authentication, ok := auth.AuthenticationFromContext(ctx)
	require.True(t, ok)
	assert.Equal(t, testAuthentication(), authentication)

	principal, ok := auth.PrincipalFromContext(ctx)
	require.True(t, ok)
	assert.Equal(t, testPrincipal(), principal)
}

func testAuthentication() authkit.Authentication {
	return authkit.Authentication{
		AuthenticatorName: "test",
		Principal:         testPrincipal(),
	}
}

func testPrincipal() authkit.Principal {
	return authkit.Principal{
		ID:          "principal_1",
		Kind:        authkit.PrincipalKindUser,
		DisplayName: "Ada Lovelace",
	}
}

func testResource(id string) authkit.Resource {
	return authkit.Resource{
		Type: "note",
		ID:   id,
	}
}
