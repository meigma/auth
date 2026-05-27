package auth_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/http/auth"
	authkitmocks "github.com/meigma/authkit/mocks/authkit"
)

const testAuthenticatorName = "test"

func newMiddleware(t *testing.T, pipeline *authkit.Pipeline) *auth.Middleware {
	t.Helper()

	middleware, err := auth.NewMiddleware(pipeline)
	require.NoError(t, err)

	return middleware
}

// newTestPipelineWithAuthorizer composes a pipeline with an allow-everything principal
// authenticator and the supplied authorizer.
func newTestPipelineWithAuthorizer(t *testing.T, authorizer authkit.Authorizer) *authkit.Pipeline {
	t.Helper()

	return newTestPipelineWithPrincipalAuthenticator(t, newAllowPrincipalAuthenticator(t), authorizer)
}

// newTestPipelineWithPrincipalAuthenticator composes a pipeline from the supplied authenticator
// and authorizer.
func newTestPipelineWithPrincipalAuthenticator(
	t *testing.T,
	authenticator authkit.PrincipalAuthenticator,
	authorizer authkit.Authorizer,
) *authkit.Pipeline {
	t.Helper()

	pipeline, err := authkit.NewPipeline(authkit.PipelineOptions{
		PrincipalAuthenticators: []authkit.PrincipalAuthenticator{authenticator},
		Authorizer:              authorizer,
	})
	require.NoError(t, err)

	return pipeline
}

// newAllowPrincipalAuthenticator returns a mock authenticator that accepts every request and
// returns testPrincipal().
func newAllowPrincipalAuthenticator(t *testing.T) *authkitmocks.PrincipalAuthenticator {
	t.Helper()

	authenticator := authkitmocks.NewPrincipalAuthenticator(t)
	authenticator.EXPECT().Name().Return(testAuthenticatorName)
	authenticator.EXPECT().
		AuthenticatePrincipal(mock.Anything, mock.Anything).
		Return(&authkit.PrincipalAuthentication{Principal: testPrincipal()}, nil)

	return authenticator
}

// newDenyPrincipalAuthenticator returns a mock authenticator that wraps ErrUnauthenticated. The
// pipeline does not call Name() on the ErrUnauthenticated path, so Name() is not expected.
func newDenyPrincipalAuthenticator(t *testing.T) *authkitmocks.PrincipalAuthenticator {
	t.Helper()

	authenticator := authkitmocks.NewPrincipalAuthenticator(t)
	authenticator.EXPECT().
		AuthenticatePrincipal(mock.Anything, mock.Anything).
		Return(nil, fmt.Errorf("%w: credential missing", authkit.ErrUnauthenticated))

	return authenticator
}

// newFailingPrincipalAuthenticator returns a mock authenticator whose AuthenticatePrincipal call
// returns err. The pipeline wraps the failure with Name() in the ErrInternal message, so Name()
// is expected to be called.
func newFailingPrincipalAuthenticator(t *testing.T, err error) *authkitmocks.PrincipalAuthenticator {
	t.Helper()

	authenticator := authkitmocks.NewPrincipalAuthenticator(t)
	authenticator.EXPECT().Name().Return(testAuthenticatorName)
	authenticator.EXPECT().
		AuthenticatePrincipal(mock.Anything, mock.Anything).
		Return(nil, err)

	return authenticator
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
		AuthenticatorName: testAuthenticatorName,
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
