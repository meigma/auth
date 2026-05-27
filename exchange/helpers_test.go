package exchange_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/access/jwt"
	"github.com/meigma/authkit/exchange"
	"github.com/meigma/authkit/internal/authtest"
	"github.com/meigma/authkit/proof/apikey"
)

const (
	testPrincipalID = "principal_1"
	testTokenID     = "access-token-123"
)

func newAPITokenExchanger(t *testing.T, opts exchange.APITokenOptions) *exchange.APITokenExchanger {
	t.Helper()

	exchanger, err := exchange.NewAPITokenExchanger(opts)
	require.NoError(t, err)

	return exchanger
}

func newIdentityExchanger(t *testing.T, opts exchange.IdentityOptions) *exchange.IdentityExchanger {
	t.Helper()

	exchanger, err := exchange.NewIdentityExchanger(opts)
	require.NoError(t, err)

	return exchanger
}

func newAccessJWTIssuerAndVerifier(t *testing.T) (*jwt.Issuer, *jwt.Verifier) {
	t.Helper()

	return authtest.NewAccessJWTIssuerAndVerifier(
		t,
		authtest.WithAccessJWTTokenID(func() (string, error) {
			return testTokenID, nil
		}),
	)
}

func testExchangeIdentity() authkit.Identity {
	return authkit.Identity{
		Provider: "https://issuer.example",
		Subject:  "user-123",
		Claims: map[string]any{
			"email": "ada@example.test",
		},
	}
}

func testExchangePrincipal() authkit.Principal {
	return authkit.Principal{
		ID:          testPrincipalID,
		Kind:        authkit.PrincipalKindUser,
		DisplayName: "Ada Lovelace",
	}
}

func fixedTime() time.Time {
	return authtest.FixedTime()
}

type fakeAPITokenVerifier struct {
	token apikey.VerifiedToken
	err   error
}

func (f fakeAPITokenVerifier) VerifyAPIToken(
	context.Context,
	string,
) (apikey.VerifiedToken, error) {
	return f.token, f.err
}

type fakeAccessTokenIssuer struct {
	token jwt.IssuedToken
	err   error
}

func (f fakeAccessTokenIssuer) IssueToken(
	context.Context,
	jwt.IssueRequest,
) (jwt.IssuedToken, error) {
	return f.token, f.err
}
