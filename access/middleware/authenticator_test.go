package middleware_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/access/jwt"
	"github.com/meigma/authkit/access/middleware"
	authkitmocks "github.com/meigma/authkit/mocks/authkit"
)

const (
	testIssuer      = "https://auth.example.test"
	testAudience    = "notes-api"
	testKeyID       = "key-1"
	testPrincipalID = "principal_1"
	testTokenID     = "token-123"
	rsaKeyBits      = 2048
)

func TestNewAuthenticatorValidatesDependencies(t *testing.T) {
	tc := newTestContext(t)

	tests := []struct {
		name            string
		verifier        *jwt.Verifier
		principalFinder authkit.PrincipalFinder
	}{
		{name: "missing verifier", principalFinder: tc.finder},
		{name: "missing principal finder", verifier: tc.verifier},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authenticator, err := middleware.NewAuthenticator(tt.verifier, tt.principalFinder)

			require.Error(t, err)
			assert.Nil(t, authenticator)
		})
	}
}

func TestAuthenticatorAuthenticatesAccessJWT(t *testing.T) {
	tc := newTestContext(t)
	principal := authkit.Principal{
		ID:          testPrincipalID,
		Kind:        authkit.PrincipalKindService,
		DisplayName: "notes service",
	}
	tc.finder.EXPECT().FindPrincipal(mock.Anything, testPrincipalID).Return(principal, nil)
	issued := tc.issue(t, nil)

	authentication, err := tc.authenticator.AuthenticatePrincipal(context.Background(), requestWithBearer(issued.JWT))

	require.NoError(t, err)
	assert.Equal(t, middleware.Name, tc.authenticator.Name())
	require.NotNil(t, authentication)
	assert.Equal(t, principal, authentication.Principal)
}

func TestAuthenticatorRejectsInvalidRequests(t *testing.T) {
	tc := newTestContext(t)
	valid := tc.issue(t, nil)
	expired := tc.issue(t, func(opts *jwt.IssuerOptions) {
		opts.Clock = staticClock(fixedTime().Add(-2 * time.Hour))
	})
	wrongIssuer := tc.issue(t, func(opts *jwt.IssuerOptions) {
		opts.Issuer = "https://other.example.test"
	})
	wrongAudience := tc.issue(t, func(opts *jwt.IssuerOptions) {
		opts.Audience = "other-api"
	})
	missingPrincipalToken := tc.issueFor(t, "missing", nil)
	tc.finder.EXPECT().FindPrincipal(mock.Anything, "missing").
		Return(authkit.Principal{}, authkit.ErrPrincipalNotFound).Maybe()

	tests := []struct {
		name string
		req  *http.Request
	}{
		{name: "missing bearer", req: httptest.NewRequest(http.MethodGet, "/", nil)},
		{name: "malformed bearer", req: requestWithAuthorization("Basic " + valid.JWT)},
		{name: "invalid JWT", req: requestWithBearer("not-a-jwt")},
		{name: "expired JWT", req: requestWithBearer(expired.JWT)},
		{name: "wrong issuer", req: requestWithBearer(wrongIssuer.JWT)},
		{name: "wrong audience", req: requestWithBearer(wrongAudience.JWT)},
		{name: "missing principal", req: requestWithBearer(missingPrincipalToken.JWT)},
		{name: "nil request"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authentication, err := tc.authenticator.AuthenticatePrincipal(context.Background(), tt.req)

			require.ErrorIs(t, err, authkit.ErrUnauthenticated)
			assert.Nil(t, authentication)
		})
	}
}

func TestAuthenticatorReturnsContextError(t *testing.T) {
	tc := newTestContext(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	authentication, err := tc.authenticator.AuthenticatePrincipal(ctx, requestWithBearer("ignored"))

	require.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, authentication)
}

func TestAuthenticatorWrapsInternalFinderError(t *testing.T) {
	tc := newTestContext(t)
	finderErr := errors.New("database connection refused")
	tc.finder.EXPECT().FindPrincipal(mock.Anything, testPrincipalID).
		Return(authkit.Principal{}, finderErr)
	issued := tc.issue(t, nil)

	authentication, err := tc.authenticator.AuthenticatePrincipal(context.Background(), requestWithBearer(issued.JWT))

	require.Error(t, err)
	require.ErrorIs(t, err, authkit.ErrInternal)
	require.ErrorIs(t, err, finderErr)
	assert.Nil(t, authentication)
}

func TestAuthenticatorRejectsPrincipalWithoutID(t *testing.T) {
	tc := newTestContext(t)
	tc.finder.EXPECT().FindPrincipal(mock.Anything, testPrincipalID).
		Return(authkit.Principal{DisplayName: "no id"}, nil)
	issued := tc.issue(t, nil)

	authentication, err := tc.authenticator.AuthenticatePrincipal(context.Background(), requestWithBearer(issued.JWT))

	require.ErrorIs(t, err, authkit.ErrInternal)
	assert.Nil(t, authentication)
}

// testContext collapses the canonical issuer, verifier, mocked principal finder, and
// authenticator into one fixture so each test only configures what's behaviourally relevant.
// The signing key is shared so per-test "wrong issuer" / "wrong audience" / "expired" tokens
// produce valid signatures that still mismatch the canonical verifier's expectations.
type testContext struct {
	signingKey    jwk.Key
	verifier      *jwt.Verifier
	finder        *authkitmocks.PrincipalFinder
	authenticator *middleware.Authenticator
}

func newTestContext(t *testing.T) *testContext {
	t.Helper()

	signingKey, publicKey := newRSAKeyPair(t)
	verifier := newVerifier(t, publicKey)
	finder := authkitmocks.NewPrincipalFinder(t)
	authenticator, err := middleware.NewAuthenticator(verifier, finder)
	require.NoError(t, err)

	return &testContext{
		signingKey:    signingKey,
		verifier:      verifier,
		finder:        finder,
		authenticator: authenticator,
	}
}

func (tc *testContext) issue(t *testing.T, mutate func(*jwt.IssuerOptions)) jwt.IssuedToken {
	t.Helper()

	return tc.issueFor(t, testPrincipalID, mutate)
}

func (tc *testContext) issueFor(
	t *testing.T,
	principalID string,
	mutate func(*jwt.IssuerOptions),
) jwt.IssuedToken {
	t.Helper()

	issuer := newIssuer(t, tc.signingKey, mutate)
	issued, err := issuer.IssueToken(context.Background(), jwt.IssueRequest{PrincipalID: principalID})
	require.NoError(t, err)

	return issued
}

func newIssuer(t *testing.T, signingKey jwk.Key, mutate func(*jwt.IssuerOptions)) *jwt.Issuer {
	t.Helper()

	opts := jwt.IssuerOptions{
		Issuer:     testIssuer,
		Audience:   testAudience,
		TTL:        time.Hour,
		SigningKey: signingKey,
		Clock:      fixedTime,
		TokenID: func() (string, error) {
			return testTokenID, nil
		},
	}
	if mutate != nil {
		mutate(&opts)
	}
	issuer, err := jwt.NewIssuer(opts)
	require.NoError(t, err)

	return issuer
}

func newVerifier(t *testing.T, publicKey jwk.Key) *jwt.Verifier {
	t.Helper()

	keySet := jwk.NewSet()
	require.NoError(t, keySet.AddKey(publicKey))
	verifier, err := jwt.NewVerifier(jwt.VerifierOptions{
		Issuer:   testIssuer,
		Audience: testAudience,
		KeySet:   keySet,
		Clock:    fixedTime,
	})
	require.NoError(t, err)

	return verifier
}

func newRSAKeyPair(t *testing.T) (jwk.Key, jwk.Key) {
	t.Helper()

	rawKey, err := rsa.GenerateKey(rand.Reader, rsaKeyBits)
	require.NoError(t, err)
	privateKey, err := jwk.Import(rawKey)
	require.NoError(t, err)
	require.NoError(t, privateKey.Set(jwk.KeyIDKey, testKeyID))
	require.NoError(t, privateKey.Set(jwk.AlgorithmKey, jwa.RS256()))
	publicKey, err := jwk.PublicKeyOf(privateKey)
	require.NoError(t, err)

	return privateKey, publicKey
}

func requestWithBearer(token string) *http.Request {
	return requestWithAuthorization("Bearer " + token)
}

func requestWithAuthorization(header string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", header)

	return req
}

func staticClock(now time.Time) func() time.Time {
	return func() time.Time { return now }
}

func fixedTime() time.Time {
	return time.Date(2026, time.May, 13, 22, 0, 0, 0, time.UTC)
}
