package compose_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/meigma/authkit/access/jwt"
	"github.com/meigma/authkit/internal/authtest"
)

func newTestPrincipalAuthenticator(name string, accepted bool) *testPrincipalAuthenticator {
	return &testPrincipalAuthenticator{
		name:        name,
		accepted:    accepted,
		principalID: "principal_" + name,
	}
}

func requestWithBearer(token string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)

	return req
}

func newAccessJWTIssuerAndVerifier(t *testing.T) (*jwt.Issuer, *jwt.Verifier) {
	t.Helper()

	return authtest.NewAccessJWTIssuerAndVerifier(t)
}
