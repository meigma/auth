package compose

import (
	"github.com/meigma/authkit"
	"github.com/meigma/authkit/access/jwt"
	"github.com/meigma/authkit/access/middleware"
)

// PrincipalAuthenticatorSpec builds one authkit principal authenticator for a composed service.
// NewHTTP calls each spec exactly once during composition and propagates any error verbatim.
type PrincipalAuthenticatorSpec func() (authkit.PrincipalAuthenticator, error)

// AccessJWT configures an access JWT bearer-token principal authenticator from verifier and
// principalFinder. The returned spec calls middleware.NewAuthenticator at composition time.
func AccessJWT(
	verifier *jwt.Verifier,
	principalFinder authkit.PrincipalFinder,
) PrincipalAuthenticatorSpec {
	return func() (authkit.PrincipalAuthenticator, error) {
		return middleware.NewAuthenticator(verifier, principalFinder)
	}
}
