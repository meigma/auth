package compose

import (
	"github.com/meigma/authkit"
	"github.com/meigma/authkit/access/jwt"
	"github.com/meigma/authkit/access/middleware"
)

// PrincipalAuthenticatorSpec builds one authkit principal authenticator for a composed service.
type PrincipalAuthenticatorSpec interface {
	// BuildPrincipalAuthenticator constructs the authenticator represented by the spec.
	BuildPrincipalAuthenticator() (authkit.PrincipalAuthenticator, error)
}

type accessJWTAuthenticatorSpec struct {
	verifier        *jwt.Verifier
	principalFinder authkit.PrincipalFinder
}

// AccessJWT configures an access JWT authenticator from verifier and principalFinder.
func AccessJWT(
	verifier *jwt.Verifier,
	principalFinder authkit.PrincipalFinder,
) PrincipalAuthenticatorSpec {
	return accessJWTAuthenticatorSpec{
		verifier:        verifier,
		principalFinder: principalFinder,
	}
}

func (s accessJWTAuthenticatorSpec) BuildPrincipalAuthenticator() (authkit.PrincipalAuthenticator, error) {
	return middleware.NewAuthenticator(s.verifier, s.principalFinder)
}
