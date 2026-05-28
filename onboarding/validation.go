package onboarding

import (
	"errors"

	"github.com/meigma/authkit"
)

// validateIdentity rejects identities missing the provider/subject pair that
// every onboarding workflow needs to address the external account.
func validateIdentity(identity authkit.Identity) error {
	if identity.Provider == "" {
		return errors.New("onboarding: identity provider is required")
	}
	if identity.Subject == "" {
		return errors.New("onboarding: identity subject is required")
	}

	return nil
}
