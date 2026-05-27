package postgres

import (
	"testing"

	"github.com/meigma/authkit/proof/oidc"
)

func TestStoreSatisfiesOIDCContracts(_ *testing.T) {
	var _ oidc.ProviderSource = (*Store)(nil)
	var _ oidc.ProviderTrustStore = (*Store)(nil)
}
