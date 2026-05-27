package memory

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit/proof/oidc"
)

func TestStoreSatisfiesOIDCContracts(t *testing.T) {
	var _ oidc.ProviderSource = (*Store)(nil)
	var _ oidc.ProviderTrustStore = (*Store)(nil)

	require.NotNil(t, NewStore())
}
