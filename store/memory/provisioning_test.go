package memory

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
)

func TestStoreSatisfiesProvisioningContracts(t *testing.T) {
	var _ authkit.ProvisioningRuleCreator = (*Store)(nil)
	var _ authkit.ProvisioningRuleUpdater = (*Store)(nil)
	var _ authkit.ProvisioningRuleDeleter = (*Store)(nil)
	var _ authkit.ProvisioningRuleFinder = (*Store)(nil)
	var _ authkit.ProvisioningRuleLister = (*Store)(nil)

	require.NotNil(t, NewStore())
}
