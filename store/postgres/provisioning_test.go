package postgres

import (
	"testing"

	"github.com/meigma/authkit"
)

func TestStoreSatisfiesProvisioningContracts(_ *testing.T) {
	var _ authkit.ProvisioningRuleCreator = (*Store)(nil)
	var _ authkit.ProvisioningRuleUpdater = (*Store)(nil)
	var _ authkit.ProvisioningRuleDeleter = (*Store)(nil)
	var _ authkit.ProvisioningRuleFinder = (*Store)(nil)
	var _ authkit.ProvisioningRuleLister = (*Store)(nil)
}
