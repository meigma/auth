package postgres

import (
	"testing"

	"github.com/meigma/authkit"
)

func TestStoreSatisfiesIdentityContracts(_ *testing.T) {
	var _ authkit.IdentityLinker = (*Store)(nil)
	var _ authkit.IdentityProvisioner = (*Store)(nil)
	var _ authkit.PrincipalResolver = (*Store)(nil)
}
