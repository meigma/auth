package postgres

import (
	"testing"

	"github.com/meigma/authkit"
)

func TestStoreSatisfiesRoleContracts(_ *testing.T) {
	var _ authkit.RoleCreator = (*Store)(nil)
	var _ authkit.RoleActionGranter = (*Store)(nil)
	var _ authkit.PrincipalRoleAssigner = (*Store)(nil)
	var _ authkit.PrincipalRoleUnassigner = (*Store)(nil)
	var _ authkit.PrincipalRoleAssignmentLister = (*Store)(nil)
	var _ authkit.PrincipalActionResolver = (*Store)(nil)
}
