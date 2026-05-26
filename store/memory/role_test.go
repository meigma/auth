package memory

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
)

func TestStoreSatisfiesRoleContracts(t *testing.T) {
	var _ authkit.RoleCreator = (*Store)(nil)
	var _ authkit.RoleActionGranter = (*Store)(nil)
	var _ authkit.PrincipalRoleAssigner = (*Store)(nil)
	var _ authkit.PrincipalRoleUnassigner = (*Store)(nil)
	var _ authkit.PrincipalRoleAssignmentLister = (*Store)(nil)
	var _ authkit.PrincipalActionResolver = (*Store)(nil)

	require.NotNil(t, NewStore())
}
