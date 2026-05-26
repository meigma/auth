package memory

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
)

const (
	testProvider    = "oidc"
	testSubject     = "user-123"
	testDisplayName = "Ada Lovelace"
)

// createPrincipal creates a user principal with the standard test display
// name and attributes, failing the test on error.
func createPrincipal(t *testing.T, store *Store) authkit.Principal {
	t.Helper()

	principal, err := store.CreatePrincipal(context.Background(), authkit.CreatePrincipalRequest{
		Kind:        authkit.PrincipalKindUser,
		DisplayName: testDisplayName,
		Attributes: map[string]any{
			"role": "operator",
		},
	})
	require.NoError(t, err)

	return principal
}
