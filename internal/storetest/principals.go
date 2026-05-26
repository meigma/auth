package storetest

import (
	"context"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
)

// runPrincipalSuite exercises principal create, find, and list behaviors,
// including defensive copying of attributes across the store boundary.
func runPrincipalSuite(t *testing.T, newStore func(t *testing.T) Store) {
	t.Helper()

	t.Run("create principal", func(t *testing.T) {
		store := newStore(t)

		tests := []struct {
			name string
			kind authkit.PrincipalKind
		}{
			{name: "creates user principal", kind: authkit.PrincipalKindUser},
			{name: "creates service principal", kind: authkit.PrincipalKindService},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				principal, err := store.CreatePrincipal(context.Background(), authkit.CreatePrincipalRequest{
					Kind:        tt.kind,
					DisplayName: testDisplayName,
				})

				require.NoError(t, err)
				assert.NotEmpty(t, principal.ID)
				assert.Contains(t, principal.ID, "principal_")
				assert.Equal(t, tt.kind, principal.Kind)
				assert.Equal(t, testDisplayName, principal.DisplayName)
				assert.Nil(t, principal.Attributes)
			})
		}
	})

	t.Run("create principal rejects invalid kind", func(t *testing.T) {
		store := newStore(t)

		principal, err := store.CreatePrincipal(context.Background(), authkit.CreatePrincipalRequest{
			Kind:        authkit.PrincipalKind("team"),
			DisplayName: testDisplayName,
		})

		require.Error(t, err)
		assert.Empty(t, principal)
	})

	t.Run("find and list principals", func(t *testing.T) {
		store := newStore(t)
		first, err := store.CreatePrincipal(context.Background(), authkit.CreatePrincipalRequest{
			Kind:        authkit.PrincipalKindUser,
			DisplayName: testDisplayName,
			Attributes: map[string]any{
				"team": "platform",
			},
		})
		require.NoError(t, err)
		second, err := store.CreatePrincipal(context.Background(), authkit.CreatePrincipalRequest{
			Kind:        authkit.PrincipalKindService,
			DisplayName: "Deploy service",
		})
		require.NoError(t, err)

		found, err := store.FindPrincipal(context.Background(), first.ID)
		require.NoError(t, err)
		assert.Equal(t, first, found)

		first.Attributes["team"] = "changed"
		found.Attributes["team"] = "changed from found"

		foundAgain, err := store.FindPrincipal(context.Background(), first.ID)
		require.NoError(t, err)
		assert.Equal(t, "platform", foundAgain.Attributes["team"])

		principals, err := store.ListPrincipals(context.Background())
		require.NoError(t, err)
		want := []authkit.Principal{foundAgain, second}
		sort.Slice(want, func(i, j int) bool {
			return want[i].ID < want[j].ID
		})
		assert.Equal(t, want, principals)

		for i := range principals {
			if principals[i].ID == first.ID {
				principals[i].Attributes["team"] = "changed from list"
			}
		}
		foundAfterListMutation, err := store.FindPrincipal(context.Background(), first.ID)
		require.NoError(t, err)
		assert.Equal(t, "platform", foundAfterListMutation.Attributes["team"])
	})

	t.Run("find principal missing behavior", func(t *testing.T) {
		store := newStore(t)

		found, err := store.FindPrincipal(context.Background(), "missing")

		require.ErrorIs(t, err, authkit.ErrPrincipalNotFound)
		assert.Empty(t, found)
	})
}
