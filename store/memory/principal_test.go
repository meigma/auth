package memory

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
)

func TestStoreSatisfiesPrincipalContracts(t *testing.T) {
	var _ authkit.PrincipalCreator = (*Store)(nil)
	var _ authkit.PrincipalFinder = (*Store)(nil)
	var _ authkit.PrincipalLister = (*Store)(nil)

	require.NotNil(t, NewStore())
}

func TestStoreCreatePrincipal(t *testing.T) {
	store := NewStore()

	tests := []struct {
		name   string
		kind   authkit.PrincipalKind
		wantID string
	}{
		{
			name:   "creates user principal",
			kind:   authkit.PrincipalKindUser,
			wantID: "principal_1",
		},
		{
			name:   "creates service principal",
			kind:   authkit.PrincipalKindService,
			wantID: "principal_2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			principal, err := store.CreatePrincipal(context.Background(), authkit.CreatePrincipalRequest{
				Kind:        tt.kind,
				DisplayName: testDisplayName,
			})

			require.NoError(t, err)
			assert.Equal(t, tt.wantID, principal.ID)
			assert.Equal(t, tt.kind, principal.Kind)
			assert.Equal(t, testDisplayName, principal.DisplayName)
			assert.Nil(t, principal.Attributes)
		})
	}
}

func TestStoreCreatePrincipalRejectsInvalidKind(t *testing.T) {
	store := NewStore()

	principal, err := store.CreatePrincipal(context.Background(), authkit.CreatePrincipalRequest{
		Kind:        authkit.PrincipalKind("team"),
		DisplayName: testDisplayName,
	})

	require.Error(t, err)
	assert.Empty(t, principal)
}

func TestStoreCopiesPrincipalAttributes(t *testing.T) {
	store := NewStore()
	attrs := map[string]any{
		"role": "operator",
	}

	principal, err := store.CreatePrincipal(context.Background(), authkit.CreatePrincipalRequest{
		Kind:        authkit.PrincipalKindUser,
		DisplayName: testDisplayName,
		Attributes:  attrs,
	})
	require.NoError(t, err)

	attrs["role"] = "changed before resolve"
	principal.Attributes["role"] = "changed from returned principal"

	_, err = store.LinkIdentity(context.Background(), authkit.LinkIdentityRequest{
		Provider:    testProvider,
		Subject:     testSubject,
		PrincipalID: principal.ID,
	})
	require.NoError(t, err)

	resolved, err := store.ResolveIdentity(context.Background(), authkit.Identity{
		Provider: testProvider,
		Subject:  testSubject,
	})
	require.NoError(t, err)
	require.NotNil(t, resolved)
	assert.Equal(t, "operator", resolved.Attributes["role"])

	resolved.Attributes["role"] = "changed from resolved principal"
	resolvedAgain, err := store.ResolveIdentity(context.Background(), authkit.Identity{
		Provider: testProvider,
		Subject:  testSubject,
	})
	require.NoError(t, err)
	require.NotNil(t, resolvedAgain)
	assert.Equal(t, "operator", resolvedAgain.Attributes["role"])
}
