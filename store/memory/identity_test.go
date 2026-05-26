package memory

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
)

func TestStoreSatisfiesIdentityContracts(t *testing.T) {
	var _ authkit.IdentityLinker = (*Store)(nil)
	var _ authkit.IdentityProvisioner = (*Store)(nil)
	var _ authkit.PrincipalResolver = (*Store)(nil)

	require.NotNil(t, NewStore())
}

func TestStoreLinkIdentity(t *testing.T) {
	store := NewStore()
	first := createPrincipal(t, store)
	second := createPrincipal(t, store)

	link, err := store.LinkIdentity(context.Background(), authkit.LinkIdentityRequest{
		Provider:    testProvider,
		Subject:     testSubject,
		PrincipalID: first.ID,
	})
	require.NoError(t, err)
	assert.Equal(t, authkit.ExternalIdentity{
		Provider:    testProvider,
		Subject:     testSubject,
		PrincipalID: first.ID,
	}, link)

	relinked, err := store.LinkIdentity(context.Background(), authkit.LinkIdentityRequest{
		Provider:    testProvider,
		Subject:     testSubject,
		PrincipalID: first.ID,
	})
	require.NoError(t, err)
	assert.Equal(t, link, relinked)

	conflicted, err := store.LinkIdentity(context.Background(), authkit.LinkIdentityRequest{
		Provider:    testProvider,
		Subject:     testSubject,
		PrincipalID: second.ID,
	})
	require.Error(t, err)
	assert.Empty(t, conflicted)
}

func TestStoreLinkIdentityValidatesRequest(t *testing.T) {
	store := NewStore()
	principal := createPrincipal(t, store)

	tests := []struct {
		name string
		req  authkit.LinkIdentityRequest
	}{
		{
			name: "missing provider",
			req: authkit.LinkIdentityRequest{
				Subject:     testSubject,
				PrincipalID: principal.ID,
			},
		},
		{
			name: "missing subject",
			req: authkit.LinkIdentityRequest{
				Provider:    testProvider,
				PrincipalID: principal.ID,
			},
		},
		{
			name: "missing principal ID",
			req: authkit.LinkIdentityRequest{
				Provider: testProvider,
				Subject:  testSubject,
			},
		},
		{
			name: "missing principal",
			req: authkit.LinkIdentityRequest{
				Provider:    testProvider,
				Subject:     testSubject,
				PrincipalID: "missing",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			link, err := store.LinkIdentity(context.Background(), tt.req)

			require.Error(t, err)
			assert.Empty(t, link)
		})
	}
}

func TestStoreResolveIdentity(t *testing.T) {
	store := NewStore()
	principal := createPrincipal(t, store)

	_, err := store.LinkIdentity(context.Background(), authkit.LinkIdentityRequest{
		Provider:    testProvider,
		Subject:     testSubject,
		PrincipalID: principal.ID,
	})
	require.NoError(t, err)

	resolved, err := store.ResolveIdentity(context.Background(), authkit.Identity{
		Provider:     testProvider,
		Subject:      testSubject,
		CredentialID: "credential-123",
		Claims: map[string]any{
			"ignored": true,
		},
	})

	require.NoError(t, err)
	require.NotNil(t, resolved)
	assert.Equal(t, principal, *resolved)
}

func TestStoreResolveIdentityReturnsUnresolvedIdentity(t *testing.T) {
	store := NewStore()

	tests := []struct {
		name     string
		identity authkit.Identity
	}{
		{
			name: "missing provider",
			identity: authkit.Identity{
				Subject: testSubject,
			},
		},
		{
			name: "missing subject",
			identity: authkit.Identity{
				Provider: testProvider,
			},
		},
		{
			name: "unlinked identity",
			identity: authkit.Identity{
				Provider: testProvider,
				Subject:  testSubject,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolved, err := store.ResolveIdentity(context.Background(), tt.identity)

			require.ErrorIs(t, err, authkit.ErrUnresolvedIdentity)
			assert.Nil(t, resolved)
		})
	}
}

// TestStoreResolveIdentityReturnsUnresolvedIdentityForDanglingLink covers a
// memory-specific edge case where an identity link points at a principal that
// has been removed from the store. Reaching this state requires touching the
// internal links map directly because the public API does not expose
// principal deletion.
func TestStoreResolveIdentityReturnsUnresolvedIdentityForDanglingLink(t *testing.T) {
	store := NewStore()
	store.mu.Lock()
	store.links[identityKey{
		provider: testProvider,
		subject:  testSubject,
	}] = authkit.ExternalIdentity{
		Provider:    testProvider,
		Subject:     testSubject,
		PrincipalID: "missing",
	}
	store.mu.Unlock()

	resolved, err := store.ResolveIdentity(context.Background(), authkit.Identity{
		Provider: testProvider,
		Subject:  testSubject,
	})

	require.ErrorIs(t, err, authkit.ErrUnresolvedIdentity)
	assert.Nil(t, resolved)
}

// TestStoreReturnsContextError is a quick cross-domain smoke test that the
// adapter honors ctx.Err() on its core methods. The shared behavior suite
// `internal/storetest` exercises this exhaustively across every method;
// this case stays as a memory-local guard for the principal/identity path.
func TestStoreReturnsContextError(t *testing.T) {
	store := NewStore()
	principal := createPrincipal(t, store)
	_, err := store.LinkIdentity(context.Background(), authkit.LinkIdentityRequest{
		Provider:    testProvider,
		Subject:     testSubject,
		PrincipalID: principal.ID,
	})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name string
		run  func() error
	}{
		{
			name: "create principal",
			run: func() error {
				_, runErr := store.CreatePrincipal(ctx, authkit.CreatePrincipalRequest{
					Kind: authkit.PrincipalKindUser,
				})

				return runErr
			},
		},
		{
			name: "link identity",
			run: func() error {
				_, runErr := store.LinkIdentity(ctx, authkit.LinkIdentityRequest{
					Provider:    "api-token",
					Subject:     "token-123",
					PrincipalID: principal.ID,
				})

				return runErr
			},
		},
		{
			name: "resolve identity",
			run: func() error {
				_, runErr := store.ResolveIdentity(ctx, authkit.Identity{
					Provider: testProvider,
					Subject:  testSubject,
				})

				return runErr
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.ErrorIs(t, tt.run(), context.Canceled)
		})
	}
}
