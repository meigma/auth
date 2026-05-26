package storetest

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
)

// runIdentitySuite exercises LinkIdentity, ResolveIdentity, and the
// ProvisionIdentity create-or-attach lifecycle, including atomic role
// assignment and idempotency under concurrent provisioning attempts.
//
//nolint:funlen,gocognit // Domain sub-suite groups related t.Run blocks so the full identity contract reads top-to-bottom in one file.
func runIdentitySuite(t *testing.T, newStore func(t *testing.T) Store) {
	t.Helper()

	t.Run("principal attributes are copied", func(t *testing.T) {
		store := newStore(t)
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
	})

	t.Run("link identity", func(t *testing.T) {
		store := newStore(t)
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
	})

	t.Run("link identity validates request", func(t *testing.T) {
		store := newStore(t)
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
	})

	t.Run("resolve identity", func(t *testing.T) {
		store := newStore(t)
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
			CredentialID: "id-123",
			Claims: map[string]any{
				"ignored": true,
			},
		})

		require.NoError(t, err)
		require.NotNil(t, resolved)
		assert.Equal(t, principal, *resolved)
	})

	t.Run("resolve identity returns unresolved identity", func(t *testing.T) {
		store := newStore(t)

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
	})

	t.Run("provision identity creates principal and link", func(t *testing.T) {
		store := newStore(t)
		req := provisionRequest()
		wantAttributes := map[string]any{
			"email": "ada@example.test",
		}

		result, err := store.ProvisionIdentity(context.Background(), req)
		require.NoError(t, err)
		assert.True(t, result.Created)
		assert.NotEmpty(t, result.Principal.ID)
		assert.Equal(t, authkit.PrincipalKindUser, result.Principal.Kind)
		assert.Equal(t, testDisplayName, result.Principal.DisplayName)
		assert.Equal(t, wantAttributes, result.Principal.Attributes)
		assert.Equal(t, authkit.ExternalIdentity{
			Provider:    testProvider,
			Subject:     testSubject,
			PrincipalID: result.Principal.ID,
		}, result.Link)

		req.Principal.Attributes["email"] = "changed before resolve"
		result.Principal.Attributes["email"] = "changed from returned principal"

		resolved, err := store.ResolveIdentity(context.Background(), req.Identity)
		require.NoError(t, err)
		require.NotNil(t, resolved)
		assert.Equal(t, wantAttributes, resolved.Attributes)
		assert.Equal(t, result.Principal.ID, resolved.ID)
	})

	t.Run("provision identity assigns initial roles", func(t *testing.T) {
		store := newStore(t)
		createRole(t, store, testRoleID)
		require.NoError(t, store.GrantRoleAction(context.Background(), authkit.GrantRoleActionRequest{
			RoleID: testRoleID,
			Action: testAction,
		}))
		req := provisionRequest()
		req.InitialRoleIDs = []string{testRoleID}

		result, err := store.ProvisionIdentity(context.Background(), req)
		require.NoError(t, err)
		require.True(t, result.Created)

		actions, err := store.ResolvePrincipalActions(context.Background(), result.Principal.ID)
		require.NoError(t, err)
		assert.Equal(t, []string{testAction}, actions)
	})

	t.Run("provision identity tolerates duplicate initial role IDs", func(t *testing.T) {
		store := newStore(t)
		createRole(t, store, testRoleID)
		require.NoError(t, store.GrantRoleAction(context.Background(), authkit.GrantRoleActionRequest{
			RoleID: testRoleID,
			Action: testAction,
		}))
		req := provisionRequest()
		req.InitialRoleIDs = []string{testRoleID, testRoleID}

		result, err := store.ProvisionIdentity(context.Background(), req)
		require.NoError(t, err)
		require.True(t, result.Created)

		actions, err := store.ResolvePrincipalActions(context.Background(), result.Principal.ID)
		require.NoError(t, err)
		assert.Equal(t, []string{testAction}, actions)
	})

	t.Run("provision identity fails when initial role is missing", func(t *testing.T) {
		store := newStore(t)
		req := provisionRequest()
		req.InitialRoleIDs = []string{"missing"}

		result, err := store.ProvisionIdentity(context.Background(), req)
		require.Error(t, err)
		assert.Empty(t, result)

		resolved, err := store.ResolveIdentity(context.Background(), req.Identity)
		require.ErrorIs(t, err, authkit.ErrUnresolvedIdentity)
		assert.Nil(t, resolved)
	})

	t.Run("provision identity does not assign roles to existing links", func(t *testing.T) {
		store := newStore(t)
		first, err := store.ProvisionIdentity(context.Background(), provisionRequest())
		require.NoError(t, err)
		require.True(t, first.Created)
		createRole(t, store, testRoleID)
		require.NoError(t, store.GrantRoleAction(context.Background(), authkit.GrantRoleActionRequest{
			RoleID: testRoleID,
			Action: testAction,
		}))
		req := provisionRequest()
		req.InitialRoleIDs = []string{testRoleID}

		second, err := store.ProvisionIdentity(context.Background(), req)
		require.NoError(t, err)
		assert.False(t, second.Created)

		actions, err := store.ResolvePrincipalActions(context.Background(), first.Principal.ID)
		require.NoError(t, err)
		assert.Nil(t, actions)
	})

	t.Run("provision identity returns existing link without updating principal", func(t *testing.T) {
		store := newStore(t)
		first, err := store.ProvisionIdentity(context.Background(), provisionRequest())
		require.NoError(t, err)
		require.True(t, first.Created)

		secondReq := provisionRequest()
		secondReq.Principal.DisplayName = "Changed Name"
		secondReq.Principal.Attributes = map[string]any{
			"email": "changed@example.test",
		}
		second, err := store.ProvisionIdentity(context.Background(), secondReq)

		require.NoError(t, err)
		assert.False(t, second.Created)
		assert.Equal(t, first.Link, second.Link)
		assert.Equal(t, first.Principal, second.Principal)
		assert.Equal(t, testDisplayName, second.Principal.DisplayName)
		assert.Equal(t, "ada@example.test", second.Principal.Attributes["email"])
	})

	t.Run("provision identity validates request", func(t *testing.T) {
		store := newStore(t)

		tests := []struct {
			name      string
			req       authkit.ProvisionIdentityRequest
			assertErr func(t *testing.T, err error)
		}{
			{
				name: "missing provider",
				req: authkit.ProvisionIdentityRequest{
					Identity: authkit.Identity{Subject: testSubject},
					Principal: authkit.CreatePrincipalRequest{
						Kind: authkit.PrincipalKindUser,
					},
				},
				assertErr: func(t *testing.T, err error) {
					require.ErrorIs(t, err, authkit.ErrUnresolvedIdentity)
				},
			},
			{
				name: "missing subject",
				req: authkit.ProvisionIdentityRequest{
					Identity: authkit.Identity{Provider: testProvider},
					Principal: authkit.CreatePrincipalRequest{
						Kind: authkit.PrincipalKindUser,
					},
				},
				assertErr: func(t *testing.T, err error) {
					require.ErrorIs(t, err, authkit.ErrUnresolvedIdentity)
				},
			},
			{
				name: "invalid principal kind",
				req: authkit.ProvisionIdentityRequest{
					Identity: authkit.Identity{
						Provider: testProvider,
						Subject:  testSubject,
					},
					Principal: authkit.CreatePrincipalRequest{
						Kind: authkit.PrincipalKind("team"),
					},
				},
				assertErr: func(t *testing.T, err error) {
					require.Error(t, err)
					require.NotErrorIs(t, err, authkit.ErrUnresolvedIdentity)
				},
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				result, err := store.ProvisionIdentity(context.Background(), tt.req)

				tt.assertErr(t, err)
				assert.Empty(t, result)
			})
		}
	})

	t.Run("provision identity is idempotent under concurrency", func(t *testing.T) {
		store := newStore(t)
		ctx := context.Background()
		start := make(chan struct{})
		results := make(chan authkit.ProvisionIdentityResult, concurrentProvisionAttempts)
		errs := make(chan error, concurrentProvisionAttempts)
		var wg sync.WaitGroup

		for range cap(results) {
			wg.Go(func() {
				<-start
				result, err := store.ProvisionIdentity(ctx, provisionRequest())
				if err != nil {
					errs <- err

					return
				}
				results <- result
			})
		}

		close(start)
		wg.Wait()
		close(results)
		close(errs)

		for err := range errs {
			require.NoError(t, err)
		}

		created := 0
		principalID := ""
		for result := range results {
			if result.Created {
				created++
			}
			if principalID == "" {
				principalID = result.Principal.ID
			}
			assert.Equal(t, principalID, result.Principal.ID)
			assert.Equal(t, principalID, result.Link.PrincipalID)
		}
		assert.Equal(t, 1, created)

		resolved, err := store.ResolveIdentity(ctx, provisionRequest().Identity)
		require.NoError(t, err)
		require.NotNil(t, resolved)
		assert.Equal(t, principalID, resolved.ID)
	})
}
