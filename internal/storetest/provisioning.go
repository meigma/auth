package storetest

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
)

// runProvisioningRuleSuite exercises provisioning rule create, update, delete,
// find, list, defensive copying, and configuration validation.
//
//nolint:funlen // Domain sub-suite groups related t.Run blocks so the full provisioning-rule contract reads top-to-bottom in one file.
func runProvisioningRuleSuite(t *testing.T, newStore func(t *testing.T) Store) {
	t.Helper()

	t.Run("provisioning rules", func(t *testing.T) {
		store := newStore(t)
		createRole(t, store, testRoleID)
		trustProvider(t, store, providerFixture())
		req := provisioningRuleRequest()

		rule, err := store.CreateProvisioningRule(context.Background(), req)
		require.NoError(t, err)
		assert.Equal(t, authkit.ProvisioningRule(req), rule)

		req.AssignRoleIDs[0] = "changed"
		rule.AssignRoleIDs[0] = "changed-from-returned"

		found, err := store.FindProvisioningRule(context.Background(), testProvisioningRuleID)
		require.NoError(t, err)
		assert.Equal(t, `hasAny(claims.groups, ["/engineering"])`, found.Condition)
		assert.Equal(t, []string{testRoleID}, found.AssignRoleIDs)

		listed, err := store.ListProvisioningRules(context.Background())
		require.NoError(t, err)
		assert.Equal(t, []authkit.ProvisioningRule{found}, listed)

		found.Condition = "false"
		listed[0].AssignRoleIDs[0] = "changed-from-list"
		foundAgain, err := store.FindProvisioningRule(context.Background(), testProvisioningRuleID)
		require.NoError(t, err)
		assert.Equal(t, `hasAny(claims.groups, ["/engineering"])`, foundAgain.Condition)
		assert.Equal(t, []string{testRoleID}, foundAgain.AssignRoleIDs)
	})

	t.Run("provisioning rules can be updated and deleted", func(t *testing.T) {
		store := newStore(t)
		createRole(t, store, testRoleID)
		createRole(t, store, "notes-writer")
		trustProvider(t, store, providerFixture())
		_, err := store.CreateProvisioningRule(context.Background(), provisioningRuleRequest())
		require.NoError(t, err)

		updated := authkit.UpdateProvisioningRuleRequest{
			ID:            testProvisioningRuleID,
			DisplayName:   "Platform writers",
			Provider:      providerFixture().Issuer,
			Condition:     `hasAny(claims.realm_access.roles, ["writer"])`,
			AssignRoleIDs: []string{"notes-writer"},
			Enabled:       false,
		}
		rule, err := store.UpdateProvisioningRule(context.Background(), updated)
		require.NoError(t, err)
		assert.Equal(t, authkit.ProvisioningRule(updated), rule)

		require.NoError(t, store.DeleteProvisioningRule(context.Background(), testProvisioningRuleID))
		_, err = store.FindProvisioningRule(context.Background(), testProvisioningRuleID)
		require.ErrorIs(t, err, authkit.ErrProvisioningRuleNotFound)
		require.ErrorIs(
			t,
			store.DeleteProvisioningRule(context.Background(), testProvisioningRuleID),
			authkit.ErrProvisioningRuleNotFound,
		)

		_, err = store.UpdateProvisioningRule(context.Background(), authkit.UpdateProvisioningRuleRequest{
			ID:            testProvisioningRuleID,
			Provider:      "https://untrusted.example",
			Condition:     `claims.missing == "missing"`,
			AssignRoleIDs: []string{"missing"},
			Enabled:       true,
		})
		require.ErrorIs(t, err, authkit.ErrProvisioningRuleNotFound)
	})

	t.Run("provisioning rules validate configuration", func(t *testing.T) {
		store := newStore(t)
		createRole(t, store, testRoleID)
		trustProvider(t, store, providerFixture())

		tests := []struct {
			name string
			req  authkit.CreateProvisioningRuleRequest
		}{
			{
				name: "missing ID",
				req: func() authkit.CreateProvisioningRuleRequest {
					req := provisioningRuleRequest()
					req.ID = ""

					return req
				}(),
			},
			{
				name: "untrusted provider",
				req: func() authkit.CreateProvisioningRuleRequest {
					req := provisioningRuleRequest()
					req.Provider = "https://untrusted.example"

					return req
				}(),
			},
			{
				name: "missing condition",
				req: func() authkit.CreateProvisioningRuleRequest {
					req := provisioningRuleRequest()
					req.Condition = ""

					return req
				}(),
			},
			{
				name: "syntax error",
				req: func() authkit.CreateProvisioningRuleRequest {
					req := provisioningRuleRequest()
					req.Condition = "claims.groups =="

					return req
				}(),
			},
			{
				name: "non-bool condition",
				req: func() authkit.CreateProvisioningRuleRequest {
					req := provisioningRuleRequest()
					req.Condition = "identity.subject"

					return req
				}(),
			},
			{
				name: "missing role",
				req: func() authkit.CreateProvisioningRuleRequest {
					req := provisioningRuleRequest()
					req.AssignRoleIDs = []string{"missing"}

					return req
				}(),
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				rule, err := store.CreateProvisioningRule(context.Background(), tt.req)

				require.Error(t, err)
				assert.Empty(t, rule)
			})
		}
	})

	t.Run("provisioning rules deduplicate AssignRoleIDs on create", func(t *testing.T) {
		store := newStore(t)
		createRole(t, store, testRoleID)
		trustProvider(t, store, providerFixture())
		req := provisioningRuleRequest()
		req.AssignRoleIDs = []string{testRoleID, testRoleID}

		rule, err := store.CreateProvisioningRule(context.Background(), req)
		require.NoError(t, err)
		assert.Equal(t, []string{testRoleID}, rule.AssignRoleIDs)

		found, err := store.FindProvisioningRule(context.Background(), testProvisioningRuleID)
		require.NoError(t, err)
		assert.Equal(t, []string{testRoleID}, found.AssignRoleIDs)
	})

	t.Run("provisioning rules deduplicate AssignRoleIDs on update", func(t *testing.T) {
		store := newStore(t)
		createRole(t, store, testRoleID)
		createRole(t, store, "notes-writer")
		trustProvider(t, store, providerFixture())
		_, err := store.CreateProvisioningRule(context.Background(), provisioningRuleRequest())
		require.NoError(t, err)

		updated := authkit.UpdateProvisioningRuleRequest{
			ID:            testProvisioningRuleID,
			DisplayName:   "Engineering readers",
			Provider:      providerFixture().Issuer,
			Condition:     `hasAny(claims.groups, ["/engineering"])`,
			AssignRoleIDs: []string{"notes-writer", "notes-writer", testRoleID},
			Enabled:       true,
		}

		rule, err := store.UpdateProvisioningRule(context.Background(), updated)
		require.NoError(t, err)
		assert.Equal(t, []string{"notes-writer", testRoleID}, rule.AssignRoleIDs)

		found, err := store.FindProvisioningRule(context.Background(), testProvisioningRuleID)
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{"notes-writer", testRoleID}, found.AssignRoleIDs)
	})
}
