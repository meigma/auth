package storetest

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
)

// runRoleSuite exercises role creation, role-action grants, principal-role
// assignment lifecycle, and effective action resolution.
//
//nolint:funlen // Domain sub-suite groups related t.Run blocks so the full role contract reads top-to-bottom in one file.
func runRoleSuite(t *testing.T, newStore func(t *testing.T) Store) {
	t.Helper()

	t.Run("create role", func(t *testing.T) {
		store := newStore(t)
		req := roleRequest()

		role, err := store.CreateRole(context.Background(), req)

		require.NoError(t, err)
		assert.Equal(t, authkit.Role(req), role)
	})

	t.Run("create role validates request", func(t *testing.T) {
		store := newStore(t)

		role, err := store.CreateRole(context.Background(), authkit.CreateRoleRequest{})

		require.Error(t, err)
		assert.Empty(t, role)
	})

	t.Run("create role rejects duplicate ID", func(t *testing.T) {
		store := newStore(t)
		_, err := store.CreateRole(context.Background(), roleRequest())
		require.NoError(t, err)

		role, err := store.CreateRole(context.Background(), roleRequest())

		require.Error(t, err)
		assert.Empty(t, role)
	})

	t.Run("grant role action is idempotent", func(t *testing.T) {
		store := newStore(t)
		principal := createPrincipal(t, store)
		createRole(t, store, testRoleID)

		req := authkit.GrantRoleActionRequest{
			RoleID: testRoleID,
			Action: testAction,
		}
		require.NoError(t, store.GrantRoleAction(context.Background(), req))
		require.NoError(t, store.GrantRoleAction(context.Background(), req))
		require.NoError(t, store.AssignPrincipalRole(context.Background(), authkit.AssignPrincipalRoleRequest{
			PrincipalID: principal.ID,
			RoleID:      testRoleID,
		}))

		actions, err := store.ResolvePrincipalActions(context.Background(), principal.ID)

		require.NoError(t, err)
		assert.Equal(t, []string{testAction}, actions)
	})

	t.Run("grant role action validates request", func(t *testing.T) {
		store := newStore(t)
		createRole(t, store, testRoleID)

		tests := []struct {
			name string
			req  authkit.GrantRoleActionRequest
		}{
			{
				name: "missing role ID",
				req: authkit.GrantRoleActionRequest{
					Action: testAction,
				},
			},
			{
				name: "missing action",
				req: authkit.GrantRoleActionRequest{
					RoleID: testRoleID,
				},
			},
			{
				name: "missing role",
				req: authkit.GrantRoleActionRequest{
					RoleID: "missing",
					Action: testAction,
				},
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				require.Error(t, store.GrantRoleAction(context.Background(), tt.req))
			})
		}
	})

	t.Run("assign principal role is idempotent", func(t *testing.T) {
		store := newStore(t)
		principal := createPrincipal(t, store)
		createRole(t, store, testRoleID)
		require.NoError(t, store.GrantRoleAction(context.Background(), authkit.GrantRoleActionRequest{
			RoleID: testRoleID,
			Action: testAction,
		}))

		req := authkit.AssignPrincipalRoleRequest{
			PrincipalID: principal.ID,
			RoleID:      testRoleID,
		}
		require.NoError(t, store.AssignPrincipalRole(context.Background(), req))
		require.NoError(t, store.AssignPrincipalRole(context.Background(), req))

		actions, err := store.ResolvePrincipalActions(context.Background(), principal.ID)

		require.NoError(t, err)
		assert.Equal(t, []string{testAction}, actions)
	})

	t.Run("list and unassign principal roles", func(t *testing.T) {
		store := newStore(t)
		principal := createPrincipal(t, store)
		createRole(t, store, "writers")
		createRole(t, store, "readers")
		for _, assignment := range []authkit.AssignPrincipalRoleRequest{
			{PrincipalID: principal.ID, RoleID: "writers"},
			{PrincipalID: principal.ID, RoleID: "readers"},
		} {
			require.NoError(t, store.AssignPrincipalRole(context.Background(), assignment))
		}

		assignments, err := store.ListPrincipalRoleAssignments(context.Background(), principal.ID)
		require.NoError(t, err)
		assert.Equal(t, []authkit.PrincipalRoleAssignment{
			{PrincipalID: principal.ID, RoleID: "readers"},
			{PrincipalID: principal.ID, RoleID: "writers"},
		}, assignments)

		require.NoError(t, store.UnassignPrincipalRole(context.Background(), authkit.UnassignPrincipalRoleRequest{
			PrincipalID: principal.ID,
			RoleID:      "writers",
		}))
		require.NoError(t, store.UnassignPrincipalRole(context.Background(), authkit.UnassignPrincipalRoleRequest{
			PrincipalID: principal.ID,
			RoleID:      "writers",
		}))

		assignments, err = store.ListPrincipalRoleAssignments(context.Background(), principal.ID)
		require.NoError(t, err)
		assert.Equal(t, []authkit.PrincipalRoleAssignment{
			{PrincipalID: principal.ID, RoleID: "readers"},
		}, assignments)
	})

	t.Run("assign principal role validates request", func(t *testing.T) {
		store := newStore(t)
		principal := createPrincipal(t, store)
		createRole(t, store, testRoleID)

		tests := []struct {
			name string
			req  authkit.AssignPrincipalRoleRequest
		}{
			{
				name: "missing principal ID",
				req: authkit.AssignPrincipalRoleRequest{
					RoleID: testRoleID,
				},
			},
			{
				name: "missing role ID",
				req: authkit.AssignPrincipalRoleRequest{
					PrincipalID: principal.ID,
				},
			},
			{
				name: "missing principal",
				req: authkit.AssignPrincipalRoleRequest{
					PrincipalID: "missing",
					RoleID:      testRoleID,
				},
			},
			{
				name: "missing role",
				req: authkit.AssignPrincipalRoleRequest{
					PrincipalID: principal.ID,
					RoleID:      "missing",
				},
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				require.Error(t, store.AssignPrincipalRole(context.Background(), tt.req))
			})
		}
	})

	t.Run("unassign and list principal roles validate request", func(t *testing.T) {
		store := newStore(t)
		principal := createPrincipal(t, store)
		createRole(t, store, testRoleID)

		tests := []struct {
			name string
			req  authkit.UnassignPrincipalRoleRequest
		}{
			{
				name: "missing principal ID",
				req: authkit.UnassignPrincipalRoleRequest{
					RoleID: testRoleID,
				},
			},
			{
				name: "missing role ID",
				req: authkit.UnassignPrincipalRoleRequest{
					PrincipalID: principal.ID,
				},
			},
			{
				name: "missing principal",
				req: authkit.UnassignPrincipalRoleRequest{
					PrincipalID: "missing",
					RoleID:      testRoleID,
				},
			},
			{
				name: "missing role",
				req: authkit.UnassignPrincipalRoleRequest{
					PrincipalID: principal.ID,
					RoleID:      "missing",
				},
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				require.Error(t, store.UnassignPrincipalRole(context.Background(), tt.req))
			})
		}

		assignments, err := store.ListPrincipalRoleAssignments(context.Background(), "missing")
		require.ErrorIs(t, err, authkit.ErrPrincipalNotFound)
		assert.Nil(t, assignments)
	})

	t.Run("resolve principal actions returns distinct sorted actions", func(t *testing.T) {
		store := newStore(t)
		principal := createPrincipal(t, store)
		createRole(t, store, "writers")
		createRole(t, store, "readers")
		for _, grant := range []authkit.GrantRoleActionRequest{
			{RoleID: "writers", Action: "notes:write"},
			{RoleID: "writers", Action: testAction},
			{RoleID: "readers", Action: testAction},
		} {
			require.NoError(t, store.GrantRoleAction(context.Background(), grant))
		}
		for _, assignment := range []authkit.AssignPrincipalRoleRequest{
			{PrincipalID: principal.ID, RoleID: "writers"},
			{PrincipalID: principal.ID, RoleID: "readers"},
		} {
			require.NoError(t, store.AssignPrincipalRole(context.Background(), assignment))
		}

		actions, err := store.ResolvePrincipalActions(context.Background(), principal.ID)

		require.NoError(t, err)
		assert.Equal(t, []string{testAction, "notes:write"}, actions)
	})

	t.Run("resolve principal actions validates request", func(t *testing.T) {
		store := newStore(t)

		actions, err := store.ResolvePrincipalActions(context.Background(), "")
		require.Error(t, err)
		assert.Nil(t, actions)

		actions, err = store.ResolvePrincipalActions(context.Background(), "missing")
		require.Error(t, err)
		assert.Nil(t, actions)
	})
}
