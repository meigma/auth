package management_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/management"
)

func TestServiceCreateRole(t *testing.T) {
	roles := newFakeRoleStore()
	roles.role = authkit.Role{
		ID:          "notes-reader",
		DisplayName: "Notes reader",
		Description: "Can read notes.",
	}
	service := newServiceWithRoles(t, newFakePrincipalCreator(), roles, newFakeIdentityLinker(), newFakeAPITokens())
	req := authkit.CreateRoleRequest{
		ID:          roles.role.ID,
		DisplayName: roles.role.DisplayName,
		Description: roles.role.Description,
	}

	role, err := service.CreateRole(context.Background(), req)

	require.NoError(t, err)
	assert.Equal(t, roles.role, role)
	assert.Equal(t, []authkit.CreateRoleRequest{req}, roles.createRequests)
}

func TestServiceGrantRoleAction(t *testing.T) {
	roles := newFakeRoleStore()
	service := newServiceWithRoles(t, newFakePrincipalCreator(), roles, newFakeIdentityLinker(), newFakeAPITokens())
	req := authkit.GrantRoleActionRequest{
		RoleID: "notes-reader",
		Action: "notes:read",
	}

	err := service.GrantRoleAction(context.Background(), req)

	require.NoError(t, err)
	assert.Equal(t, []authkit.GrantRoleActionRequest{req}, roles.grantRequests)
}

func TestServiceAssignPrincipalRole(t *testing.T) {
	roles := newFakeRoleStore()
	service := newServiceWithRoles(t, newFakePrincipalCreator(), roles, newFakeIdentityLinker(), newFakeAPITokens())
	req := authkit.AssignPrincipalRoleRequest{
		PrincipalID: testPrincipalID,
		RoleID:      "notes-reader",
	}

	err := service.AssignPrincipalRole(context.Background(), req)

	require.NoError(t, err)
	assert.Equal(t, []authkit.AssignPrincipalRoleRequest{req}, roles.assignRequests)
}

func TestServiceUnassignPrincipalRole(t *testing.T) {
	roles := newFakeRoleStore()
	service := newServiceWithRoles(t, newFakePrincipalCreator(), roles, newFakeIdentityLinker(), newFakeAPITokens())
	req := authkit.UnassignPrincipalRoleRequest{
		PrincipalID: testPrincipalID,
		RoleID:      "notes-reader",
	}

	err := service.UnassignPrincipalRole(context.Background(), req)

	require.NoError(t, err)
	assert.Equal(t, []authkit.UnassignPrincipalRoleRequest{req}, roles.unassignRequests)
}

func TestServiceListPrincipalRoleAssignments(t *testing.T) {
	roles := newFakeRoleStore()
	roles.assignments = []authkit.PrincipalRoleAssignment{
		{PrincipalID: testPrincipalID, RoleID: "notes-reader"},
	}
	service := newServiceWithRoles(t, newFakePrincipalCreator(), roles, newFakeIdentityLinker(), newFakeAPITokens())

	assignments, err := service.ListPrincipalRoleAssignments(context.Background(), testPrincipalID)

	require.NoError(t, err)
	assert.Equal(t, roles.assignments, assignments)
	assert.Equal(t, []string{testPrincipalID}, roles.listPrincipalIDs)
}

func TestServiceWrapsRoleErrors(t *testing.T) {
	roleErr := errors.New("role failed")

	tests := []struct {
		name string
		run  func(*management.Service) error
	}{
		{
			name: "create role",
			run: func(service *management.Service) error {
				_, err := service.CreateRole(context.Background(), authkit.CreateRoleRequest{ID: "notes-reader"})

				return err
			},
		},
		{
			name: "grant role action",
			run: func(service *management.Service) error {
				return service.GrantRoleAction(context.Background(), authkit.GrantRoleActionRequest{
					RoleID: "notes-reader",
					Action: "notes:read",
				})
			},
		},
		{
			name: "assign principal role",
			run: func(service *management.Service) error {
				return service.AssignPrincipalRole(context.Background(), authkit.AssignPrincipalRoleRequest{
					PrincipalID: testPrincipalID,
					RoleID:      "notes-reader",
				})
			},
		},
		{
			name: "unassign principal role",
			run: func(service *management.Service) error {
				return service.UnassignPrincipalRole(context.Background(), authkit.UnassignPrincipalRoleRequest{
					PrincipalID: testPrincipalID,
					RoleID:      "notes-reader",
				})
			},
		},
		{
			name: "list principal role assignments",
			run: func(service *management.Service) error {
				_, err := service.ListPrincipalRoleAssignments(context.Background(), testPrincipalID)

				return err
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			roles := newFakeRoleStore()
			roles.err = roleErr
			service := newServiceWithRoles(
				t,
				newFakePrincipalCreator(),
				roles,
				newFakeIdentityLinker(),
				newFakeAPITokens(),
			)

			require.ErrorIs(t, tt.run(service), roleErr)
		})
	}
}

func TestServiceRoleMethodsRequireRolePorts(t *testing.T) {
	service := management.NewService(management.Options{
		PrincipalCreator: newFakePrincipalCreator(),
		IdentityLinker:   newFakeIdentityLinker(),
		APITokens:        newFakeAPITokens(),
	})

	tests := []struct {
		name string
		run  func() error
	}{
		{
			name: "create role",
			run: func() error {
				_, runErr := service.CreateRole(context.Background(), authkit.CreateRoleRequest{
					ID: "notes-reader",
				})

				return runErr
			},
		},
		{
			name: "grant role action",
			run: func() error {
				return service.GrantRoleAction(context.Background(), authkit.GrantRoleActionRequest{
					RoleID: "notes-reader",
					Action: "notes:read",
				})
			},
		},
		{
			name: "assign principal role",
			run: func() error {
				return service.AssignPrincipalRole(context.Background(), authkit.AssignPrincipalRoleRequest{
					PrincipalID: testPrincipalID,
					RoleID:      "notes-reader",
				})
			},
		},
		{
			name: "unassign principal role",
			run: func() error {
				return service.UnassignPrincipalRole(context.Background(), authkit.UnassignPrincipalRoleRequest{
					PrincipalID: testPrincipalID,
					RoleID:      "notes-reader",
				})
			},
		},
		{
			name: "list principal role assignments",
			run: func() error {
				_, runErr := service.ListPrincipalRoleAssignments(context.Background(), testPrincipalID)

				return runErr
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Error(t, tt.run())
		})
	}
}
