package management_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/management"
	authkitmocks "github.com/meigma/authkit/mocks/authkit"
)

func TestServiceCreateRole(t *testing.T) {
	want := authkit.Role{
		ID:          "notes-reader",
		DisplayName: "Notes reader",
		Description: "Can read notes.",
	}
	req := authkit.CreateRoleRequest{
		ID:          want.ID,
		DisplayName: want.DisplayName,
		Description: want.Description,
	}
	creator := authkitmocks.NewRoleCreator(t)
	creator.EXPECT().CreateRole(mock.Anything, req).Return(want, nil)
	service := management.NewService(management.Options{RoleCreator: creator})

	role, err := service.CreateRole(context.Background(), req)

	require.NoError(t, err)
	assert.Equal(t, want, role)
}

func TestServiceGrantRoleAction(t *testing.T) {
	req := authkit.GrantRoleActionRequest{
		RoleID: "notes-reader",
		Action: "notes:read",
	}
	granter := authkitmocks.NewRoleActionGranter(t)
	granter.EXPECT().GrantRoleAction(mock.Anything, req).Return(nil)
	service := management.NewService(management.Options{RoleActionGranter: granter})

	require.NoError(t, service.GrantRoleAction(context.Background(), req))
}

func TestServiceAssignPrincipalRole(t *testing.T) {
	req := authkit.AssignPrincipalRoleRequest{
		PrincipalID: testPrincipalID,
		RoleID:      "notes-reader",
	}
	assigner := authkitmocks.NewPrincipalRoleAssigner(t)
	assigner.EXPECT().AssignPrincipalRole(mock.Anything, req).Return(nil)
	service := management.NewService(management.Options{PrincipalRoleAssigner: assigner})

	require.NoError(t, service.AssignPrincipalRole(context.Background(), req))
}

func TestServiceUnassignPrincipalRole(t *testing.T) {
	req := authkit.UnassignPrincipalRoleRequest{
		PrincipalID: testPrincipalID,
		RoleID:      "notes-reader",
	}
	unassigner := authkitmocks.NewPrincipalRoleUnassigner(t)
	unassigner.EXPECT().UnassignPrincipalRole(mock.Anything, req).Return(nil)
	service := management.NewService(management.Options{PrincipalRoleUnassigner: unassigner})

	require.NoError(t, service.UnassignPrincipalRole(context.Background(), req))
}

func TestServiceListPrincipalRoleAssignments(t *testing.T) {
	want := []authkit.PrincipalRoleAssignment{
		{PrincipalID: testPrincipalID, RoleID: "notes-reader"},
	}
	lister := authkitmocks.NewPrincipalRoleAssignmentLister(t)
	lister.EXPECT().ListPrincipalRoleAssignments(mock.Anything, testPrincipalID).Return(want, nil)
	service := management.NewService(management.Options{PrincipalRoleAssignmentLister: lister})

	assignments, err := service.ListPrincipalRoleAssignments(context.Background(), testPrincipalID)

	require.NoError(t, err)
	assert.Equal(t, want, assignments)
}

func TestServiceWrapsRoleErrors(t *testing.T) {
	roleErr := errors.New("role failed")

	tests := []struct {
		name string
		run  func(t *testing.T) error
	}{
		{
			name: "create role",
			run: func(t *testing.T) error {
				t.Helper()
				creator := authkitmocks.NewRoleCreator(t)
				creator.EXPECT().
					CreateRole(mock.Anything, mock.Anything).
					Return(authkit.Role{}, roleErr)
				service := management.NewService(management.Options{RoleCreator: creator})
				_, err := service.CreateRole(context.Background(), authkit.CreateRoleRequest{ID: "notes-reader"})

				return err
			},
		},
		{
			name: "grant role action",
			run: func(t *testing.T) error {
				t.Helper()
				granter := authkitmocks.NewRoleActionGranter(t)
				granter.EXPECT().GrantRoleAction(mock.Anything, mock.Anything).Return(roleErr)
				service := management.NewService(management.Options{RoleActionGranter: granter})

				return service.GrantRoleAction(context.Background(), authkit.GrantRoleActionRequest{
					RoleID: "notes-reader",
					Action: "notes:read",
				})
			},
		},
		{
			name: "assign principal role",
			run: func(t *testing.T) error {
				t.Helper()
				assigner := authkitmocks.NewPrincipalRoleAssigner(t)
				assigner.EXPECT().AssignPrincipalRole(mock.Anything, mock.Anything).Return(roleErr)
				service := management.NewService(management.Options{PrincipalRoleAssigner: assigner})

				return service.AssignPrincipalRole(context.Background(), authkit.AssignPrincipalRoleRequest{
					PrincipalID: testPrincipalID,
					RoleID:      "notes-reader",
				})
			},
		},
		{
			name: "unassign principal role",
			run: func(t *testing.T) error {
				t.Helper()
				unassigner := authkitmocks.NewPrincipalRoleUnassigner(t)
				unassigner.EXPECT().UnassignPrincipalRole(mock.Anything, mock.Anything).Return(roleErr)
				service := management.NewService(management.Options{PrincipalRoleUnassigner: unassigner})

				return service.UnassignPrincipalRole(context.Background(), authkit.UnassignPrincipalRoleRequest{
					PrincipalID: testPrincipalID,
					RoleID:      "notes-reader",
				})
			},
		},
		{
			name: "list principal role assignments",
			run: func(t *testing.T) error {
				t.Helper()
				lister := authkitmocks.NewPrincipalRoleAssignmentLister(t)
				lister.EXPECT().
					ListPrincipalRoleAssignments(mock.Anything, mock.Anything).
					Return(nil, roleErr)
				service := management.NewService(management.Options{PrincipalRoleAssignmentLister: lister})
				_, err := service.ListPrincipalRoleAssignments(context.Background(), testPrincipalID)

				return err
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.ErrorIs(t, tt.run(t), roleErr)
		})
	}
}

func TestServiceRoleMethodsRequireRolePorts(t *testing.T) {
	service := management.NewService(management.Options{})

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
