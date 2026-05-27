package management

import (
	"context"
	"errors"
	"fmt"

	"github.com/meigma/authkit"
)

// CreateRole creates a local role.
func (s *Service) CreateRole(
	ctx context.Context,
	req authkit.CreateRoleRequest,
) (authkit.Role, error) {
	if s.roleCreator == nil {
		return authkit.Role{}, errors.New("management: role creator is required")
	}

	role, err := s.roleCreator.CreateRole(ctx, req)
	if err != nil {
		return authkit.Role{}, fmt.Errorf("management: create role: %w", err)
	}

	return role, nil
}

// GrantRoleAction grants an authorization action to a local role.
func (s *Service) GrantRoleAction(ctx context.Context, req authkit.GrantRoleActionRequest) error {
	if s.roleActionGranter == nil {
		return errors.New("management: role action granter is required")
	}

	if err := s.roleActionGranter.GrantRoleAction(ctx, req); err != nil {
		return fmt.Errorf("management: grant role action: %w", err)
	}

	return nil
}

// AssignPrincipalRole assigns a principal to a local role.
func (s *Service) AssignPrincipalRole(ctx context.Context, req authkit.AssignPrincipalRoleRequest) error {
	if s.principalRoleAssigner == nil {
		return errors.New("management: principal role assigner is required")
	}

	if err := s.principalRoleAssigner.AssignPrincipalRole(ctx, req); err != nil {
		return fmt.Errorf("management: assign principal role: %w", err)
	}

	return nil
}

// UnassignPrincipalRole removes a principal from a local role.
func (s *Service) UnassignPrincipalRole(ctx context.Context, req authkit.UnassignPrincipalRoleRequest) error {
	if s.principalRoleUnassigner == nil {
		return errors.New("management: principal role unassigner is required")
	}

	if err := s.principalRoleUnassigner.UnassignPrincipalRole(ctx, req); err != nil {
		return fmt.Errorf("management: unassign principal role: %w", err)
	}

	return nil
}

// ListPrincipalRoleAssignments returns role assignments for a principal.
func (s *Service) ListPrincipalRoleAssignments(
	ctx context.Context,
	principalID string,
) ([]authkit.PrincipalRoleAssignment, error) {
	if s.roleAssignmentLister == nil {
		return nil, errors.New("management: principal role assignment lister is required")
	}

	assignments, err := s.roleAssignmentLister.ListPrincipalRoleAssignments(ctx, principalID)
	if err != nil {
		return nil, fmt.Errorf("management: list principal role assignments: %w", err)
	}

	return assignments, nil
}
