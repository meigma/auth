package memory

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/meigma/authkit"
)

// CreateRole creates a local role. Returns an error if a role with the same
// ID already exists.
func (s *Store) CreateRole(ctx context.Context, req authkit.CreateRoleRequest) (authkit.Role, error) {
	if err := ctx.Err(); err != nil {
		return authkit.Role{}, err
	}
	if req.ID == "" {
		return authkit.Role{}, errors.New("memory: role ID is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.roles[req.ID]; ok {
		return authkit.Role{}, fmt.Errorf("memory: role %q already exists", req.ID)
	}

	role := authkit.Role(req)
	s.roles[role.ID] = role

	return role, nil
}

// GrantRoleAction grants an action to a local role. Idempotent: repeated grants
// of the same action are no-ops.
func (s *Store) GrantRoleAction(ctx context.Context, req authkit.GrantRoleActionRequest) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if req.RoleID == "" {
		return errors.New("memory: role ID is required")
	}
	if req.Action == "" {
		return errors.New("memory: action is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.roles[req.RoleID]; !ok {
		return fmt.Errorf("memory: role %q does not exist", req.RoleID)
	}
	if _, ok := s.roleActions[req.RoleID]; !ok {
		s.roleActions[req.RoleID] = make(map[string]struct{})
	}
	s.roleActions[req.RoleID][req.Action] = struct{}{}

	return nil
}

// AssignPrincipalRole assigns principal req.PrincipalID to local role
// req.RoleID. Idempotent: repeated assignments are no-ops.
func (s *Store) AssignPrincipalRole(ctx context.Context, req authkit.AssignPrincipalRoleRequest) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if req.PrincipalID == "" {
		return errors.New("memory: principal ID is required")
	}
	if req.RoleID == "" {
		return errors.New("memory: role ID is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.principals[req.PrincipalID]; !ok {
		return fmt.Errorf("memory: principal %q does not exist", req.PrincipalID)
	}
	if _, ok := s.roles[req.RoleID]; !ok {
		return fmt.Errorf("memory: role %q does not exist", req.RoleID)
	}
	if _, ok := s.principalRoles[req.PrincipalID]; !ok {
		s.principalRoles[req.PrincipalID] = make(map[string]struct{})
	}
	s.principalRoles[req.PrincipalID][req.RoleID] = struct{}{}

	return nil
}

// UnassignPrincipalRole removes principal req.PrincipalID from local role
// req.RoleID. Idempotent: repeated removals are no-ops. Returns
// `authkit.ErrPrincipalNotFound` if the principal does not exist.
func (s *Store) UnassignPrincipalRole(ctx context.Context, req authkit.UnassignPrincipalRoleRequest) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if req.PrincipalID == "" {
		return errors.New("memory: principal ID is required")
	}
	if req.RoleID == "" {
		return errors.New("memory: role ID is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.principals[req.PrincipalID]; !ok {
		return authkit.ErrPrincipalNotFound
	}
	if _, ok := s.roles[req.RoleID]; !ok {
		return fmt.Errorf("memory: role %q does not exist", req.RoleID)
	}
	delete(s.principalRoles[req.PrincipalID], req.RoleID)
	if len(s.principalRoles[req.PrincipalID]) == 0 {
		delete(s.principalRoles, req.PrincipalID)
	}

	return nil
}

// ListPrincipalRoleAssignments returns role assignments for principalID,
// sorted by role ID. Returns `authkit.ErrPrincipalNotFound` if the principal
// does not exist.
func (s *Store) ListPrincipalRoleAssignments(
	ctx context.Context,
	principalID string,
) ([]authkit.PrincipalRoleAssignment, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if principalID == "" {
		return nil, errors.New("memory: principal ID is required")
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	if _, ok := s.principals[principalID]; !ok {
		return nil, authkit.ErrPrincipalNotFound
	}

	assignments := make([]authkit.PrincipalRoleAssignment, 0, len(s.principalRoles[principalID]))
	for roleID := range s.principalRoles[principalID] {
		assignments = append(assignments, authkit.PrincipalRoleAssignment{
			PrincipalID: principalID,
			RoleID:      roleID,
		})
	}
	sort.Slice(assignments, func(i, j int) bool {
		return assignments[i].RoleID < assignments[j].RoleID
	})

	return assignments, nil
}

// ResolvePrincipalActions returns the distinct, sorted set of actions granted
// to principalID through its role assignments. Returns nil (no error) when
// the principal exists but holds no granted actions.
func (s *Store) ResolvePrincipalActions(ctx context.Context, principalID string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if principalID == "" {
		return nil, errors.New("memory: principal ID is required")
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	if _, ok := s.principals[principalID]; !ok {
		return nil, fmt.Errorf("memory: principal %q does not exist", principalID)
	}

	actions := make(map[string]struct{})
	for roleID := range s.principalRoles[principalID] {
		for action := range s.roleActions[roleID] {
			actions[action] = struct{}{}
		}
	}
	if len(actions) == 0 {
		return nil, nil
	}

	resolved := make([]string, 0, len(actions))
	for action := range actions {
		resolved = append(resolved, action)
	}
	sort.Strings(resolved)

	return resolved, nil
}
