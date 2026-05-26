package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/meigma/authkit"
)

// CreateRole creates a local role. Returns an error if a role with the same
// ID already exists.
func (s *Store) CreateRole(ctx context.Context, req authkit.CreateRoleRequest) (authkit.Role, error) {
	if err := ctx.Err(); err != nil {
		return authkit.Role{}, err
	}
	if req.ID == "" {
		return authkit.Role{}, errors.New("postgres: role ID is required")
	}

	role := authkit.Role(req)
	if _, err := s.pool.Exec(
		ctx,
		`insert into authkit_roles (id, display_name, description)
		values ($1, $2, $3)`,
		role.ID,
		role.DisplayName,
		role.Description,
	); err != nil {
		if isPostgresCode(err, uniqueViolation) {
			return authkit.Role{}, fmt.Errorf("postgres: role %q already exists", req.ID)
		}

		return authkit.Role{}, fmt.Errorf("postgres: create role: %w", err)
	}

	return role, nil
}

// GrantRoleAction grants an action to a local role. Idempotent via
// `on conflict do nothing`. Returns an error if the role does not exist.
func (s *Store) GrantRoleAction(ctx context.Context, req authkit.GrantRoleActionRequest) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if req.RoleID == "" {
		return errors.New("postgres: role ID is required")
	}
	if req.Action == "" {
		return errors.New("postgres: action is required")
	}

	if _, err := s.pool.Exec(
		ctx,
		`insert into authkit_role_actions (role_id, action)
		values ($1, $2)
		on conflict (role_id, action) do nothing`,
		req.RoleID,
		req.Action,
	); err != nil {
		if isPostgresCode(err, foreignKeyViolation) {
			return fmt.Errorf("postgres: role %q does not exist", req.RoleID)
		}

		return fmt.Errorf("postgres: grant role action: %w", err)
	}

	return nil
}

// AssignPrincipalRole assigns principal req.PrincipalID to local role
// req.RoleID. Idempotent via `on conflict do nothing`. Returns an error if
// either side of the join is missing.
func (s *Store) AssignPrincipalRole(ctx context.Context, req authkit.AssignPrincipalRoleRequest) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if req.PrincipalID == "" {
		return errors.New("postgres: principal ID is required")
	}
	if req.RoleID == "" {
		return errors.New("postgres: role ID is required")
	}

	if _, err := s.pool.Exec(
		ctx,
		`insert into authkit_principal_roles (principal_id, role_id)
		values ($1, $2)
		on conflict (principal_id, role_id) do nothing`,
		req.PrincipalID,
		req.RoleID,
	); err != nil {
		if isPostgresCode(err, foreignKeyViolation) {
			return fmt.Errorf(
				"postgres: principal %q or role %q does not exist",
				req.PrincipalID,
				req.RoleID,
			)
		}

		return fmt.Errorf("postgres: assign principal role: %w", err)
	}

	return nil
}

// UnassignPrincipalRole removes principal req.PrincipalID from local role
// req.RoleID. Idempotent: deleting a non-existent assignment is not an
// error. Returns `authkit.ErrPrincipalNotFound` when the principal itself
// is missing, or a generic error when the role is missing.
func (s *Store) UnassignPrincipalRole(ctx context.Context, req authkit.UnassignPrincipalRoleRequest) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if req.PrincipalID == "" {
		return errors.New("postgres: principal ID is required")
	}
	if req.RoleID == "" {
		return errors.New("postgres: role ID is required")
	}

	exists, err := s.principalExists(ctx, req.PrincipalID)
	if err != nil {
		return err
	}
	if !exists {
		return authkit.ErrPrincipalNotFound
	}
	roleExists, err := s.roleExists(ctx, req.RoleID)
	if err != nil {
		return err
	}
	if !roleExists {
		return fmt.Errorf("postgres: role %q does not exist", req.RoleID)
	}

	if _, err := s.pool.Exec(
		ctx,
		`delete from authkit_principal_roles where principal_id = $1 and role_id = $2`,
		req.PrincipalID,
		req.RoleID,
	); err != nil {
		return fmt.Errorf("postgres: unassign principal role: %w", err)
	}

	return nil
}

// ListPrincipalRoleAssignments returns role assignments for principalID,
// sorted by role ID. Returns `authkit.ErrPrincipalNotFound` if the
// principal does not exist.
func (s *Store) ListPrincipalRoleAssignments(
	ctx context.Context,
	principalID string,
) ([]authkit.PrincipalRoleAssignment, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if principalID == "" {
		return nil, errors.New("postgres: principal ID is required")
	}

	exists, err := s.principalExists(ctx, principalID)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, authkit.ErrPrincipalNotFound
	}

	rows, err := s.pool.Query(
		ctx,
		`select principal_id, role_id
		from authkit_principal_roles
		where principal_id = $1
		order by role_id`,
		principalID,
	)
	if err != nil {
		return nil, fmt.Errorf("postgres: list principal role assignments: %w", err)
	}
	defer rows.Close()

	var assignments []authkit.PrincipalRoleAssignment
	for rows.Next() {
		var assignment authkit.PrincipalRoleAssignment
		if err := rows.Scan(&assignment.PrincipalID, &assignment.RoleID); err != nil {
			return nil, fmt.Errorf("postgres: scan principal role assignment: %w", err)
		}
		assignments = append(assignments, assignment)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: read principal role assignments: %w", err)
	}

	return assignments, nil
}

// ResolvePrincipalActions returns the distinct, sorted set of actions
// granted to principalID through its role assignments. Returns an error
// when the principal does not exist; returns nil (no error) when the
// principal exists but holds no granted actions.
func (s *Store) ResolvePrincipalActions(ctx context.Context, principalID string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if principalID == "" {
		return nil, errors.New("postgres: principal ID is required")
	}

	exists, err := s.principalExists(ctx, principalID)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("postgres: principal %q does not exist", principalID)
	}

	rows, err := s.pool.Query(
		ctx,
		`select distinct ra.action
		from authkit_principal_roles as pr
		join authkit_role_actions as ra on ra.role_id = pr.role_id
		where pr.principal_id = $1
		order by ra.action`,
		principalID,
	)
	if err != nil {
		return nil, fmt.Errorf("postgres: resolve principal actions: %w", err)
	}
	defer rows.Close()

	var actions []string
	for rows.Next() {
		var action string
		if err := rows.Scan(&action); err != nil {
			return nil, fmt.Errorf("postgres: scan principal action: %w", err)
		}
		actions = append(actions, action)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: read principal actions: %w", err)
	}

	return actions, nil
}

// roleExists reports whether roleID identifies an existing role. Used by
// methods that need to disambiguate "principal missing" from "role
// missing" in their error paths.
func (s *Store) roleExists(ctx context.Context, roleID string) (bool, error) {
	var exists bool
	if err := s.pool.QueryRow(
		ctx,
		`select exists(select 1 from authkit_roles where id = $1)`,
		roleID,
	).Scan(&exists); err != nil {
		return false, fmt.Errorf("postgres: find role: %w", err)
	}

	return exists, nil
}
