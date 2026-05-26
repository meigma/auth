package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/provisioning"
)

// CreateProvisioningRule creates a provisioning rule. The CEL condition is
// normalized at write time, the provider must be trusted, and every role in
// AssignRoleIDs must already exist. The full insert (rule + role
// assignments) runs in one transaction so a partial insert never escapes.
func (s *Store) CreateProvisioningRule(
	ctx context.Context,
	req authkit.CreateProvisioningRuleRequest,
) (authkit.ProvisioningRule, error) {
	if err := ctx.Err(); err != nil {
		return authkit.ProvisioningRule{}, err
	}

	rule := provisioningRuleFromCreate(req)

	return withTx(ctx, s.pool, "create provisioning rule", func(tx pgx.Tx) (authkit.ProvisioningRule, error) {
		if err := validateProvisioningRule(ctx, tx, rule); err != nil {
			return authkit.ProvisioningRule{}, err
		}
		if err := insertProvisioningRule(ctx, tx, rule); err != nil {
			return authkit.ProvisioningRule{}, err
		}
		if err := insertProvisioningRuleRoles(ctx, tx, rule.ID, rule.AssignRoleIDs); err != nil {
			return authkit.ProvisioningRule{}, err
		}

		return cloneProvisioningRule(rule), nil
	})
}

// UpdateProvisioningRule replaces an existing provisioning rule wholesale.
// Returns `authkit.ErrProvisioningRuleNotFound` if no rule with the given
// ID exists. Like CreateProvisioningRule, the row update and the role
// rewrite run in one transaction.
func (s *Store) UpdateProvisioningRule(
	ctx context.Context,
	req authkit.UpdateProvisioningRuleRequest,
) (authkit.ProvisioningRule, error) {
	if err := ctx.Err(); err != nil {
		return authkit.ProvisioningRule{}, err
	}

	rule := provisioningRuleFromUpdate(req)

	return withTx(ctx, s.pool, "update provisioning rule", func(tx pgx.Tx) (authkit.ProvisioningRule, error) {
		exists, err := provisioningRuleExists(ctx, tx, rule.ID)
		if err != nil {
			return authkit.ProvisioningRule{}, err
		}
		if !exists {
			return authkit.ProvisioningRule{}, authkit.ErrProvisioningRuleNotFound
		}
		if validateErr := validateProvisioningRule(ctx, tx, rule); validateErr != nil {
			return authkit.ProvisioningRule{}, validateErr
		}

		tag, err := tx.Exec(
			ctx,
			`update authkit_provisioning_rules
			set display_name = $2,
				provider = $3,
				condition = $4,
				enabled = $5,
				updated_at = now()
			where id = $1`,
			rule.ID,
			rule.DisplayName,
			rule.Provider,
			rule.Condition,
			rule.Enabled,
		)
		if err != nil {
			return authkit.ProvisioningRule{}, fmt.Errorf("postgres: update provisioning rule: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return authkit.ProvisioningRule{}, authkit.ErrProvisioningRuleNotFound
		}
		// Replace the existing role assignments wholesale so the new rule's
		// AssignRoleIDs are the authoritative set.
		if _, err := tx.Exec(
			ctx,
			`delete from authkit_provisioning_rule_roles where rule_id = $1`,
			rule.ID,
		); err != nil {
			return authkit.ProvisioningRule{}, fmt.Errorf("postgres: clear provisioning rule roles: %w", err)
		}
		if err := insertProvisioningRuleRoles(ctx, tx, rule.ID, rule.AssignRoleIDs); err != nil {
			return authkit.ProvisioningRule{}, err
		}

		return cloneProvisioningRule(rule), nil
	})
}

// DeleteProvisioningRule removes the provisioning rule identified by id.
// Returns `authkit.ErrProvisioningRuleNotFound` if no such rule exists.
func (s *Store) DeleteProvisioningRule(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if id == "" {
		return errors.New("postgres: provisioning rule ID is required")
	}

	tag, err := s.pool.Exec(ctx, `delete from authkit_provisioning_rules where id = $1`, id)
	if err != nil {
		return fmt.Errorf("postgres: delete provisioning rule: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return authkit.ErrProvisioningRuleNotFound
	}

	return nil
}

// FindProvisioningRule returns the provisioning rule identified by id, or
// `authkit.ErrProvisioningRuleNotFound` if no such rule exists.
func (s *Store) FindProvisioningRule(ctx context.Context, id string) (authkit.ProvisioningRule, error) {
	if err := ctx.Err(); err != nil {
		return authkit.ProvisioningRule{}, err
	}
	if id == "" {
		return authkit.ProvisioningRule{}, errors.New("postgres: provisioning rule ID is required")
	}

	rule, err := findProvisioningRule(ctx, s.pool, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return authkit.ProvisioningRule{}, authkit.ErrProvisioningRuleNotFound
	}
	if err != nil {
		return authkit.ProvisioningRule{}, err
	}

	return rule, nil
}

// ListProvisioningRules returns all provisioning rules sorted by ID. Returns
// nil (no error) when no rules are stored.
func (s *Store) ListProvisioningRules(ctx context.Context) ([]authkit.ProvisioningRule, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	rows, err := s.pool.Query(
		ctx,
		`select r.id, r.display_name, r.provider, r.condition, r.enabled,
			coalesce(array_agg(rr.role_id order by rr.role_id)
				filter (where rr.role_id is not null), '{}'::text[]) as role_ids
		from authkit_provisioning_rules as r
		left join authkit_provisioning_rule_roles as rr on rr.rule_id = r.id
		group by r.id
		order by r.id`,
	)
	if err != nil {
		return nil, fmt.Errorf("postgres: list provisioning rules: %w", err)
	}
	defer rows.Close()

	var rules []authkit.ProvisioningRule
	for rows.Next() {
		rule, scanErr := scanProvisioningRule(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		rules = append(rules, rule)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: read provisioning rules: %w", err)
	}

	return rules, nil
}

// validateProvisioningRule validates rule's structural fields, CEL
// condition, trusted provider, and referenced roles using query (a pool or
// a transaction). Used by both CreateProvisioningRule and
// UpdateProvisioningRule.
func validateProvisioningRule(ctx context.Context, query queryExecutor, rule authkit.ProvisioningRule) error {
	if rule.ID == "" {
		return errors.New("postgres: provisioning rule ID is required")
	}
	if rule.Provider == "" {
		return errors.New("postgres: provisioning rule provider is required")
	}
	if err := provisioning.ValidateCondition(rule.Condition); err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	if err := validateRequiredStrings("provisioning rule role ID", rule.AssignRoleIDs); err != nil {
		return fmt.Errorf("postgres: %w", err)
	}

	_, err := findTrustedProvider(ctx, query, rule.Provider)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("postgres: provider %q is not trusted", rule.Provider)
	}
	if err != nil {
		return err
	}

	var roleCount int
	if err := query.QueryRow(
		ctx,
		`select count(*) from authkit_roles where id = any($1)`,
		rule.AssignRoleIDs,
	).Scan(&roleCount); err != nil {
		return fmt.Errorf("postgres: validate provisioning rule roles: %w", err)
	}
	if roleCount != len(rule.AssignRoleIDs) {
		return errors.New("postgres: provisioning rule references missing role")
	}

	return nil
}

// provisioningRuleExists reports whether a provisioning rule with the
// supplied id is already stored.
func provisioningRuleExists(ctx context.Context, query rowQuerier, id string) (bool, error) {
	var exists bool
	if err := query.QueryRow(
		ctx,
		`select exists(select 1 from authkit_provisioning_rules where id = $1)`,
		id,
	).Scan(&exists); err != nil {
		return false, fmt.Errorf("postgres: find provisioning rule: %w", err)
	}

	return exists, nil
}

// insertProvisioningRule inserts a single rule row, mapping a
// uniqueViolation to a friendlier "already exists" error.
func insertProvisioningRule(ctx context.Context, exec sqlExecutor, rule authkit.ProvisioningRule) error {
	if _, err := exec.Exec(
		ctx,
		`insert into authkit_provisioning_rules
			(id, display_name, provider, condition, enabled)
		values ($1, $2, $3, $4, $5)`,
		rule.ID,
		rule.DisplayName,
		rule.Provider,
		rule.Condition,
		rule.Enabled,
	); err != nil {
		if isPostgresCode(err, uniqueViolation) {
			return fmt.Errorf("postgres: provisioning rule %q already exists", rule.ID)
		}

		return fmt.Errorf("postgres: create provisioning rule: %w", err)
	}

	return nil
}

// insertProvisioningRuleRoles inserts ruleID's role-assignment join rows.
// Idempotent via `on conflict do nothing`; an empty roleIDs slice is a
// no-op.
func insertProvisioningRuleRoles(
	ctx context.Context,
	exec sqlExecutor,
	ruleID string,
	roleIDs []string,
) error {
	if len(roleIDs) == 0 {
		return nil
	}
	if _, err := exec.Exec(
		ctx,
		`insert into authkit_provisioning_rule_roles (rule_id, role_id)
		select $1, unnest($2::text[])
		on conflict (rule_id, role_id) do nothing`,
		ruleID,
		roleIDs,
	); err != nil {
		return fmt.Errorf("postgres: assign provisioning rule roles: %w", err)
	}

	return nil
}

// findProvisioningRule reads a single provisioning rule with its assigned
// role IDs aggregated via array_agg. Returns `pgx.ErrNoRows` when the rule
// is missing; callers translate this to
// `authkit.ErrProvisioningRuleNotFound`.
func findProvisioningRule(
	ctx context.Context,
	query rowQuerier,
	id string,
) (authkit.ProvisioningRule, error) {
	rule, err := scanProvisioningRule(query.QueryRow(
		ctx,
		`select r.id, r.display_name, r.provider, r.condition, r.enabled,
			coalesce(array_agg(rr.role_id order by rr.role_id)
				filter (where rr.role_id is not null), '{}'::text[]) as role_ids
		from authkit_provisioning_rules as r
		left join authkit_provisioning_rule_roles as rr on rr.rule_id = r.id
		where r.id = $1
		group by r.id`,
		id,
	))
	if err != nil {
		return authkit.ProvisioningRule{}, err
	}

	return rule, nil
}

// scanProvisioningRule reads a provisioning rule row from row (a pgx.Row
// or pgx.Rows). The row must select id, display_name, provider, condition,
// enabled, and an aggregated role_ids text[] in that order.
func scanProvisioningRule(row scanner) (authkit.ProvisioningRule, error) {
	var rule authkit.ProvisioningRule
	if err := row.Scan(
		&rule.ID,
		&rule.DisplayName,
		&rule.Provider,
		&rule.Condition,
		&rule.Enabled,
		&rule.AssignRoleIDs,
	); err != nil {
		return authkit.ProvisioningRule{}, err
	}

	return cloneProvisioningRule(rule), nil
}

// assignInitialRoles attaches roleIDs to principalID. Used by
// ProvisionIdentity. An empty roleIDs slice is a no-op; a non-empty slice
// must contain only non-empty entries. Maps a foreign-key violation back to
// a "initial role does not exist" error.
func assignInitialRoles(ctx context.Context, exec sqlExecutor, principalID string, roleIDs []string) error {
	roleIDs = uniqueStrings(roleIDs)
	if err := validateNonEmptyStrings("initial role ID", roleIDs); err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	if len(roleIDs) == 0 {
		return nil
	}

	if _, err := exec.Exec(
		ctx,
		`insert into authkit_principal_roles (principal_id, role_id)
		select $1, unnest($2::text[])
		on conflict (principal_id, role_id) do nothing`,
		principalID,
		roleIDs,
	); err != nil {
		if isPostgresCode(err, foreignKeyViolation) {
			return errors.New("postgres: initial role does not exist")
		}

		return fmt.Errorf("postgres: assign initial roles: %w", err)
	}

	return nil
}

// provisioningRuleFromCreate converts a create request into a normalized
// ProvisioningRule (condition normalized, role IDs deduplicated and copied).
func provisioningRuleFromCreate(req authkit.CreateProvisioningRuleRequest) authkit.ProvisioningRule {
	return normalizeProvisioningRule(authkit.ProvisioningRule{
		ID:            req.ID,
		DisplayName:   req.DisplayName,
		Provider:      req.Provider,
		Condition:     provisioning.NormalizeCondition(req.Condition),
		AssignRoleIDs: cloneStrings(req.AssignRoleIDs),
		Enabled:       req.Enabled,
	})
}

// provisioningRuleFromUpdate converts an update request into a normalized
// ProvisioningRule using the same normalization rules as
// provisioningRuleFromCreate.
func provisioningRuleFromUpdate(req authkit.UpdateProvisioningRuleRequest) authkit.ProvisioningRule {
	return normalizeProvisioningRule(authkit.ProvisioningRule{
		ID:            req.ID,
		DisplayName:   req.DisplayName,
		Provider:      req.Provider,
		Condition:     provisioning.NormalizeCondition(req.Condition),
		AssignRoleIDs: cloneStrings(req.AssignRoleIDs),
		Enabled:       req.Enabled,
	})
}

// normalizeProvisioningRule deduplicates rule.AssignRoleIDs.
func normalizeProvisioningRule(rule authkit.ProvisioningRule) authkit.ProvisioningRule {
	rule.AssignRoleIDs = uniqueStrings(rule.AssignRoleIDs)

	return rule
}
