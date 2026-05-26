package memory

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/provisioning"
)

// CreateProvisioningRule creates a provisioning rule. The CEL condition is
// normalized at write time and validated against trusted providers and
// existing roles.
func (s *Store) CreateProvisioningRule(
	ctx context.Context,
	req authkit.CreateProvisioningRuleRequest,
) (authkit.ProvisioningRule, error) {
	if err := ctx.Err(); err != nil {
		return authkit.ProvisioningRule{}, err
	}

	rule := provisioningRuleFromCreate(req)

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.provisioningRules[rule.ID]; ok {
		return authkit.ProvisioningRule{}, fmt.Errorf("memory: provisioning rule %q already exists", rule.ID)
	}
	if err := s.validateProvisioningRuleLocked(rule); err != nil {
		return authkit.ProvisioningRule{}, err
	}

	s.provisioningRules[rule.ID] = cloneProvisioningRule(rule)

	return cloneProvisioningRule(rule), nil
}

// UpdateProvisioningRule replaces an existing provisioning rule wholesale.
// Returns `authkit.ErrProvisioningRuleNotFound` if no rule with the given ID
// exists.
func (s *Store) UpdateProvisioningRule(
	ctx context.Context,
	req authkit.UpdateProvisioningRuleRequest,
) (authkit.ProvisioningRule, error) {
	if err := ctx.Err(); err != nil {
		return authkit.ProvisioningRule{}, err
	}

	rule := provisioningRuleFromUpdate(req)

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.provisioningRules[rule.ID]; !ok {
		return authkit.ProvisioningRule{}, authkit.ErrProvisioningRuleNotFound
	}
	if err := s.validateProvisioningRuleLocked(rule); err != nil {
		return authkit.ProvisioningRule{}, err
	}

	s.provisioningRules[rule.ID] = cloneProvisioningRule(rule)

	return cloneProvisioningRule(rule), nil
}

// DeleteProvisioningRule removes the provisioning rule identified by id.
// Returns `authkit.ErrProvisioningRuleNotFound` if no such rule exists.
func (s *Store) DeleteProvisioningRule(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if id == "" {
		return errors.New("memory: provisioning rule ID is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.provisioningRules[id]; !ok {
		return authkit.ErrProvisioningRuleNotFound
	}

	delete(s.provisioningRules, id)

	return nil
}

// FindProvisioningRule returns the provisioning rule identified by id, or
// `authkit.ErrProvisioningRuleNotFound` if no such rule exists.
func (s *Store) FindProvisioningRule(ctx context.Context, id string) (authkit.ProvisioningRule, error) {
	if err := ctx.Err(); err != nil {
		return authkit.ProvisioningRule{}, err
	}
	if id == "" {
		return authkit.ProvisioningRule{}, errors.New("memory: provisioning rule ID is required")
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	rule, ok := s.provisioningRules[id]
	if !ok {
		return authkit.ProvisioningRule{}, authkit.ErrProvisioningRuleNotFound
	}

	return cloneProvisioningRule(rule), nil
}

// ListProvisioningRules returns all provisioning rules sorted by ID. Returns
// nil (no error) when no rules are stored.
func (s *Store) ListProvisioningRules(ctx context.Context) ([]authkit.ProvisioningRule, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	if len(s.provisioningRules) == 0 {
		return nil, nil
	}

	rules := make([]authkit.ProvisioningRule, 0, len(s.provisioningRules))
	for _, rule := range s.provisioningRules {
		rules = append(rules, cloneProvisioningRule(rule))
	}
	sort.Slice(rules, func(i, j int) bool {
		return rules[i].ID < rules[j].ID
	})

	return rules, nil
}

// validateProvisioningRuleLocked validates rule's structural fields, CEL
// condition, trusted provider, and referenced roles. Callers must hold s.mu.
func (s *Store) validateProvisioningRuleLocked(rule authkit.ProvisioningRule) error {
	if rule.ID == "" {
		return errors.New("memory: provisioning rule ID is required")
	}
	if rule.Provider == "" {
		return errors.New("memory: provisioning rule provider is required")
	}
	if _, ok := s.providers[rule.Provider]; !ok {
		return fmt.Errorf("memory: provider %q is not trusted", rule.Provider)
	}
	if err := provisioning.ValidateCondition(rule.Condition); err != nil {
		return fmt.Errorf("memory: %w", err)
	}
	if err := validateRequiredStrings("provisioning rule role ID", rule.AssignRoleIDs); err != nil {
		return fmt.Errorf("memory: %w", err)
	}
	for _, roleID := range rule.AssignRoleIDs {
		if _, ok := s.roles[roleID]; !ok {
			return fmt.Errorf("memory: role %q does not exist", roleID)
		}
	}

	return nil
}

// validateInitialRolesLocked validates that every roleID in roleIDs is a
// non-empty existing role. Callers must hold s.mu.
func (s *Store) validateInitialRolesLocked(roleIDs []string) error {
	if err := validateNonEmptyStrings("initial role ID", roleIDs); err != nil {
		return fmt.Errorf("memory: %w", err)
	}
	for _, roleID := range roleIDs {
		if _, ok := s.roles[roleID]; !ok {
			return fmt.Errorf("memory: role %q does not exist", roleID)
		}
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

// assignInitialRoles adds every roleID in roleIDs to principalID's role set.
// No-op when roleIDs is empty. Callers must hold s.mu.
func assignInitialRoles(principalRoles map[string]map[string]struct{}, principalID string, roleIDs []string) {
	roleIDs = uniqueStrings(roleIDs)
	if len(roleIDs) == 0 {
		return
	}
	if _, ok := principalRoles[principalID]; !ok {
		principalRoles[principalID] = make(map[string]struct{})
	}
	for _, roleID := range roleIDs {
		principalRoles[principalID][roleID] = struct{}{}
	}
}
