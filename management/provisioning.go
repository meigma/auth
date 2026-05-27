package management

import (
	"context"
	"errors"
	"fmt"

	"github.com/meigma/authkit"
)

// CreateProvisioningRule creates a provisioning rule.
func (s *Service) CreateProvisioningRule(
	ctx context.Context,
	req authkit.CreateProvisioningRuleRequest,
) (authkit.ProvisioningRule, error) {
	if s.provisioningRuleCreator == nil {
		return authkit.ProvisioningRule{}, errors.New("management: provisioning rule creator is required")
	}

	rule, err := s.provisioningRuleCreator.CreateProvisioningRule(ctx, req)
	if err != nil {
		return authkit.ProvisioningRule{}, fmt.Errorf("management: create provisioning rule: %w", err)
	}

	return rule, nil
}

// UpdateProvisioningRule updates a provisioning rule.
func (s *Service) UpdateProvisioningRule(
	ctx context.Context,
	req authkit.UpdateProvisioningRuleRequest,
) (authkit.ProvisioningRule, error) {
	if s.provisioningRuleUpdater == nil {
		return authkit.ProvisioningRule{}, errors.New("management: provisioning rule updater is required")
	}

	rule, err := s.provisioningRuleUpdater.UpdateProvisioningRule(ctx, req)
	if err != nil {
		return authkit.ProvisioningRule{}, fmt.Errorf("management: update provisioning rule: %w", err)
	}

	return rule, nil
}

// DeleteProvisioningRule deletes a provisioning rule.
func (s *Service) DeleteProvisioningRule(ctx context.Context, id string) error {
	if s.provisioningRuleDeleter == nil {
		return errors.New("management: provisioning rule deleter is required")
	}

	if err := s.provisioningRuleDeleter.DeleteProvisioningRule(ctx, id); err != nil {
		return fmt.Errorf("management: delete provisioning rule: %w", err)
	}

	return nil
}

// FindProvisioningRule returns a provisioning rule by ID.
func (s *Service) FindProvisioningRule(ctx context.Context, id string) (authkit.ProvisioningRule, error) {
	if s.provisioningRuleFinder == nil {
		return authkit.ProvisioningRule{}, errors.New("management: provisioning rule finder is required")
	}

	rule, err := s.provisioningRuleFinder.FindProvisioningRule(ctx, id)
	if err != nil {
		return authkit.ProvisioningRule{}, fmt.Errorf("management: find provisioning rule: %w", err)
	}

	return rule, nil
}

// ListProvisioningRules returns provisioning rules.
func (s *Service) ListProvisioningRules(ctx context.Context) ([]authkit.ProvisioningRule, error) {
	if s.provisioningRuleLister == nil {
		return nil, errors.New("management: provisioning rule lister is required")
	}

	rules, err := s.provisioningRuleLister.ListProvisioningRules(ctx)
	if err != nil {
		return nil, fmt.Errorf("management: list provisioning rules: %w", err)
	}

	return rules, nil
}
