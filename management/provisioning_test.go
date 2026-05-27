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

func TestServiceProvisioningRuleMethods(t *testing.T) {
	rules := newFakeProvisioningRuleStore()
	rules.rule = provisioningRule()
	service := newServiceWithProvisioningRules(
		t,
		newFakePrincipalCreator(),
		newFakeRoleStore(),
		rules,
		newFakeIdentityLinker(),
		newFakeAPITokens(),
	)
	createReq := authkit.CreateProvisioningRuleRequest{
		ID:            rules.rule.ID,
		DisplayName:   rules.rule.DisplayName,
		Provider:      rules.rule.Provider,
		Condition:     rules.rule.Condition,
		AssignRoleIDs: rules.rule.AssignRoleIDs,
		Enabled:       rules.rule.Enabled,
	}
	updateReq := authkit.UpdateProvisioningRuleRequest{
		ID:            rules.rule.ID,
		DisplayName:   "Updated",
		Provider:      rules.rule.Provider,
		Condition:     rules.rule.Condition,
		AssignRoleIDs: rules.rule.AssignRoleIDs,
		Enabled:       false,
	}

	created, err := service.CreateProvisioningRule(context.Background(), createReq)
	require.NoError(t, err)
	assert.Equal(t, rules.rule, created)
	assert.Equal(t, []authkit.CreateProvisioningRuleRequest{createReq}, rules.createRequests)

	updated, err := service.UpdateProvisioningRule(context.Background(), updateReq)
	require.NoError(t, err)
	assert.Equal(t, rules.rule, updated)
	assert.Equal(t, []authkit.UpdateProvisioningRuleRequest{updateReq}, rules.updateRequests)

	found, err := service.FindProvisioningRule(context.Background(), rules.rule.ID)
	require.NoError(t, err)
	assert.Equal(t, rules.rule, found)
	assert.Equal(t, []string{rules.rule.ID}, rules.findIDs)

	listed, err := service.ListProvisioningRules(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []authkit.ProvisioningRule{rules.rule}, listed)
	assert.Equal(t, 1, rules.listCalls)

	require.NoError(t, service.DeleteProvisioningRule(context.Background(), rules.rule.ID))
	assert.Equal(t, []string{rules.rule.ID}, rules.deleteIDs)
}

func TestServiceWrapsProvisioningRuleErrors(t *testing.T) {
	ruleErr := errors.New("rule failed")

	tests := []struct {
		name string
		run  func(*management.Service) error
	}{
		{
			name: "create",
			run: func(service *management.Service) error {
				_, err := service.CreateProvisioningRule(context.Background(), authkit.CreateProvisioningRuleRequest{
					ID: "engineering-readers",
				})

				return err
			},
		},
		{
			name: "update",
			run: func(service *management.Service) error {
				_, err := service.UpdateProvisioningRule(context.Background(), authkit.UpdateProvisioningRuleRequest{
					ID: "engineering-readers",
				})

				return err
			},
		},
		{
			name: "delete",
			run: func(service *management.Service) error {
				return service.DeleteProvisioningRule(context.Background(), "engineering-readers")
			},
		},
		{
			name: "find",
			run: func(service *management.Service) error {
				_, err := service.FindProvisioningRule(context.Background(), "engineering-readers")

				return err
			},
		},
		{
			name: "list",
			run: func(service *management.Service) error {
				_, err := service.ListProvisioningRules(context.Background())

				return err
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rules := newFakeProvisioningRuleStore()
			rules.err = ruleErr
			service := newServiceWithProvisioningRules(
				t,
				newFakePrincipalCreator(),
				newFakeRoleStore(),
				rules,
				newFakeIdentityLinker(),
				newFakeAPITokens(),
			)

			require.ErrorIs(t, tt.run(service), ruleErr)
		})
	}
}

func TestServiceProvisioningRuleMethodsRequirePorts(t *testing.T) {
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
			name: "create",
			run: func() error {
				_, runErr := service.CreateProvisioningRule(
					context.Background(),
					authkit.CreateProvisioningRuleRequest{},
				)

				return runErr
			},
		},
		{
			name: "update",
			run: func() error {
				_, runErr := service.UpdateProvisioningRule(
					context.Background(),
					authkit.UpdateProvisioningRuleRequest{},
				)

				return runErr
			},
		},
		{
			name: "delete",
			run: func() error {
				return service.DeleteProvisioningRule(context.Background(), "engineering-readers")
			},
		},
		{
			name: "find",
			run: func() error {
				_, runErr := service.FindProvisioningRule(context.Background(), "engineering-readers")

				return runErr
			},
		},
		{
			name: "list",
			run: func() error {
				_, runErr := service.ListProvisioningRules(context.Background())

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
