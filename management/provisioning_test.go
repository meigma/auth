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

func TestServiceProvisioningRuleMethods(t *testing.T) {
	rule := provisioningRule()
	createReq := authkit.CreateProvisioningRuleRequest{
		ID:            rule.ID,
		DisplayName:   rule.DisplayName,
		Provider:      rule.Provider,
		Condition:     rule.Condition,
		AssignRoleIDs: rule.AssignRoleIDs,
		Enabled:       rule.Enabled,
	}
	updateReq := authkit.UpdateProvisioningRuleRequest{
		ID:            rule.ID,
		DisplayName:   "Updated",
		Provider:      rule.Provider,
		Condition:     rule.Condition,
		AssignRoleIDs: rule.AssignRoleIDs,
		Enabled:       false,
	}

	creator := authkitmocks.NewProvisioningRuleCreator(t)
	creator.EXPECT().CreateProvisioningRule(mock.Anything, createReq).Return(rule, nil)
	updater := authkitmocks.NewProvisioningRuleUpdater(t)
	updater.EXPECT().UpdateProvisioningRule(mock.Anything, updateReq).Return(rule, nil)
	deleter := authkitmocks.NewProvisioningRuleDeleter(t)
	deleter.EXPECT().DeleteProvisioningRule(mock.Anything, rule.ID).Return(nil)
	finder := authkitmocks.NewProvisioningRuleFinder(t)
	finder.EXPECT().FindProvisioningRule(mock.Anything, rule.ID).Return(rule, nil)
	lister := authkitmocks.NewProvisioningRuleLister(t)
	lister.EXPECT().ListProvisioningRules(mock.Anything).Return([]authkit.ProvisioningRule{rule}, nil)
	service := management.NewService(management.Options{
		ProvisioningRuleCreator: creator,
		ProvisioningRuleUpdater: updater,
		ProvisioningRuleDeleter: deleter,
		ProvisioningRuleFinder:  finder,
		ProvisioningRuleLister:  lister,
	})

	created, err := service.CreateProvisioningRule(context.Background(), createReq)
	require.NoError(t, err)
	assert.Equal(t, rule, created)

	updated, err := service.UpdateProvisioningRule(context.Background(), updateReq)
	require.NoError(t, err)
	assert.Equal(t, rule, updated)

	found, err := service.FindProvisioningRule(context.Background(), rule.ID)
	require.NoError(t, err)
	assert.Equal(t, rule, found)

	listed, err := service.ListProvisioningRules(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []authkit.ProvisioningRule{rule}, listed)

	require.NoError(t, service.DeleteProvisioningRule(context.Background(), rule.ID))
}

func TestServiceWrapsProvisioningRuleErrors(t *testing.T) {
	ruleErr := errors.New("rule failed")

	tests := []struct {
		name string
		run  func(t *testing.T) error
	}{
		{
			name: "create",
			run: func(t *testing.T) error {
				t.Helper()
				creator := authkitmocks.NewProvisioningRuleCreator(t)
				creator.EXPECT().
					CreateProvisioningRule(mock.Anything, mock.Anything).
					Return(authkit.ProvisioningRule{}, ruleErr)
				service := management.NewService(management.Options{ProvisioningRuleCreator: creator})
				_, err := service.CreateProvisioningRule(
					context.Background(),
					authkit.CreateProvisioningRuleRequest{ID: "engineering-readers"},
				)

				return err
			},
		},
		{
			name: "update",
			run: func(t *testing.T) error {
				t.Helper()
				updater := authkitmocks.NewProvisioningRuleUpdater(t)
				updater.EXPECT().
					UpdateProvisioningRule(mock.Anything, mock.Anything).
					Return(authkit.ProvisioningRule{}, ruleErr)
				service := management.NewService(management.Options{ProvisioningRuleUpdater: updater})
				_, err := service.UpdateProvisioningRule(
					context.Background(),
					authkit.UpdateProvisioningRuleRequest{ID: "engineering-readers"},
				)

				return err
			},
		},
		{
			name: "delete",
			run: func(t *testing.T) error {
				t.Helper()
				deleter := authkitmocks.NewProvisioningRuleDeleter(t)
				deleter.EXPECT().DeleteProvisioningRule(mock.Anything, mock.Anything).Return(ruleErr)
				service := management.NewService(management.Options{ProvisioningRuleDeleter: deleter})

				return service.DeleteProvisioningRule(context.Background(), "engineering-readers")
			},
		},
		{
			name: "find",
			run: func(t *testing.T) error {
				t.Helper()
				finder := authkitmocks.NewProvisioningRuleFinder(t)
				finder.EXPECT().
					FindProvisioningRule(mock.Anything, mock.Anything).
					Return(authkit.ProvisioningRule{}, ruleErr)
				service := management.NewService(management.Options{ProvisioningRuleFinder: finder})
				_, err := service.FindProvisioningRule(context.Background(), "engineering-readers")

				return err
			},
		},
		{
			name: "list",
			run: func(t *testing.T) error {
				t.Helper()
				lister := authkitmocks.NewProvisioningRuleLister(t)
				lister.EXPECT().ListProvisioningRules(mock.Anything).Return(nil, ruleErr)
				service := management.NewService(management.Options{ProvisioningRuleLister: lister})
				_, err := service.ListProvisioningRules(context.Background())

				return err
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.ErrorIs(t, tt.run(t), ruleErr)
		})
	}
}

func TestServiceProvisioningRuleMethodsRequirePorts(t *testing.T) {
	service := management.NewService(management.Options{})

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
