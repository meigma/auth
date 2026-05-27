package management_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/management"
	authkitmocks "github.com/meigma/authkit/mocks/authkit"
	"github.com/meigma/authkit/proof/apikey"
	"github.com/meigma/authkit/store/memory"
)

func TestNewServiceAllowsSparseOptions(t *testing.T) {
	tests := []struct {
		name string
		opts management.Options
	}{
		{
			name: "no collaborators",
		},
		{
			name: "missing principal creator",
			opts: management.Options{
				IdentityLinker: authkitmocks.NewIdentityLinker(t),
				APITokens:      newFakeAPITokens(),
			},
		},
		{
			name: "missing identity linker",
			opts: management.Options{
				PrincipalCreator: authkitmocks.NewPrincipalCreator(t),
				APITokens:        newFakeAPITokens(),
			},
		},
		{
			name: "missing API tokens",
			opts: management.Options{
				PrincipalCreator: authkitmocks.NewPrincipalCreator(t),
				IdentityLinker:   authkitmocks.NewIdentityLinker(t),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service := management.NewService(tt.opts)

			assert.NotNil(t, service)
		})
	}
}

func TestServiceCoreMethodsRequirePorts(t *testing.T) {
	service := management.NewService(management.Options{})

	tests := []struct {
		name string
		run  func() error
		want string
	}{
		{
			name: "create principal",
			run: func() error {
				_, err := service.CreatePrincipal(context.Background(), authkit.CreatePrincipalRequest{
					Kind: authkit.PrincipalKindService,
				})

				return err
			},
			want: "management: principal creator is required",
		},
		{
			name: "link identity",
			run: func() error {
				_, err := service.LinkIdentity(context.Background(), authkit.LinkIdentityRequest{
					Provider:    testProvider,
					Subject:     testSubject,
					PrincipalID: testPrincipalID,
				})

				return err
			},
			want: "management: identity linker is required",
		},
		{
			name: "find principal",
			run: func() error {
				_, err := service.FindPrincipal(context.Background(), testPrincipalID)

				return err
			},
			want: "management: principal finder is required",
		},
		{
			name: "list principals",
			run: func() error {
				_, err := service.ListPrincipals(context.Background())

				return err
			},
			want: "management: principal lister is required",
		},
		{
			name: "issue API token missing API token service",
			run: func() error {
				_, err := service.IssueAPIToken(context.Background(), management.IssueAPITokenRequest{
					PrincipalID: testPrincipalID,
					ExpiresAt:   fixedTime().Add(time.Hour),
				})

				return err
			},
			want: "management: API tokens service is required",
		},
		{
			name: "revoke API token",
			run: func() error {
				return service.RevokeAPIToken(context.Background(), testTokenID)
			},
			want: "management: API tokens service is required",
		},
		{
			name: "list API token metadata",
			run: func() error {
				_, err := service.ListPrincipalAPITokenMetadata(context.Background(), testPrincipalID)

				return err
			},
			want: "management: API token metadata lister is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.run()

			require.Error(t, err)
			assert.EqualError(t, err, tt.want)
		})
	}
}

func TestServiceIssueAPITokenRequiresPrincipalFinderBeforeIssuing(t *testing.T) {
	apiTokens := newFakeAPITokens()
	service := management.NewService(management.Options{
		APITokens: apiTokens,
	})

	issued, err := service.IssueAPIToken(context.Background(), management.IssueAPITokenRequest{
		PrincipalID: testPrincipalID,
		ExpiresAt:   fixedTime().Add(time.Hour),
	})

	require.EqualError(t, err, "management: principal finder is required")
	assert.Empty(t, issued)
	assert.Empty(t, apiTokens.issueRequests)
}

func TestNewServiceDoesNotRequireRolePorts(t *testing.T) {
	service := management.NewService(management.Options{
		PrincipalCreator: authkitmocks.NewPrincipalCreator(t),
		IdentityLinker:   authkitmocks.NewIdentityLinker(t),
		APITokens:        newFakeAPITokens(),
	})
	assert.NotNil(t, service)
}

func TestNewServiceDoesNotRequireProvisioningRulePorts(t *testing.T) {
	service := management.NewService(management.Options{
		PrincipalCreator: authkitmocks.NewPrincipalCreator(t),
		IdentityLinker:   authkitmocks.NewIdentityLinker(t),
		APITokens:        newFakeAPITokens(),
	})
	assert.NotNil(t, service)
}

func TestServicePropagatesContextCancellation(t *testing.T) {
	now := fixedTime()
	store := memory.NewStore()
	tokenService, err := apikey.NewService(store, apikey.WithClock(func() time.Time {
		return now
	}))
	require.NoError(t, err)
	service := newManagementService(t, store, tokenService)
	principal, err := store.CreatePrincipal(context.Background(), authkit.CreatePrincipalRequest{
		Kind: authkit.PrincipalKindService,
	})
	require.NoError(t, err)
	token, err := tokenService.IssueToken(context.Background(), apikey.IssueRequest{
		PrincipalID: principal.ID,
		ExpiresAt:   now.Add(time.Hour),
	})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name string
		run  func() error
	}{
		{
			name: "create principal",
			run: func() error {
				_, runErr := service.CreatePrincipal(ctx, authkit.CreatePrincipalRequest{
					Kind: authkit.PrincipalKindService,
				})

				return runErr
			},
		},
		{
			name: "find principal",
			run: func() error {
				_, runErr := service.FindPrincipal(ctx, principal.ID)

				return runErr
			},
		},
		{
			name: "list principals",
			run: func() error {
				_, runErr := service.ListPrincipals(ctx)

				return runErr
			},
		},
		{
			name: "link identity",
			run: func() error {
				_, runErr := service.LinkIdentity(ctx, authkit.LinkIdentityRequest{
					Provider:    testProvider,
					Subject:     testSubject,
					PrincipalID: principal.ID,
				})

				return runErr
			},
		},
		{
			name: "create role",
			run: func() error {
				_, runErr := service.CreateRole(ctx, authkit.CreateRoleRequest{
					ID: "notes-reader",
				})

				return runErr
			},
		},
		{
			name: "grant role action",
			run: func() error {
				return service.GrantRoleAction(ctx, authkit.GrantRoleActionRequest{
					RoleID: "notes-reader",
					Action: "notes:read",
				})
			},
		},
		{
			name: "assign principal role",
			run: func() error {
				return service.AssignPrincipalRole(ctx, authkit.AssignPrincipalRoleRequest{
					PrincipalID: principal.ID,
					RoleID:      "notes-reader",
				})
			},
		},
		{
			name: "unassign principal role",
			run: func() error {
				return service.UnassignPrincipalRole(ctx, authkit.UnassignPrincipalRoleRequest{
					PrincipalID: principal.ID,
					RoleID:      "notes-reader",
				})
			},
		},
		{
			name: "list principal role assignments",
			run: func() error {
				_, runErr := service.ListPrincipalRoleAssignments(ctx, principal.ID)

				return runErr
			},
		},
		{
			name: "create provisioning rule",
			run: func() error {
				_, runErr := service.CreateProvisioningRule(ctx, authkit.CreateProvisioningRuleRequest{})

				return runErr
			},
		},
		{
			name: "update provisioning rule",
			run: func() error {
				_, runErr := service.UpdateProvisioningRule(ctx, authkit.UpdateProvisioningRuleRequest{})

				return runErr
			},
		},
		{
			name: "delete provisioning rule",
			run: func() error {
				return service.DeleteProvisioningRule(ctx, "engineering-readers")
			},
		},
		{
			name: "find provisioning rule",
			run: func() error {
				_, runErr := service.FindProvisioningRule(ctx, "engineering-readers")

				return runErr
			},
		},
		{
			name: "list provisioning rules",
			run: func() error {
				_, runErr := service.ListProvisioningRules(ctx)

				return runErr
			},
		},
		{
			name: "issue API token",
			run: func() error {
				_, runErr := service.IssueAPIToken(ctx, management.IssueAPITokenRequest{
					PrincipalID: principal.ID,
					ExpiresAt:   now.Add(time.Hour),
				})

				return runErr
			},
		},
		{
			name: "revoke API token",
			run: func() error {
				return service.RevokeAPIToken(ctx, token.ID)
			},
		},
		{
			name: "list API token metadata",
			run: func() error {
				_, runErr := service.ListPrincipalAPITokenMetadata(ctx, principal.ID)

				return runErr
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.ErrorIs(t, tt.run(), context.Canceled)
		})
	}
}

func TestServiceIssueAPITokenResolvesThroughMemoryStore(t *testing.T) {
	now := fixedTime()
	store := memory.NewStore()
	tokenService, err := apikey.NewService(store, apikey.WithClock(func() time.Time {
		return now
	}))
	require.NoError(t, err)
	service := newManagementService(t, store, tokenService)
	principal, err := service.CreatePrincipal(context.Background(), authkit.CreatePrincipalRequest{
		Kind:        authkit.PrincipalKindService,
		DisplayName: testPrincipalName,
	})
	require.NoError(t, err)

	issued, err := service.IssueAPIToken(context.Background(), management.IssueAPITokenRequest{
		PrincipalID: principal.ID,
		Name:        testTokenName,
		ExpiresAt:   now.Add(time.Hour),
	})
	require.NoError(t, err)
	verified, err := tokenService.VerifyAPIToken(context.Background(), issued.Plaintext)
	require.NoError(t, err)
	assert.Equal(t, principal.ID, issued.PrincipalID)
	assert.Equal(t, apikey.VerifiedToken{
		ID:          issued.ID,
		PrincipalID: principal.ID,
		ExpiresAt:   issued.ExpiresAt,
	}, verified)
}
