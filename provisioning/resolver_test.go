package provisioning_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	authkitmocks "github.com/meigma/authkit/mocks/authkit"
	"github.com/meigma/authkit/provisioning"
)

func TestNewResolverValidatesOptions(t *testing.T) {
	tests := []struct {
		name string
		opts func(t *testing.T) provisioning.ResolverOptions
	}{
		{
			name: "missing resolver",
			opts: func(t *testing.T) provisioning.ResolverOptions {
				return provisioning.ResolverOptions{
					Provisioner: authkitmocks.NewIdentityProvisioner(t),
					Factory:     allowFactory,
				}
			},
		},
		{
			name: "missing provisioner",
			opts: func(t *testing.T) provisioning.ResolverOptions {
				return provisioning.ResolverOptions{
					Resolver: authkitmocks.NewPrincipalResolver(t),
					Factory:  allowFactory,
				}
			},
		},
		{
			name: "missing factory",
			opts: func(t *testing.T) provisioning.ResolverOptions {
				return provisioning.ResolverOptions{
					Resolver:    authkitmocks.NewPrincipalResolver(t),
					Provisioner: authkitmocks.NewIdentityProvisioner(t),
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolver, err := provisioning.NewResolver(tt.opts(t))

			require.Error(t, err)
			assert.Nil(t, resolver)
		})
	}
}

func TestResolverReturnsExistingPrincipalWithoutProvisioning(t *testing.T) {
	existing := testPrincipal()
	inner := authkitmocks.NewPrincipalResolver(t)
	inner.EXPECT().ResolveIdentity(mock.Anything, testIdentity()).Return(&existing, nil)
	provisioner := authkitmocks.NewIdentityProvisioner(t)
	factoryCalls := 0
	resolver := newResolver(t, inner, provisioner, func(
		context.Context,
		authkit.Identity,
	) (authkit.CreatePrincipalRequest, bool, error) {
		factoryCalls++

		return testPrincipalRequest(), true, nil
	})

	principal, err := resolver.ResolveIdentity(context.Background(), testIdentity())

	require.NoError(t, err)
	require.NotNil(t, principal)
	assert.Equal(t, existing, *principal)
	assert.Equal(t, 0, factoryCalls)
}

func TestResolverProvisionsAllowedUnresolvedIdentity(t *testing.T) {
	inner := authkitmocks.NewPrincipalResolver(t)
	inner.EXPECT().ResolveIdentity(mock.Anything, testIdentity()).Return(nil, errUnresolved)
	provisioner := authkitmocks.NewIdentityProvisioner(t)
	provisioner.EXPECT().
		ProvisionIdentity(mock.Anything, authkit.ProvisionIdentityRequest{
			Identity:  testIdentity(),
			Principal: testPrincipalRequest(),
		}).
		Return(authkit.ProvisionIdentityResult{
			Principal: testPrincipal(),
			Link: authkit.ExternalIdentity{
				Provider:    testIdentity().Provider,
				Subject:     testIdentity().Subject,
				PrincipalID: testPrincipal().ID,
			},
			Created: true,
		}, nil)
	factoryIdentities := []authkit.Identity{}
	resolver := newResolver(t, inner, provisioner, func(
		_ context.Context,
		identity authkit.Identity,
	) (authkit.CreatePrincipalRequest, bool, error) {
		factoryIdentities = append(factoryIdentities, identity)

		return testPrincipalRequest(), true, nil
	})

	principal, err := resolver.ResolveIdentity(context.Background(), testIdentity())

	require.NoError(t, err)
	require.NotNil(t, principal)
	assert.Equal(t, testPrincipal(), *principal)
	assert.Equal(t, []authkit.Identity{testIdentity()}, factoryIdentities)
}

func TestResolverAssignsInitialRolesFromProvisioningRules(t *testing.T) {
	inner := authkitmocks.NewPrincipalResolver(t)
	inner.EXPECT().ResolveIdentity(mock.Anything, testIdentity()).Return(nil, errUnresolved)
	provisioner := authkitmocks.NewIdentityProvisioner(t)
	provisioner.EXPECT().
		ProvisionIdentity(mock.Anything, authkit.ProvisionIdentityRequest{
			Identity:       testIdentity(),
			Principal:      testPrincipalRequest(),
			InitialRoleIDs: []string{"reader"},
		}).
		Return(authkit.ProvisionIdentityResult{
			Principal: testPrincipal(),
			Link: authkit.ExternalIdentity{
				Provider:    testIdentity().Provider,
				Subject:     testIdentity().Subject,
				PrincipalID: testPrincipal().ID,
			},
			Created: true,
		}, nil)
	ruleLister := authkitmocks.NewProvisioningRuleLister(t)
	ruleLister.EXPECT().ListProvisioningRules(mock.Anything).Return([]authkit.ProvisioningRule{
		{
			ID:            "engineering-readers",
			Provider:      testIdentity().Provider,
			Condition:     `hasAny(claims.groups, ["/engineering"])`,
			AssignRoleIDs: []string{"reader"},
			Enabled:       true,
		},
	}, nil)
	resolver, err := provisioning.NewResolver(provisioning.ResolverOptions{
		Resolver:    inner,
		Provisioner: provisioner,
		Factory:     allowFactory,
		RuleLister:  ruleLister,
	})
	require.NoError(t, err)

	principal, err := resolver.ResolveIdentity(context.Background(), testIdentity())

	require.NoError(t, err)
	require.NotNil(t, principal)
}

func TestResolverPreservesUnresolvedIdentityWhenFactoryDenies(t *testing.T) {
	inner := authkitmocks.NewPrincipalResolver(t)
	inner.EXPECT().ResolveIdentity(mock.Anything, testIdentity()).Return(nil, errUnresolved)
	provisioner := authkitmocks.NewIdentityProvisioner(t)
	resolver := newResolver(t, inner, provisioner, func(
		context.Context,
		authkit.Identity,
	) (authkit.CreatePrincipalRequest, bool, error) {
		return authkit.CreatePrincipalRequest{}, false, nil
	})

	principal, err := resolver.ResolveIdentity(context.Background(), testIdentity())

	require.ErrorIs(t, err, authkit.ErrUnresolvedIdentity)
	assert.Nil(t, principal)
}

func TestResolverReturnsRuleListerError(t *testing.T) {
	ruleErr := errors.New("rules unavailable")
	inner := authkitmocks.NewPrincipalResolver(t)
	inner.EXPECT().ResolveIdentity(mock.Anything, testIdentity()).Return(nil, errUnresolved)
	provisioner := authkitmocks.NewIdentityProvisioner(t)
	ruleLister := authkitmocks.NewProvisioningRuleLister(t)
	ruleLister.EXPECT().ListProvisioningRules(mock.Anything).Return(nil, ruleErr)
	resolver, err := provisioning.NewResolver(provisioning.ResolverOptions{
		Resolver:    inner,
		Provisioner: provisioner,
		Factory:     allowFactory,
		RuleLister:  ruleLister,
	})
	require.NoError(t, err)

	principal, err := resolver.ResolveIdentity(context.Background(), testIdentity())

	require.ErrorIs(t, err, ruleErr)
	assert.Nil(t, principal)
}

func TestResolverReturnsFactoryError(t *testing.T) {
	factoryErr := errors.New("claim mapping failed")
	inner := authkitmocks.NewPrincipalResolver(t)
	inner.EXPECT().ResolveIdentity(mock.Anything, testIdentity()).Return(nil, errUnresolved)
	provisioner := authkitmocks.NewIdentityProvisioner(t)
	resolver := newResolver(t, inner, provisioner, func(
		context.Context,
		authkit.Identity,
	) (authkit.CreatePrincipalRequest, bool, error) {
		return authkit.CreatePrincipalRequest{}, false, factoryErr
	})

	principal, err := resolver.ResolveIdentity(context.Background(), testIdentity())

	require.ErrorIs(t, err, factoryErr)
	assert.Nil(t, principal)
}

func TestResolverReturnsProvisionerError(t *testing.T) {
	provisionErr := errors.New("store failed")
	inner := authkitmocks.NewPrincipalResolver(t)
	inner.EXPECT().ResolveIdentity(mock.Anything, testIdentity()).Return(nil, errUnresolved)
	provisioner := authkitmocks.NewIdentityProvisioner(t)
	provisioner.EXPECT().
		ProvisionIdentity(mock.Anything, authkit.ProvisionIdentityRequest{
			Identity:  testIdentity(),
			Principal: testPrincipalRequest(),
		}).
		Return(authkit.ProvisionIdentityResult{}, provisionErr)
	resolver := newResolver(t, inner, provisioner, allowFactory)

	principal, err := resolver.ResolveIdentity(context.Background(), testIdentity())

	require.ErrorIs(t, err, provisionErr)
	assert.Nil(t, principal)
}

func TestResolverDoesNotProvisionUnexpectedResolverErrors(t *testing.T) {
	resolverErr := errors.New("database unavailable")
	inner := authkitmocks.NewPrincipalResolver(t)
	inner.EXPECT().ResolveIdentity(mock.Anything, testIdentity()).Return(nil, resolverErr)
	provisioner := authkitmocks.NewIdentityProvisioner(t)
	resolver := newResolver(t, inner, provisioner, allowFactory)

	principal, err := resolver.ResolveIdentity(context.Background(), testIdentity())

	require.ErrorIs(t, err, resolverErr)
	assert.Nil(t, principal)
}
