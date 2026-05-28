package provisioning_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/provisioning"
)

func TestNewResolverValidatesOptions(t *testing.T) {
	tests := []struct {
		name string
		opts provisioning.ResolverOptions
	}{
		{
			name: "missing resolver",
			opts: provisioning.ResolverOptions{
				Provisioner: &fakeProvisioner{},
				Factory:     allowFactory,
			},
		},
		{
			name: "missing provisioner",
			opts: provisioning.ResolverOptions{
				Resolver: &fakeResolver{},
				Factory:  allowFactory,
			},
		},
		{
			name: "missing factory",
			opts: provisioning.ResolverOptions{
				Resolver:    &fakeResolver{},
				Provisioner: &fakeProvisioner{},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolver, err := provisioning.NewResolver(tt.opts)

			require.Error(t, err)
			assert.Nil(t, resolver)
		})
	}
}

func TestResolverReturnsExistingPrincipalWithoutProvisioning(t *testing.T) {
	existing := testPrincipal()
	inner := &fakeResolver{principal: &existing}
	provisioner := &fakeProvisioner{}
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
	assert.Equal(t, []authkit.Identity{testIdentity()}, inner.identities)
	assert.Equal(t, 0, factoryCalls)
	assert.Empty(t, provisioner.requests)
}

func TestResolverProvisionsAllowedUnresolvedIdentity(t *testing.T) {
	inner := &fakeResolver{err: errUnresolved}
	provisioner := &fakeProvisioner{
		result: authkit.ProvisionIdentityResult{
			Principal: testPrincipal(),
			Link: authkit.ExternalIdentity{
				Provider:    testIdentity().Provider,
				Subject:     testIdentity().Subject,
				PrincipalID: testPrincipal().ID,
			},
			Created: true,
		},
	}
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
	assert.Equal(t, []authkit.ProvisionIdentityRequest{{
		Identity:  testIdentity(),
		Principal: testPrincipalRequest(),
	}}, provisioner.requests)
}

func TestResolverAssignsInitialRolesFromProvisioningRules(t *testing.T) {
	inner := &fakeResolver{err: errUnresolved}
	provisioner := &fakeProvisioner{
		result: authkit.ProvisionIdentityResult{
			Principal: testPrincipal(),
			Link: authkit.ExternalIdentity{
				Provider:    testIdentity().Provider,
				Subject:     testIdentity().Subject,
				PrincipalID: testPrincipal().ID,
			},
			Created: true,
		},
	}
	resolver, err := provisioning.NewResolver(provisioning.ResolverOptions{
		Resolver:    inner,
		Provisioner: provisioner,
		Factory:     allowFactory,
		RuleLister: &fakeRuleSource{
			rules: []authkit.ProvisioningRule{
				{
					ID:            "engineering-readers",
					Provider:      testIdentity().Provider,
					Condition:     `hasAny(claims.groups, ["/engineering"])`,
					AssignRoleIDs: []string{"reader"},
					Enabled:       true,
				},
			},
		},
	})
	require.NoError(t, err)

	principal, err := resolver.ResolveIdentity(context.Background(), testIdentity())

	require.NoError(t, err)
	require.NotNil(t, principal)
	assert.Equal(t, []authkit.ProvisionIdentityRequest{{
		Identity:       testIdentity(),
		Principal:      testPrincipalRequest(),
		InitialRoleIDs: []string{"reader"},
	}}, provisioner.requests)
}

func TestResolverPreservesUnresolvedIdentityWhenFactoryDenies(t *testing.T) {
	provisioner := &fakeProvisioner{}
	resolver := newResolver(t, &fakeResolver{err: errUnresolved}, provisioner, func(
		context.Context,
		authkit.Identity,
	) (authkit.CreatePrincipalRequest, bool, error) {
		return authkit.CreatePrincipalRequest{}, false, nil
	})

	principal, err := resolver.ResolveIdentity(context.Background(), testIdentity())

	require.ErrorIs(t, err, authkit.ErrUnresolvedIdentity)
	assert.Nil(t, principal)
	assert.Empty(t, provisioner.requests)
}

func TestResolverReturnsRuleListerError(t *testing.T) {
	ruleErr := errors.New("rules unavailable")
	provisioner := &fakeProvisioner{}
	resolver, err := provisioning.NewResolver(provisioning.ResolverOptions{
		Resolver:    &fakeResolver{err: errUnresolved},
		Provisioner: provisioner,
		Factory:     allowFactory,
		RuleLister:  &fakeRuleSource{err: ruleErr},
	})
	require.NoError(t, err)

	principal, err := resolver.ResolveIdentity(context.Background(), testIdentity())

	require.ErrorIs(t, err, ruleErr)
	assert.Nil(t, principal)
	assert.Empty(t, provisioner.requests)
}

func TestResolverReturnsFactoryError(t *testing.T) {
	factoryErr := errors.New("claim mapping failed")
	provisioner := &fakeProvisioner{}
	resolver := newResolver(t, &fakeResolver{err: errUnresolved}, provisioner, func(
		context.Context,
		authkit.Identity,
	) (authkit.CreatePrincipalRequest, bool, error) {
		return authkit.CreatePrincipalRequest{}, false, factoryErr
	})

	principal, err := resolver.ResolveIdentity(context.Background(), testIdentity())

	require.ErrorIs(t, err, factoryErr)
	assert.Nil(t, principal)
	assert.Empty(t, provisioner.requests)
}

func TestResolverReturnsProvisionerError(t *testing.T) {
	provisionErr := errors.New("store failed")
	provisioner := &fakeProvisioner{err: provisionErr}
	resolver := newResolver(t, &fakeResolver{err: errUnresolved}, provisioner, allowFactory)

	principal, err := resolver.ResolveIdentity(context.Background(), testIdentity())

	require.ErrorIs(t, err, provisionErr)
	assert.Nil(t, principal)
	assert.Equal(t, []authkit.ProvisionIdentityRequest{{
		Identity:  testIdentity(),
		Principal: testPrincipalRequest(),
	}}, provisioner.requests)
}

func TestResolverDoesNotProvisionUnexpectedResolverErrors(t *testing.T) {
	resolverErr := errors.New("database unavailable")
	provisioner := &fakeProvisioner{}
	resolver := newResolver(t, &fakeResolver{err: resolverErr}, provisioner, allowFactory)

	principal, err := resolver.ResolveIdentity(context.Background(), testIdentity())

	require.ErrorIs(t, err, resolverErr)
	assert.Nil(t, principal)
	assert.Empty(t, provisioner.requests)
}
