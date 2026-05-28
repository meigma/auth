package provisioning_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/provisioning"
)

var errUnresolved = fmt.Errorf("%w: not linked", authkit.ErrUnresolvedIdentity)

func newResolver(
	t *testing.T,
	inner authkit.PrincipalResolver,
	provisioner authkit.IdentityProvisioner,
	factory provisioning.PrincipalFactory,
) *provisioning.Resolver {
	t.Helper()

	resolver, err := provisioning.NewResolver(provisioning.ResolverOptions{
		Resolver:    inner,
		Provisioner: provisioner,
		Factory:     factory,
	})
	require.NoError(t, err)

	return resolver
}

func allowFactory(context.Context, authkit.Identity) (authkit.CreatePrincipalRequest, bool, error) {
	return testPrincipalRequest(), true, nil
}

func testIdentity() authkit.Identity {
	return authkit.Identity{
		Provider: "https://issuer.example",
		Subject:  "user-123",
		Claims: map[string]any{
			"email": "ada@example.test",
			"groups": []any{
				"/engineering",
			},
		},
	}
}

func testPrincipalRequest() authkit.CreatePrincipalRequest {
	return authkit.CreatePrincipalRequest{
		Kind:        authkit.PrincipalKindUser,
		DisplayName: "Ada Lovelace",
		Attributes: map[string]any{
			"email": "ada@example.test",
		},
	}
}

func testPrincipal() authkit.Principal {
	return authkit.Principal{
		ID:          "principal_1",
		Kind:        authkit.PrincipalKindUser,
		DisplayName: "Ada Lovelace",
		Attributes: map[string]any{
			"email": "ada@example.test",
		},
	}
}

type fakeResolver struct {
	identities []authkit.Identity
	principal  *authkit.Principal
	err        error
}

func (r *fakeResolver) ResolveIdentity(
	_ context.Context,
	identity authkit.Identity,
) (*authkit.Principal, error) {
	r.identities = append(r.identities, identity)
	if r.err != nil {
		return nil, r.err
	}

	return r.principal, nil
}

type fakeProvisioner struct {
	requests []authkit.ProvisionIdentityRequest
	result   authkit.ProvisionIdentityResult
	err      error
}

func (p *fakeProvisioner) ProvisionIdentity(
	_ context.Context,
	req authkit.ProvisionIdentityRequest,
) (authkit.ProvisionIdentityResult, error) {
	p.requests = append(p.requests, req)
	if p.err != nil {
		return authkit.ProvisionIdentityResult{}, p.err
	}

	return p.result, nil
}

type fakeRuleSource struct {
	rules []authkit.ProvisioningRule
	err   error
}

func (s *fakeRuleSource) ListProvisioningRules(context.Context) ([]authkit.ProvisioningRule, error) {
	if s.err != nil {
		return nil, s.err
	}

	return s.rules, nil
}
