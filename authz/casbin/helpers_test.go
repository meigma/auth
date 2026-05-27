package casbin

import (
	"testing"

	casbinv3 "github.com/casbin/casbin/v3"
	casbinmodel "github.com/casbin/casbin/v3/model"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
)

func newAuthorizer(t *testing.T, enforcer Enforcer) *Authorizer {
	t.Helper()

	authorizer, err := NewAuthorizer(enforcer)
	require.NoError(t, err)

	return authorizer
}

func newCasbinEnforcer(t *testing.T) *casbinv3.Enforcer {
	t.Helper()

	model, err := casbinmodel.NewModelFromString(`
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
`)
	require.NoError(t, err)

	enforcer, err := casbinv3.NewEnforcer(model)
	require.NoError(t, err)

	return enforcer
}

func testPrincipal() authkit.Principal {
	return authkit.Principal{
		ID:          "principal_1",
		Kind:        authkit.PrincipalKindUser,
		DisplayName: "Ada Lovelace",
	}
}

func testCheck(action string, resource authkit.Resource) authkit.AuthorizationCheck {
	return authkit.AuthorizationCheck{
		Principal: testPrincipal(),
		Action:    action,
		Resource:  resource,
	}
}

func testResource(resourceType string, id string) authkit.Resource {
	return authkit.Resource{
		Type: resourceType,
		ID:   id,
	}
}

type testEnforcer struct {
	enforce func(...any) (bool, error)
}

func (e testEnforcer) Enforce(rvals ...any) (bool, error) {
	return e.enforce(rvals...)
}

func allowEnforcer() testEnforcer {
	return testEnforcer{
		enforce: func(...any) (bool, error) {
			return true, nil
		},
	}
}

func denyEnforcer() testEnforcer {
	return testEnforcer{
		enforce: func(...any) (bool, error) {
			return false, nil
		},
	}
}
