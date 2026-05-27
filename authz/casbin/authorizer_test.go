package casbin

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
)

func TestNewAuthorizerValidatesDependencies(t *testing.T) {
	tests := []struct {
		name string
		opts []Option
	}{
		{
			name: "missing enforcer",
			opts: nil,
		},
		{
			name: "missing request builder",
			opts: []Option{
				func(opts *options) {
					opts.requestBuilder = nil
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var enforcer Enforcer = allowEnforcer()
			if tt.name == "missing enforcer" {
				enforcer = nil
			}

			authorizer, err := NewAuthorizer(enforcer, tt.opts...)

			require.Error(t, err)
			assert.Nil(t, authorizer)
		})
	}
}

func TestAuthorizerCanAllowsPolicy(t *testing.T) {
	var gotRequest []any
	authorizer := newAuthorizer(t, testEnforcer{
		enforce: func(rvals ...any) (bool, error) {
			gotRequest = rvals

			return true, nil
		},
	})

	decision, err := authorizer.Can(
		context.Background(),
		testCheck("note:update", testResource("note", "note-1")),
	)

	require.NoError(t, err)
	assert.Equal(t, authkit.Decision{Allowed: true}, decision)
	assert.Equal(t, []any{"principal_1", "note:note-1", "note:update"}, gotRequest)
}

func TestAuthorizerCanDeniesPolicy(t *testing.T) {
	authorizer := newAuthorizer(t, denyEnforcer())

	decision, err := authorizer.Can(
		context.Background(),
		testCheck("note:update", testResource("note", "note-1")),
	)

	require.NoError(t, err)
	assert.Equal(t, authkit.Decision{Allowed: false, Reason: deniedReason}, decision)
}

func TestAuthorizerCanUsesCustomRequestBuilder(t *testing.T) {
	var gotRequest []any
	authorizer, err := NewAuthorizer(
		testEnforcer{
			enforce: func(rvals ...any) (bool, error) {
				gotRequest = rvals

				return true, nil
			},
		},
		WithRequestBuilder(func(check authkit.AuthorizationCheck) ([]any, error) {
			return []any{
				check.Principal.Kind,
				check.Principal.ID,
				check.Resource.Type,
				check.Resource.ID,
				check.Facts["tenant_id"],
				check.Action,
			}, nil
		}),
	)
	require.NoError(t, err)

	decision, err := authorizer.Can(
		context.Background(),
		authkit.AuthorizationCheck{
			Principal: testPrincipal(),
			Action:    "note:update",
			Resource:  testResource("note", "note-1"),
			Facts: authkit.Facts{
				"tenant_id": "tenant-1",
			},
		},
	)

	require.NoError(t, err)
	assert.Equal(t, authkit.Decision{Allowed: true}, decision)
	assert.Equal(t, []any{
		authkit.PrincipalKindUser,
		"principal_1",
		"note",
		"note-1",
		"tenant-1",
		"note:update",
	}, gotRequest)
}

func TestAuthorizerCanReturnsProjectionErrors(t *testing.T) {
	projectionErr := errors.New("projection failed")
	enforcerCalls := 0
	authorizer, err := NewAuthorizer(
		testEnforcer{
			enforce: func(...any) (bool, error) {
				enforcerCalls++

				return true, nil
			},
		},
		WithRequestBuilder(func(authkit.AuthorizationCheck) ([]any, error) {
			return nil, projectionErr
		}),
	)
	require.NoError(t, err)

	decision, err := authorizer.Can(
		context.Background(),
		testCheck("note:update", testResource("note", "note-1")),
	)

	require.ErrorIs(t, err, projectionErr)
	assert.Empty(t, decision)
	assert.Equal(t, 0, enforcerCalls)
}

func TestAuthorizerCanReturnsDefaultProjectionErrors(t *testing.T) {
	tests := []struct {
		name      string
		principal authkit.Principal
		action    string
		resource  authkit.Resource
		want      string
	}{
		{
			name:      "missing principal ID",
			principal: authkit.Principal{},
			action:    "note:update",
			resource:  testResource("note", "note-1"),
			want:      "principal ID is required",
		},
		{
			name:      "missing action",
			principal: testPrincipal(),
			action:    "",
			resource:  testResource("note", "note-1"),
			want:      "action is required",
		},
		{
			name:      "missing resource type",
			principal: testPrincipal(),
			action:    "note:update",
			resource:  authkit.Resource{},
			want:      "resource type is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			enforcerCalls := 0
			authorizer := newAuthorizer(t, testEnforcer{
				enforce: func(...any) (bool, error) {
					enforcerCalls++

					return true, nil
				},
			})

			decision, err := authorizer.Can(context.Background(), authkit.AuthorizationCheck{
				Principal: tt.principal,
				Action:    tt.action,
				Resource:  tt.resource,
			})

			require.ErrorContains(t, err, tt.want)
			assert.Empty(t, decision)
			assert.Equal(t, 0, enforcerCalls)
		})
	}
}

func TestAuthorizerCanReturnsEnforcerErrors(t *testing.T) {
	enforcerErr := errors.New("enforcer failed")
	authorizer := newAuthorizer(t, testEnforcer{
		enforce: func(...any) (bool, error) {
			return false, enforcerErr
		},
	})

	decision, err := authorizer.Can(
		context.Background(),
		testCheck("note:update", testResource("note", "note-1")),
	)

	require.ErrorIs(t, err, enforcerErr)
	assert.Empty(t, decision)
}

func TestAuthorizerCanReturnsContextErrorBeforeProjection(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	builderCalls := 0
	enforcerCalls := 0
	authorizer, err := NewAuthorizer(
		testEnforcer{
			enforce: func(...any) (bool, error) {
				enforcerCalls++

				return true, nil
			},
		},
		WithRequestBuilder(func(authkit.AuthorizationCheck) ([]any, error) {
			builderCalls++

			return []any{"principal_1", "note:note-1", "note:update"}, nil
		}),
	)
	require.NoError(t, err)

	decision, err := authorizer.Can(
		ctx,
		testCheck("note:update", testResource("note", "note-1")),
	)

	require.ErrorIs(t, err, context.Canceled)
	assert.Empty(t, decision)
	assert.Equal(t, 0, builderCalls)
	assert.Equal(t, 0, enforcerCalls)
}

func TestAuthorizerCanUsesRealCasbinEnforcer(t *testing.T) {
	enforcer := newCasbinEnforcer(t)
	_, err := enforcer.AddPolicy("principal_1", "note:note-1", "note:update")
	require.NoError(t, err)
	authorizer := newAuthorizer(t, enforcer)

	allowed, err := authorizer.Can(
		context.Background(),
		testCheck("note:update", testResource("note", "note-1")),
	)
	require.NoError(t, err)

	denied, err := authorizer.Can(
		context.Background(),
		testCheck("note:delete", testResource("note", "note-1")),
	)
	require.NoError(t, err)

	assert.Equal(t, authkit.Decision{Allowed: true}, allowed)
	assert.Equal(t, authkit.Decision{Allowed: false, Reason: deniedReason}, denied)
}
