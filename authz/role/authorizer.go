package role

import (
	"context"
	"errors"
	"slices"

	"github.com/meigma/authkit"
)

// deniedReason is the Decision.Reason returned when the principal's effective actions
// do not include the requested action.
const deniedReason = "action not granted"

// Compile-time assertion that *Authorizer satisfies the authkit.Authorizer port.
var _ authkit.Authorizer = (*Authorizer)(nil)

// Authorizer decides authorization checks by matching check.Action against the principal's
// effective actions returned by the configured PrincipalActionResolver.
type Authorizer struct {
	resolver authkit.PrincipalActionResolver
}

// NewAuthorizer constructs an Authorizer around resolver.
func NewAuthorizer(resolver authkit.PrincipalActionResolver) (*Authorizer, error) {
	if resolver == nil {
		return nil, errors.New("role: principal action resolver is required")
	}

	return &Authorizer{
		resolver: resolver,
	}, nil
}

// Can returns whether check.Principal has check.Action through local role grants.
func (a *Authorizer) Can(ctx context.Context, check authkit.AuthorizationCheck) (authkit.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authkit.Decision{}, err
	}
	if check.Principal.ID == "" {
		return authkit.Decision{}, errors.New("role: principal ID is required")
	}
	if check.Action == "" {
		return authkit.Decision{}, errors.New("role: action is required")
	}

	actions, err := a.resolver.ResolvePrincipalActions(ctx, check.Principal.ID)
	if err != nil {
		return authkit.Decision{}, err
	}
	// Re-check after the external call so a context cancelled mid-resolution surfaces as a
	// cancellation error rather than an authorization decision derived from stale state.
	if err := ctx.Err(); err != nil {
		return authkit.Decision{}, err
	}

	if slices.Contains(actions, check.Action) {
		return authkit.Decision{Allowed: true}, nil
	}

	return authkit.Decision{
		Allowed: false,
		Reason:  deniedReason,
	}, nil
}
