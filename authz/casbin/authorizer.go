package casbin

import (
	"context"
	"errors"

	"github.com/meigma/authkit"
)

// deniedReason is the Decision.Reason returned when the enforcer rejects the request.
const deniedReason = "policy denied"

// Enforcer is the Casbin enforcement surface required by Authorizer.
type Enforcer interface {
	// Enforce decides whether the request values satisfy the loaded Casbin policy.
	Enforce(rvals ...any) (bool, error)
}

// RequestBuilder projects authkit authorization inputs into Casbin request values.
type RequestBuilder func(authkit.AuthorizationCheck) ([]any, error)

// Compile-time assertion that *Authorizer satisfies the authkit.Authorizer port.
var _ authkit.Authorizer = (*Authorizer)(nil)

// Authorizer adapts a Casbin enforcer to authkit.Authorizer.
type Authorizer struct {
	enforcer       Enforcer
	requestBuilder RequestBuilder
}

// NewAuthorizer constructs an Authorizer around enforcer.
func NewAuthorizer(enforcer Enforcer, opts ...Option) (*Authorizer, error) {
	if enforcer == nil {
		return nil, errors.New("casbin: enforcer is required")
	}

	cfg := defaultOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.requestBuilder == nil {
		return nil, errors.New("casbin: request builder is required")
	}

	return &Authorizer{
		enforcer:       enforcer,
		requestBuilder: cfg.requestBuilder,
	}, nil
}

// Can projects check via the configured RequestBuilder and returns the enforcer's
// authorization decision.
func (a *Authorizer) Can(ctx context.Context, check authkit.AuthorizationCheck) (authkit.Decision, error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return authkit.Decision{}, ctxErr
	}

	request, err := a.requestBuilder(check)
	if err != nil {
		return authkit.Decision{}, err
	}
	// Re-check after projection so a context cancelled mid-build surfaces as a cancellation
	// error rather than running the enforcer against possibly-incomplete request values.
	if ctxErr := ctx.Err(); ctxErr != nil {
		return authkit.Decision{}, ctxErr
	}

	allowed, err := a.enforcer.Enforce(request...)
	if err != nil {
		return authkit.Decision{}, err
	}
	if !allowed {
		return authkit.Decision{
			Allowed: false,
			Reason:  deniedReason,
		}, nil
	}

	return authkit.Decision{Allowed: true}, nil
}

// DefaultRequestBuilder projects check to the classic Casbin sub, obj, act request.
// Missing principal ID, action, or resource type are fail-closed: the projection errors out
// rather than producing an ambiguous Casbin request that could match a permissive policy.
func DefaultRequestBuilder(check authkit.AuthorizationCheck) ([]any, error) {
	if check.Principal.ID == "" {
		return nil, errors.New("casbin: principal ID is required")
	}
	if check.Action == "" {
		return nil, errors.New("casbin: action is required")
	}
	if check.Resource.Type == "" {
		return nil, errors.New("casbin: resource type is required")
	}

	return []any{check.Principal.ID, resourceObject(check.Resource), check.Action}, nil
}

// resourceObject renders an authkit.Resource as the Casbin obj value, formatted as
// "type:id" when an ID is present and "type" alone when it is not.
func resourceObject(resource authkit.Resource) string {
	// Resources without an ID identify a type-level target (e.g. a collection or singleton);
	// the policy is expected to match on the type alone in that case.
	if resource.ID == "" {
		return resource.Type
	}

	return resource.Type + ":" + resource.ID
}
