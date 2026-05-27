package exchange

import (
	"context"
	"errors"
	"fmt"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/access/jwt"
)

// IdentityOptions configures an IdentityExchanger.
type IdentityOptions struct {
	// Resolver resolves or provisions verified external identities.
	Resolver authkit.PrincipalResolver

	// AccessTokens issues authkit access JWTs.
	AccessTokens AccessTokenIssuer
}

// IdentityRequest describes an identity exchange request.
type IdentityRequest struct {
	// Identity is the verified external identity presented for exchange.
	Identity authkit.Identity
}

// IdentityResult describes a completed identity exchange.
type IdentityResult struct {
	// Identity is the verified external identity exchanged for an access JWT.
	Identity authkit.Identity

	// Principal is the principal resolved or provisioned for Identity.
	Principal authkit.Principal

	// AccessToken is the authkit access JWT issued for Principal.
	AccessToken jwt.IssuedToken
}

// IdentityExchanger exchanges verified external identities for authkit access JWTs.
type IdentityExchanger struct {
	resolver     authkit.PrincipalResolver
	accessTokens AccessTokenIssuer
}

// NewIdentityExchanger constructs an IdentityExchanger from opts.
func NewIdentityExchanger(opts IdentityOptions) (*IdentityExchanger, error) {
	if opts.Resolver == nil {
		return nil, errors.New("exchange: principal resolver is required")
	}
	if opts.AccessTokens == nil {
		return nil, errors.New("exchange: access token issuer is required")
	}

	return &IdentityExchanger{
		resolver:     opts.Resolver,
		accessTokens: opts.AccessTokens,
	}, nil
}

// Exchange resolves req.Identity and issues an access JWT for its principal.
func (e *IdentityExchanger) Exchange(ctx context.Context, req IdentityRequest) (IdentityResult, error) {
	if err := ctx.Err(); err != nil {
		return IdentityResult{}, err
	}

	principal, err := e.resolver.ResolveIdentity(ctx, req.Identity)
	if err != nil {
		return IdentityResult{}, exchangeError("resolve identity", err)
	}
	// Defend against a misbehaving PrincipalResolver that returns (nil, nil): without a principal
	// there is nothing to issue a JWT for, and continuing would dereference nil below.
	if principal == nil {
		return IdentityResult{}, fmt.Errorf("%w: resolve identity returned nil principal", authkit.ErrInternal)
	}
	// Defend against a resolver returning a principal with no ID; a principal with no ID would
	// produce a JWT with an empty subject and bypass downstream authorization that keys off
	// Principal.ID.
	if principal.ID == "" {
		return IdentityResult{}, fmt.Errorf("%w: resolved principal ID is required", authkit.ErrInternal)
	}

	accessToken, err := e.accessTokens.IssueToken(ctx, jwt.IssueRequest{
		PrincipalID: principal.ID,
	})
	if err != nil {
		return IdentityResult{}, exchangeError("issue access token", err)
	}

	return IdentityResult{
		Identity:    req.Identity,
		Principal:   *principal,
		AccessToken: accessToken,
	}, nil
}
