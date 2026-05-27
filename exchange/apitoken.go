package exchange

import (
	"context"
	"errors"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/access/jwt"
	"github.com/meigma/authkit/proof/apikey"
)

// APITokenVerifier verifies opaque API tokens and returns their authenticated metadata.
// Implementations must return authkit.ErrUnauthenticated (directly or wrapped) when plaintext is
// not a currently valid token; other errors are treated as internal failures.
type APITokenVerifier interface {
	// VerifyAPIToken verifies plaintext and returns its authenticated token metadata.
	VerifyAPIToken(ctx context.Context, plaintext string) (apikey.VerifiedToken, error)
}

// APITokenOptions configures an APITokenExchanger.
type APITokenOptions struct {
	// APITokens verifies opaque API tokens.
	APITokens APITokenVerifier

	// Principals loads principals authenticated by API tokens.
	Principals authkit.PrincipalFinder

	// AccessTokens issues authkit access JWTs.
	AccessTokens AccessTokenIssuer
}

// APITokenRequest describes an API-token exchange request.
type APITokenRequest struct {
	// Plaintext is the opaque API token presented for exchange.
	Plaintext string
}

// APITokenResult describes a completed API-token exchange.
type APITokenResult struct {
	// APIToken is the verified opaque API token metadata.
	APIToken apikey.VerifiedToken

	// Principal is the principal authenticated by APIToken.
	Principal authkit.Principal

	// AccessToken is the authkit access JWT issued for Principal.
	AccessToken jwt.IssuedToken
}

// APITokenExchanger exchanges opaque API tokens for authkit access JWTs.
type APITokenExchanger struct {
	apiTokens    APITokenVerifier
	principals   authkit.PrincipalFinder
	accessTokens AccessTokenIssuer
}

// NewAPITokenExchanger constructs an APITokenExchanger from opts.
func NewAPITokenExchanger(opts APITokenOptions) (*APITokenExchanger, error) {
	if opts.APITokens == nil {
		return nil, errors.New("exchange: API token verifier is required")
	}
	if opts.Principals == nil {
		return nil, errors.New("exchange: principal finder is required")
	}
	if opts.AccessTokens == nil {
		return nil, errors.New("exchange: access token issuer is required")
	}

	return &APITokenExchanger{
		apiTokens:    opts.APITokens,
		principals:   opts.Principals,
		accessTokens: opts.AccessTokens,
	}, nil
}

// Exchange verifies req.Plaintext and issues an access JWT for the token principal.
func (e *APITokenExchanger) Exchange(ctx context.Context, req APITokenRequest) (APITokenResult, error) {
	if err := ctx.Err(); err != nil {
		return APITokenResult{}, err
	}

	apiToken, err := e.apiTokens.VerifyAPIToken(ctx, req.Plaintext)
	if err != nil {
		return APITokenResult{}, exchangeError("verify API token", err)
	}

	principal, err := e.principals.FindPrincipal(ctx, apiToken.PrincipalID)
	// Missing principal collapses to the generic unauthenticated response so the API does not
	// leak whether a specific PrincipalID exists.
	if errors.Is(err, authkit.ErrPrincipalNotFound) {
		return APITokenResult{}, unauthenticated("principal not found")
	}
	if err != nil {
		return APITokenResult{}, exchangeError("find principal", err)
	}

	accessToken, err := e.accessTokens.IssueToken(ctx, jwt.IssueRequest{
		PrincipalID: principal.ID,
	})
	if err != nil {
		return APITokenResult{}, exchangeError("issue access token", err)
	}

	return APITokenResult{
		APIToken:    apiToken,
		Principal:   principal,
		AccessToken: accessToken,
	}, nil
}

