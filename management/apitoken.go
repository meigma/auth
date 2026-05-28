package management

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/meigma/authkit/proof/apikey"
)

// APITokens issues and revokes opaque API tokens.
type APITokens interface {
	// IssueToken issues an opaque API token for an existing principal.
	IssueToken(ctx context.Context, req apikey.IssueRequest) (apikey.IssuedToken, error)

	// RevokeToken revokes tokenID.
	RevokeToken(ctx context.Context, tokenID string) error
}

// IssueAPITokenRequest describes a request to issue an API token.
type IssueAPITokenRequest struct {
	// PrincipalID identifies the principal the token should authenticate as.
	PrincipalID string

	// Name is an optional human-readable token label.
	Name string

	// ExpiresAt is the time after which the token must no longer authenticate.
	ExpiresAt time.Time
}

// IssuedAPIToken describes an issued API token.
type IssuedAPIToken struct {
	// ID is the stable lookup identifier embedded in the token.
	ID string

	// PrincipalID identifies the principal the token authenticates as.
	PrincipalID string

	// Token is the full opaque token shown once to the caller (format: ak_<id>_<secret>).
	Token string

	// ExpiresAt is the time after which the token must no longer authenticate.
	ExpiresAt time.Time
}

// IssueAPIToken issues an API token for an existing principal.
func (s *Service) IssueAPIToken(ctx context.Context, req IssueAPITokenRequest) (IssuedAPIToken, error) {
	if s.apiTokens == nil {
		return IssuedAPIToken{}, errors.New("management: API tokens service is required")
	}
	if s.principalFinder == nil {
		return IssuedAPIToken{}, errors.New("management: principal finder is required")
	}

	// Resolve the principal before delegating to the apikey service so we never mint a token bound
	// to an identifier that does not exist; without this check, a typo or deleted principal would
	// produce a token that authenticates to nothing.
	principal, err := s.principalFinder.FindPrincipal(ctx, req.PrincipalID)
	if err != nil {
		return IssuedAPIToken{}, fmt.Errorf("management: find API token principal: %w", err)
	}

	issued, err := s.apiTokens.IssueToken(ctx, apikey.IssueRequest{
		PrincipalID: principal.ID,
		Name:        req.Name,
		ExpiresAt:   req.ExpiresAt,
	})
	if err != nil {
		return IssuedAPIToken{}, fmt.Errorf("management: issue API token: %w", err)
	}

	return IssuedAPIToken{
		ID:          issued.ID,
		PrincipalID: principal.ID,
		Token:       issued.Token,
		ExpiresAt:   issued.ExpiresAt,
	}, nil
}

// RevokeAPIToken revokes tokenID.
func (s *Service) RevokeAPIToken(ctx context.Context, tokenID string) error {
	if s.apiTokens == nil {
		return errors.New("management: API tokens service is required")
	}

	if err := s.apiTokens.RevokeToken(ctx, tokenID); err != nil {
		return fmt.Errorf("management: revoke API token: %w", err)
	}

	return nil
}

// ListPrincipalAPITokenMetadata returns API-token metadata for a principal.
func (s *Service) ListPrincipalAPITokenMetadata(
	ctx context.Context,
	principalID string,
) ([]apikey.TokenMetadata, error) {
	if s.apiTokenMetadataLister == nil {
		return nil, errors.New("management: API token metadata lister is required")
	}

	tokens, err := s.apiTokenMetadataLister.ListPrincipalTokenMetadata(ctx, principalID)
	if err != nil {
		return nil, fmt.Errorf("management: list principal API token metadata: %w", err)
	}

	return tokens, nil
}
