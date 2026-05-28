package apikey

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/meigma/authkit"
)

const (
	tokenPrefix     = "ak"
	tokenSeparator  = "_"
	tokenPartPrefix = tokenPrefix + tokenSeparator
)

// Service issues, verifies, and revokes opaque API tokens.
type Service struct {
	store TokenStore
	clock func() time.Time
}

// NewService constructs an API-token service.
func NewService(store TokenStore, opts ...Option) (*Service, error) {
	if store == nil {
		return nil, errors.New("apikey: token store is required")
	}

	cfg := defaultOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	return &Service{
		store: store,
		clock: cfg.clock,
	}, nil
}

// IssueToken issues an opaque API token for an existing principal.
func (s *Service) IssueToken(ctx context.Context, req IssueRequest) (IssuedToken, error) {
	if err := ctx.Err(); err != nil {
		return IssuedToken{}, err
	}

	now := s.clock()
	if req.PrincipalID == "" {
		return IssuedToken{}, errors.New("apikey: principal ID is required")
	}
	if !req.ExpiresAt.After(now) {
		return IssuedToken{}, errors.New("apikey: expiration must be in the future")
	}

	tokenID := rand.Text()
	secret := rand.Text()
	token := formatToken(tokenID, secret)

	if err := s.store.CreateToken(ctx, StoredToken{
		ID:          tokenID,
		PrincipalID: req.PrincipalID,
		Name:        req.Name,
		SecretHash:  hashSecret(secret),
		ExpiresAt:   req.ExpiresAt,
	}); err != nil {
		return IssuedToken{}, fmt.Errorf("apikey: create token: %w", err)
	}

	return IssuedToken{
		ID:        tokenID,
		Token:     token,
		ExpiresAt: req.ExpiresAt,
	}, nil
}

// VerifyAPIToken authenticates token and returns its API-token metadata.
func (s *Service) VerifyAPIToken(ctx context.Context, token string) (VerifiedToken, error) {
	if err := ctx.Err(); err != nil {
		return VerifiedToken{}, err
	}

	tokenID, secret, ok := parseToken(token)
	if !ok {
		return VerifiedToken{}, unauthenticated("malformed token")
	}

	stored, err := s.store.FindToken(ctx, tokenID)
	// Token-not-found collapses to the generic unauthenticated response so the API never
	// leaks whether a specific token ID exists in storage.
	if errors.Is(err, ErrTokenNotFound) {
		return VerifiedToken{}, unauthenticated("token not found")
	}
	if err != nil {
		return VerifiedToken{}, fmt.Errorf("%w: find token: %w", authkit.ErrInternal, err)
	}

	secretHash := hashSecret(secret)
	// Constant-time comparison defends against timing side-channel attacks that could
	// otherwise reveal the stored secret hash byte by byte.
	if subtle.ConstantTimeCompare(secretHash[:], stored.SecretHash[:]) != 1 {
		return VerifiedToken{}, unauthenticated("token secret mismatch")
	}

	now := s.clock()
	if stored.RevokedAt != nil {
		return VerifiedToken{}, unauthenticated("token revoked")
	}
	if !now.Before(stored.ExpiresAt) {
		return VerifiedToken{}, unauthenticated("token expired")
	}
	if stored.PrincipalID == "" {
		return VerifiedToken{}, fmt.Errorf("%w: stored token principal ID is required", authkit.ErrInternal)
	}

	_ = s.store.UpdateTokenLastUsed(ctx, tokenID, now)

	return VerifiedToken{
		ID:          tokenID,
		PrincipalID: stored.PrincipalID,
		ExpiresAt:   stored.ExpiresAt,
	}, nil
}

// RevokeToken revokes tokenID.
func (s *Service) RevokeToken(ctx context.Context, tokenID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if tokenID == "" {
		return errors.New("apikey: token ID is required")
	}

	if err := s.store.RevokeToken(ctx, tokenID, s.clock()); err != nil {
		return fmt.Errorf("apikey: revoke token: %w", err)
	}

	return nil
}

// formatToken assembles the opaque token form ak_<tokenID>_<secret>.
func formatToken(tokenID string, secret string) string {
	return tokenPartPrefix + tokenID + tokenSeparator + secret
}

// parseToken splits an opaque ak_<tokenID>_<secret> token into its parts, rejecting any
// shape that would let an attacker hide separator characters inside the secret.
func parseToken(token string) (string, string, bool) {
	rest, ok := strings.CutPrefix(token, tokenPartPrefix)
	if !ok {
		return "", "", false
	}

	tokenID, secret, ok := strings.Cut(rest, tokenSeparator)
	if !ok || tokenID == "" || secret == "" || strings.Contains(secret, tokenSeparator) {
		return "", "", false
	}

	return tokenID, secret, true
}

// hashSecret returns the SHA-256 hash of secret used as the at-rest comparison value.
func hashSecret(secret string) [sha256.Size]byte {
	return sha256.Sum256([]byte(secret))
}

// unauthenticated wraps reason as an authkit.ErrUnauthenticated so callers can detect
// auth failures with [errors.Is] without inspecting message strings.
func unauthenticated(reason string) error {
	return fmt.Errorf("%w: %s", authkit.ErrUnauthenticated, reason)
}
