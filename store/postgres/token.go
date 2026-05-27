package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/proof/apikey"
)

// CreateToken stores token. The token's PrincipalID must reference an
// existing principal; otherwise the returned error wraps
// `authkit.ErrPrincipalNotFound`.
func (s *Store) CreateToken(ctx context.Context, token apikey.StoredToken) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if token.ID == "" {
		return errors.New("postgres: token ID is required")
	}

	if _, err := s.pool.Exec(
		ctx,
		`insert into authkit_api_tokens
			(id, principal_id, name, secret_hash, expires_at, last_used_at, revoked_at)
		values ($1, $2, $3, $4, $5, $6, $7)`,
		token.ID,
		token.PrincipalID,
		token.Name,
		token.SecretHash[:],
		token.ExpiresAt,
		token.LastUsedAt,
		token.RevokedAt,
	); err != nil {
		if isPostgresCode(err, foreignKeyViolation) {
			return fmt.Errorf(
				"%w: postgres: principal %q does not exist",
				authkit.ErrPrincipalNotFound,
				token.PrincipalID,
			)
		}

		return fmt.Errorf("postgres: create token: %w", err)
	}

	return nil
}

// FindToken returns the token identified by tokenID, or
// `apikey.ErrTokenNotFound` if no such token exists.
func (s *Store) FindToken(ctx context.Context, tokenID string) (apikey.StoredToken, error) {
	if err := ctx.Err(); err != nil {
		return apikey.StoredToken{}, err
	}

	token, err := s.findToken(ctx, tokenID)
	if errors.Is(err, pgx.ErrNoRows) {
		return apikey.StoredToken{}, apikey.ErrTokenNotFound
	}
	if err != nil {
		return apikey.StoredToken{}, err
	}

	return token, nil
}

// UpdateTokenLastUsed records the most recent successful use of tokenID.
// Returns `apikey.ErrTokenNotFound` if no such token exists.
func (s *Store) UpdateTokenLastUsed(ctx context.Context, tokenID string, usedAt time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	tag, err := s.pool.Exec(
		ctx,
		`update authkit_api_tokens set last_used_at = $2 where id = $1`,
		tokenID,
		usedAt,
	)
	if err != nil {
		return fmt.Errorf("postgres: update token last used: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return apikey.ErrTokenNotFound
	}

	return nil
}

// RevokeToken records tokenID as revoked at revokedAt. Returns
// `apikey.ErrTokenNotFound` if no such token exists.
func (s *Store) RevokeToken(ctx context.Context, tokenID string, revokedAt time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	tag, err := s.pool.Exec(
		ctx,
		`update authkit_api_tokens set revoked_at = $2 where id = $1`,
		tokenID,
		revokedAt,
	)
	if err != nil {
		return fmt.Errorf("postgres: revoke token: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return apikey.ErrTokenNotFound
	}

	return nil
}

// ListPrincipalTokenMetadata returns API-token metadata for principalID,
// sorted by token ID. Returns `authkit.ErrPrincipalNotFound` if no such
// principal exists. The returned slice contains no secret material.
func (s *Store) ListPrincipalTokenMetadata(
	ctx context.Context,
	principalID string,
) ([]apikey.TokenMetadata, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if principalID == "" {
		return nil, errors.New("postgres: principal ID is required")
	}

	exists, err := s.principalExists(ctx, principalID)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, authkit.ErrPrincipalNotFound
	}

	rows, err := s.pool.Query(
		ctx,
		`select id, principal_id, name, expires_at, last_used_at, revoked_at
		from authkit_api_tokens
		where principal_id = $1
		order by id`,
		principalID,
	)
	if err != nil {
		return nil, fmt.Errorf("postgres: list principal API token metadata: %w", err)
	}
	defer rows.Close()

	var tokens []apikey.TokenMetadata
	for rows.Next() {
		token, scanErr := scanTokenMetadata(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		tokens = append(tokens, token)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: read principal API token metadata: %w", err)
	}

	return tokens, nil
}

// findToken reads the full StoredToken (including secret hash) for tokenID.
// Returns `pgx.ErrNoRows` when no such token exists; callers translate
// that to `apikey.ErrTokenNotFound`.
func (s *Store) findToken(ctx context.Context, tokenID string) (apikey.StoredToken, error) {
	var token apikey.StoredToken
	var secretHash []byte
	var lastUsedAt pgtype.Timestamptz
	var revokedAt pgtype.Timestamptz
	err := s.pool.QueryRow(
		ctx,
		`select id, principal_id, name, secret_hash, expires_at, last_used_at, revoked_at
		from authkit_api_tokens
		where id = $1`,
		tokenID,
	).Scan(
		&token.ID,
		&token.PrincipalID,
		&token.Name,
		&secretHash,
		&token.ExpiresAt,
		&lastUsedAt,
		&revokedAt,
	)
	if err != nil {
		return apikey.StoredToken{}, err
	}
	// Reject malformed hashes early; copying into a fixed-size SHA-256
	// array silently truncates otherwise.
	if len(secretHash) != sha256.Size {
		return apikey.StoredToken{}, fmt.Errorf(
			"postgres: token %q has invalid secret hash length %d",
			tokenID,
			len(secretHash),
		)
	}

	copy(token.SecretHash[:], secretHash)
	token.ExpiresAt = token.ExpiresAt.UTC()
	token.LastUsedAt = timeFromTimestamptz(lastUsedAt)
	token.RevokedAt = timeFromTimestamptz(revokedAt)

	return token, nil
}

// scanTokenMetadata reads a token-metadata row from row. The row must
// select id, principal_id, name, expires_at, last_used_at, and revoked_at
// in that order. Secret material is intentionally not part of the metadata
// projection.
func scanTokenMetadata(row scanner) (apikey.TokenMetadata, error) {
	var token apikey.TokenMetadata
	var lastUsedAt pgtype.Timestamptz
	var revokedAt pgtype.Timestamptz
	if err := row.Scan(
		&token.ID,
		&token.PrincipalID,
		&token.Name,
		&token.ExpiresAt,
		&lastUsedAt,
		&revokedAt,
	); err != nil {
		return apikey.TokenMetadata{}, err
	}

	token.ExpiresAt = token.ExpiresAt.UTC()
	token.LastUsedAt = timeFromTimestamptz(lastUsedAt)
	token.RevokedAt = timeFromTimestamptz(revokedAt)

	return token, nil
}

// timeFromTimestamptz converts a pgx Timestamptz into a pointer to time
// (nil when the column is NULL). The returned time is normalized to UTC.
func timeFromTimestamptz(value pgtype.Timestamptz) *time.Time {
	if !value.Valid {
		return nil
	}

	t := value.Time.UTC()

	return &t
}
