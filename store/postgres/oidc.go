package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/meigma/authkit/proof/oidc"
)

// TrustProvider stores provider as trusted for its issuer. The provider is
// validated before storage; subsequent calls for the same issuer upsert the
// row.
func (s *Store) TrustProvider(ctx context.Context, provider oidc.Provider) (oidc.Provider, error) {
	if err := ctx.Err(); err != nil {
		return oidc.Provider{}, err
	}
	if err := provider.Validate(); err != nil {
		return oidc.Provider{}, err
	}

	trusted := cloneProvider(provider)
	signingAlgorithms := trusted.SupportedSigningAlgorithms
	if signingAlgorithms == nil {
		// pgx maps a nil []string to NULL, so substitute an empty array to
		// keep the column non-null and consistent with the table default.
		signingAlgorithms = []string{}
	}
	forwardedClaims, err := encodeClaimPaths(trusted.ForwardedClaims)
	if err != nil {
		return oidc.Provider{}, err
	}
	if _, err := s.pool.Exec(
		ctx,
		`insert into authkit_oidc_providers
			(issuer, jwks_url, audiences, supported_signing_algorithms, forwarded_claims)
		values ($1, $2, $3, $4, $5::jsonb)
		on conflict (issuer) do update set
			jwks_url = excluded.jwks_url,
			audiences = excluded.audiences,
			supported_signing_algorithms = excluded.supported_signing_algorithms,
			forwarded_claims = excluded.forwarded_claims,
			updated_at = now()`,
		trusted.Issuer,
		trusted.JWKSURL,
		trusted.Audiences,
		signingAlgorithms,
		forwardedClaims,
	); err != nil {
		return oidc.Provider{}, fmt.Errorf("postgres: trust OIDC provider: %w", err)
	}

	return cloneProvider(trusted), nil
}

// FindProvider returns the trusted OIDC provider for issuer, or
// `oidc.ErrProviderNotFound` if no such provider has been trusted. The
// loaded row is revalidated before return.
func (s *Store) FindProvider(ctx context.Context, issuer string) (oidc.Provider, error) {
	if err := ctx.Err(); err != nil {
		return oidc.Provider{}, err
	}

	provider, err := findTrustedProvider(ctx, s.pool, issuer)
	if errors.Is(err, pgx.ErrNoRows) {
		return oidc.Provider{}, oidc.ErrProviderNotFound
	}
	if err != nil {
		return oidc.Provider{}, fmt.Errorf("postgres: find OIDC provider: %w", err)
	}
	if err := provider.Validate(); err != nil {
		return oidc.Provider{}, fmt.Errorf("postgres: invalid OIDC provider %q: %w", issuer, err)
	}

	return cloneProvider(provider), nil
}

// findTrustedProvider reads an OIDC provider row using query (a pool or a
// transaction). Returns `pgx.ErrNoRows` when no provider is trusted for
// the issuer; callers translate that to the appropriate domain sentinel.
// Used by both FindProvider and by provisioning-rule validation.
func findTrustedProvider(ctx context.Context, query rowQuerier, issuer string) (oidc.Provider, error) {
	var provider oidc.Provider
	var forwardedClaims string
	err := query.QueryRow(
		ctx,
		`select issuer, audiences, jwks_url, supported_signing_algorithms,
			coalesce(forwarded_claims::text, '[]')
		from authkit_oidc_providers
		where issuer = $1`,
		issuer,
	).Scan(
		&provider.Issuer,
		&provider.Audiences,
		&provider.JWKSURL,
		&provider.SupportedSigningAlgorithms,
		&forwardedClaims,
	)
	if err != nil {
		return oidc.Provider{}, err
	}

	provider.ForwardedClaims, err = decodeClaimPaths(forwardedClaims)
	if err != nil {
		return oidc.Provider{}, err
	}

	return cloneProvider(provider), nil
}
