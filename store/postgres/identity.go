package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/meigma/authkit"
)

// errProvisionIdentityConflict is an internal sentinel used by
// ProvisionIdentity to signal a unique-violation race between concurrent
// provisioners. The conflict is recovered by reading the winning row from
// the pool after the transaction has been rolled back; the sentinel never
// escapes this package.
var errProvisionIdentityConflict = errors.New("postgres: provision identity link conflict")

// LinkIdentity links an external identity to an existing principal. Linking
// the same identity to the same principal twice is idempotent; linking the
// same identity to a different principal returns an error so a credential
// rebind never silently swaps principals.
func (s *Store) LinkIdentity(
	ctx context.Context,
	req authkit.LinkIdentityRequest,
) (authkit.ExternalIdentity, error) {
	if err := ctx.Err(); err != nil {
		return authkit.ExternalIdentity{}, err
	}
	if req.Provider == "" {
		return authkit.ExternalIdentity{}, errors.New("postgres: provider is required")
	}
	if req.Subject == "" {
		return authkit.ExternalIdentity{}, errors.New("postgres: subject is required")
	}
	if req.PrincipalID == "" {
		return authkit.ExternalIdentity{}, errors.New("postgres: principal ID is required")
	}

	link, err := findIdentityLink(ctx, s.pool, req.Provider, req.Subject)
	if err == nil {
		// Cross-principal rebind is rejected to keep external identities
		// pinned to one principal; an admin must unlink first.
		if link.PrincipalID == req.PrincipalID {
			return link, nil
		}

		return authkit.ExternalIdentity{}, fmt.Errorf(
			"postgres: identity %q/%q is already linked to principal %q",
			req.Provider,
			req.Subject,
			link.PrincipalID,
		)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return authkit.ExternalIdentity{}, fmt.Errorf("postgres: find identity link: %w", err)
	}

	link = authkit.ExternalIdentity(req)
	if _, err := s.pool.Exec(
		ctx,
		`insert into authkit_external_identities (provider, subject, principal_id)
		values ($1, $2, $3)`,
		link.Provider,
		link.Subject,
		link.PrincipalID,
	); err != nil {
		// A unique-violation here means a concurrent writer beat us to the
		// insert; resolve by re-reading and re-checking the binding.
		if isPostgresCode(err, uniqueViolation) {
			return s.resolveIdentityLinkConflict(ctx, req)
		}
		if isPostgresCode(err, foreignKeyViolation) {
			return authkit.ExternalIdentity{}, fmt.Errorf(
				"postgres: principal %q does not exist",
				req.PrincipalID,
			)
		}

		return authkit.ExternalIdentity{}, fmt.Errorf("postgres: link identity: %w", err)
	}

	return link, nil
}

// ResolveIdentity returns the principal linked to identity, or wraps
// `authkit.ErrUnresolvedIdentity` when the identity is missing required
// fields or has no link.
func (s *Store) ResolveIdentity(
	ctx context.Context,
	identity authkit.Identity,
) (*authkit.Principal, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if identity.Provider == "" || identity.Subject == "" {
		return nil, fmt.Errorf("%w: provider and subject are required", authkit.ErrUnresolvedIdentity)
	}

	var principal authkit.Principal
	var kind string
	var attributes string
	err := s.pool.QueryRow(
		ctx,
		`select p.id, p.kind, p.display_name, coalesce(p.attributes::text, '')
		from authkit_external_identities as i
		join authkit_principals as p on p.id = i.principal_id
		where i.provider = $1 and i.subject = $2`,
		identity.Provider,
		identity.Subject,
	).Scan(&principal.ID, &kind, &principal.DisplayName, &attributes)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf(
			"%w: identity %q/%q is not linked",
			authkit.ErrUnresolvedIdentity,
			identity.Provider,
			identity.Subject,
		)
	}
	if err != nil {
		return nil, fmt.Errorf("postgres: resolve identity: %w", err)
	}

	principal.Kind = authkit.PrincipalKind(kind)
	principal.Attributes, err = decodeAttributes(attributes)
	if err != nil {
		return nil, err
	}

	return &principal, nil
}

// ProvisionIdentity creates a principal and links the supplied external
// identity to it in one transaction, or returns the existing link when the
// identity is already provisioned. Initial roles, when supplied, are
// assigned to the newly created principal; existing principals are never
// mutated by a subsequent ProvisionIdentity call.
//
// When two callers race to provision the same identity, the loser
// encounters a unique-violation on the identity-link insert. The
// transaction rolls back (via withTx's deferred Rollback) and the winning
// row is read from the pool to return a consistent
// `ProvisionIdentityResult{Created: false}` instead of an error.
//
//nolint:gocognit // The validation guard, existing-link short-circuit, and race-recovery branch are intrinsic to this operation's contract.
func (s *Store) ProvisionIdentity(
	ctx context.Context,
	req authkit.ProvisionIdentityRequest,
) (authkit.ProvisionIdentityResult, error) {
	if err := ctx.Err(); err != nil {
		return authkit.ProvisionIdentityResult{}, err
	}
	if req.Identity.Provider == "" || req.Identity.Subject == "" {
		return authkit.ProvisionIdentityResult{}, fmt.Errorf(
			"%w: provider and subject are required",
			authkit.ErrUnresolvedIdentity,
		)
	}
	if req.Principal.Kind != authkit.PrincipalKindUser && req.Principal.Kind != authkit.PrincipalKindService {
		return authkit.ProvisionIdentityResult{}, fmt.Errorf(
			"postgres: unsupported principal kind %q",
			req.Principal.Kind,
		)
	}

	result, err := withTx(ctx, s.pool, "provision identity", func(tx pgx.Tx) (authkit.ProvisionIdentityResult, error) {
		// Existing-link short-circuit: return without touching the
		// principal row so a re-provision never mutates display name,
		// attributes, or roles.
		existing, err := findProvisionedIdentity(ctx, tx, req.Identity)
		if err == nil {
			return existing, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return authkit.ProvisionIdentityResult{}, fmt.Errorf("postgres: find provisioned identity: %w", err)
		}

		principal, err := createPrincipal(ctx, tx, req.Principal)
		if err != nil {
			return authkit.ProvisionIdentityResult{}, err
		}

		link := authkit.ExternalIdentity{
			Provider:    req.Identity.Provider,
			Subject:     req.Identity.Subject,
			PrincipalID: principal.ID,
		}
		if _, err := tx.Exec(
			ctx,
			`insert into authkit_external_identities (provider, subject, principal_id)
			values ($1, $2, $3)`,
			link.Provider,
			link.Subject,
			link.PrincipalID,
		); err != nil {
			if isPostgresCode(err, uniqueViolation) {
				return authkit.ProvisionIdentityResult{}, errProvisionIdentityConflict
			}

			return authkit.ProvisionIdentityResult{}, fmt.Errorf("postgres: link provisioned identity: %w", err)
		}
		if err := assignInitialRoles(ctx, tx, principal.ID, req.InitialRoleIDs); err != nil {
			return authkit.ProvisionIdentityResult{}, err
		}

		return authkit.ProvisionIdentityResult{
			Principal: principal,
			Link:      link,
			Created:   true,
		}, nil
	})
	if errors.Is(err, errProvisionIdentityConflict) {
		// The transaction has been rolled back by withTx's deferred
		// Rollback; the winning row is now visible on the pool.
		winner, findErr := findProvisionedIdentity(ctx, s.pool, req.Identity)
		if findErr != nil {
			return authkit.ProvisionIdentityResult{}, fmt.Errorf(
				"postgres: find provisioned identity conflict: %w",
				findErr,
			)
		}

		return winner, nil
	}

	return result, err
}

// resolveIdentityLinkConflict re-reads the identity link after a
// unique-violation during LinkIdentity. Returns the link when the conflict
// resolves to the same principal (treat as idempotent) or an explanatory
// error when the conflict resolves to a different principal.
func (s *Store) resolveIdentityLinkConflict(
	ctx context.Context,
	req authkit.LinkIdentityRequest,
) (authkit.ExternalIdentity, error) {
	link, err := findIdentityLink(ctx, s.pool, req.Provider, req.Subject)
	if err != nil {
		return authkit.ExternalIdentity{}, fmt.Errorf("postgres: find identity link conflict: %w", err)
	}
	if link.PrincipalID == req.PrincipalID {
		return link, nil
	}

	return authkit.ExternalIdentity{}, fmt.Errorf(
		"postgres: identity %q/%q is already linked to principal %q",
		req.Provider,
		req.Subject,
		link.PrincipalID,
	)
}

// findIdentityLink reads the identity link row matching (provider, subject)
// using query (a pool or a transaction). Returns `pgx.ErrNoRows` when no
// link is stored; callers translate that to the appropriate domain
// sentinel.
func findIdentityLink(
	ctx context.Context,
	query rowQuerier,
	provider string,
	subject string,
) (authkit.ExternalIdentity, error) {
	var link authkit.ExternalIdentity
	err := query.QueryRow(
		ctx,
		`select provider, subject, principal_id
		from authkit_external_identities
		where provider = $1 and subject = $2`,
		provider,
		subject,
	).Scan(&link.Provider, &link.Subject, &link.PrincipalID)
	if err != nil {
		return authkit.ExternalIdentity{}, err
	}

	return link, nil
}

// findProvisionedIdentity joins the identity link to its principal in a
// single query, returning a `ProvisionIdentityResult{Created: false}`.
// Returns `pgx.ErrNoRows` when the identity has not been provisioned.
func findProvisionedIdentity(
	ctx context.Context,
	query rowQuerier,
	identity authkit.Identity,
) (authkit.ProvisionIdentityResult, error) {
	var principal authkit.Principal
	var kind string
	var attributes string
	var link authkit.ExternalIdentity
	err := query.QueryRow(
		ctx,
		`select p.id, p.kind, p.display_name, coalesce(p.attributes::text, ''),
			i.provider, i.subject, i.principal_id
		from authkit_external_identities as i
		join authkit_principals as p on p.id = i.principal_id
		where i.provider = $1 and i.subject = $2`,
		identity.Provider,
		identity.Subject,
	).Scan(
		&principal.ID,
		&kind,
		&principal.DisplayName,
		&attributes,
		&link.Provider,
		&link.Subject,
		&link.PrincipalID,
	)
	if err != nil {
		return authkit.ProvisionIdentityResult{}, err
	}

	principal.Kind = authkit.PrincipalKind(kind)
	principal.Attributes, err = decodeAttributes(attributes)
	if err != nil {
		return authkit.ProvisionIdentityResult{}, err
	}

	return authkit.ProvisionIdentityResult{
		Principal: principal,
		Link:      link,
		Created:   false,
	}, nil
}
