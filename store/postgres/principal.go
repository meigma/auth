package postgres

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/meigma/authkit"
)

// CreatePrincipal creates a principal in PostgreSQL. The principal ID is
// randomly generated; the insert is retried on the rare event of an ID
// collision before returning an error.
func (s *Store) CreatePrincipal(
	ctx context.Context,
	req authkit.CreatePrincipalRequest,
) (authkit.Principal, error) {
	if err := ctx.Err(); err != nil {
		return authkit.Principal{}, err
	}
	if req.Kind != authkit.PrincipalKindUser && req.Kind != authkit.PrincipalKindService {
		return authkit.Principal{}, fmt.Errorf("postgres: unsupported principal kind %q", req.Kind)
	}

	return createPrincipal(ctx, s.pool, req)
}

// FindPrincipal returns the principal identified by id, or
// `authkit.ErrPrincipalNotFound` if no such principal exists.
func (s *Store) FindPrincipal(ctx context.Context, id string) (authkit.Principal, error) {
	if err := ctx.Err(); err != nil {
		return authkit.Principal{}, err
	}
	if id == "" {
		return authkit.Principal{}, errors.New("postgres: principal ID is required")
	}

	principal, err := scanPrincipal(s.pool.QueryRow(
		ctx,
		`select id, kind, display_name, coalesce(attributes::text, '')
		from authkit_principals
		where id = $1`,
		id,
	))
	if errors.Is(err, pgx.ErrNoRows) {
		return authkit.Principal{}, authkit.ErrPrincipalNotFound
	}
	if err != nil {
		return authkit.Principal{}, err
	}

	return principal, nil
}

// ListPrincipals returns every principal in the store, sorted by ID.
func (s *Store) ListPrincipals(ctx context.Context) ([]authkit.Principal, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	rows, err := s.pool.Query(
		ctx,
		`select id, kind, display_name, coalesce(attributes::text, '')
		from authkit_principals
		order by id`,
	)
	if err != nil {
		return nil, fmt.Errorf("postgres: list principals: %w", err)
	}
	defer rows.Close()

	var principals []authkit.Principal
	for rows.Next() {
		principal, scanErr := scanPrincipal(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		principals = append(principals, principal)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: read principals: %w", err)
	}

	return principals, nil
}

// createPrincipal inserts a new principal row using exec (a pool or a
// transaction) and returns it. The ID is generated with crypto/rand and
// retried on `uniqueViolation` up to `principalIDAttempts` times before
// giving up. Used by both CreatePrincipal and ProvisionIdentity.
func createPrincipal(
	ctx context.Context,
	exec sqlExecutor,
	req authkit.CreatePrincipalRequest,
) (authkit.Principal, error) {
	attributes, err := encodeAttributes(req.Attributes)
	if err != nil {
		return authkit.Principal{}, err
	}

	for range principalIDAttempts {
		principal := authkit.Principal{
			ID:          principalIDPrefix + rand.Text(),
			Kind:        req.Kind,
			DisplayName: req.DisplayName,
			Attributes:  cloneAttributes(req.Attributes),
		}
		_, err := exec.Exec(
			ctx,
			`insert into authkit_principals (id, kind, display_name, attributes)
			values ($1, $2, $3, nullif($4, '')::jsonb)`,
			principal.ID,
			string(principal.Kind),
			principal.DisplayName,
			attributes,
		)
		if err == nil {
			return principal, nil
		}
		if !isPostgresCode(err, uniqueViolation) {
			return authkit.Principal{}, fmt.Errorf("postgres: create principal: %w", err)
		}
	}

	return authkit.Principal{}, errors.New("postgres: create principal: generated duplicate principal IDs")
}

// principalExists reports whether principalID identifies an existing
// principal. Used by methods that need an existence check before issuing a
// not-found-style error (e.g. ListPrincipalRoleAssignments,
// ResolvePrincipalActions).
func (s *Store) principalExists(ctx context.Context, principalID string) (bool, error) {
	var exists bool
	if err := s.pool.QueryRow(
		ctx,
		`select exists(select 1 from authkit_principals where id = $1)`,
		principalID,
	).Scan(&exists); err != nil {
		return false, fmt.Errorf("postgres: find principal: %w", err)
	}

	return exists, nil
}

// scanPrincipal reads a principal row from row (a pgx.Row or pgx.Rows). The
// row must select id, kind, display_name, and attributes::text in that
// order.
func scanPrincipal(row scanner) (authkit.Principal, error) {
	var principal authkit.Principal
	var kind string
	var attributes string
	if err := row.Scan(&principal.ID, &kind, &principal.DisplayName, &attributes); err != nil {
		return authkit.Principal{}, err
	}

	principal.Kind = authkit.PrincipalKind(kind)
	attrs, err := decodeAttributes(attributes)
	if err != nil {
		return authkit.Principal{}, err
	}
	principal.Attributes = attrs

	return principal, nil
}
