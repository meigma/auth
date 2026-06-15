package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	foreignKeyViolation = "23503"
	principalIDAttempts = 3
	principalIDPrefix   = "principal_"
	uniqueViolation     = "23505"
)

// Store persists authkit principals, roles, provisioning rules, identity
// links, API tokens, OIDC provider trust, passkeys, and temporary passkey
// ceremony sessions in PostgreSQL. A single Store implements every authkit
// storage port (see `internal/storetest.Store`); domain methods are split
// across sibling files in this package by domain (principal, role,
// provisioning, identity, oidc, token, passkey).
//
// All exported methods are safe for concurrent use. Multi-write operations
// (CreateProvisioningRule, UpdateProvisioningRule, ProvisionIdentity, and
// the passkey CreateRegistration) execute inside a transaction; see `tx.go`
// for the shared `withTx` helper.
type Store struct {
	pool *pgxpool.Pool
}

// sqlExecutor narrows pgx's Exec surface so helpers can accept either a
// pool or a transaction.
type sqlExecutor interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
}

// rowQuerier narrows pgx's QueryRow surface for the same reason.
type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// queryExecutor combines exec, single-row read, and multi-row read so helpers
// that need every shape can take a single argument.
type queryExecutor interface {
	sqlExecutor
	rowQuerier
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// scanner abstracts pgx.Row and pgx.Rows to a single Scan method so
// row-shaping helpers work uniformly for QueryRow and Query loops.
type scanner interface {
	Scan(dest ...any) error
}

// NewStore constructs a PostgreSQL store around pool. The pool is the
// caller's to manage; NewStore does not retain ownership of its lifecycle.
func NewStore(pool *pgxpool.Pool) (*Store, error) {
	if pool == nil {
		return nil, errors.New("postgres: pool is required")
	}

	return &Store{
		pool: pool,
	}, nil
}
