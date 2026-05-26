package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// withTx runs fn inside a transaction on pool. If fn returns nil, the
// transaction is committed and fn's result returned. If fn returns a non-nil
// error, the deferred Rollback unwinds the transaction and the error
// propagates unchanged. Begin and Commit failures are wrapped with label so
// the call site is recognizable in error chains.
//
// Callers that need to read recovery state after a conflict (for example,
// to resolve a unique-violation race by re-reading the winning row) should
// have fn return a sentinel error, detect it after withTx returns, and read
// against the pool directly — the transaction is already rolled back by
// then.
func withTx[T any](
	ctx context.Context,
	pool *pgxpool.Pool,
	label string,
	fn func(pgx.Tx) (T, error),
) (T, error) {
	var zero T

	tx, err := pool.Begin(ctx)
	if err != nil {
		return zero, fmt.Errorf("postgres: begin %s: %w", label, err)
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	result, err := fn(tx)
	if err != nil {
		return zero, err
	}
	if err := tx.Commit(ctx); err != nil {
		return zero, fmt.Errorf("postgres: commit %s: %w", label, err)
	}

	return result, nil
}
