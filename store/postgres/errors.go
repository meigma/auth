package postgres

import (
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
)

// isPostgresCode reports whether err is a pgx-wrapped PostgreSQL error with
// the supplied sqlstate code. Use with the package-level violation
// constants (`uniqueViolation`, `foreignKeyViolation`) rather than passing
// raw sqlstate strings at call sites.
func isPostgresCode(err error, code string) bool {
	var pgErr *pgconn.PgError

	return errors.As(err, &pgErr) && pgErr.Code == code
}
