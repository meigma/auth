package exchange

import (
	"context"
	"errors"
	"fmt"

	"github.com/meigma/authkit"
)

// exchangeError classifies err raised during operation. Context-cancellation errors and authkit
// sentinel errors (ErrUnauthenticated, ErrUnresolvedIdentity) are returned unchanged so callers
// can detect them with [errors.Is]; anything else is wrapped as ErrInternal with operation as
// breadcrumb.
func exchangeError(operation string, err error) error {
	if isContextError(err) {
		return err
	}
	if errors.Is(err, authkit.ErrUnauthenticated) || errors.Is(err, authkit.ErrUnresolvedIdentity) {
		return err
	}

	return fmt.Errorf("%w: %s: %w", authkit.ErrInternal, operation, err)
}

// unauthenticated wraps reason with authkit.ErrUnauthenticated so callers can recognise the
// failure via [errors.Is].
func unauthenticated(reason string) error {
	return fmt.Errorf("%w: %s", authkit.ErrUnauthenticated, reason)
}

// isContextError reports whether err is a context cancellation or deadline error.
func isContextError(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}
