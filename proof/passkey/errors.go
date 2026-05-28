package passkey

import (
	"errors"
	"fmt"

	"github.com/meigma/authkit"
)

var (
	// ErrUserNotFound indicates that a passkey user handle is not known for a relying party.
	ErrUserNotFound = errors.New("passkey: user not found")

	// ErrUserExists indicates that a passkey user handle already exists for a relying party and principal.
	ErrUserExists = errors.New("passkey: user exists")

	// ErrCredentialExists indicates that a passkey credential is already stored.
	ErrCredentialExists = errors.New("passkey: credential exists")

	// ErrCloneWarning indicates that an authenticator counter signaled possible credential cloning.
	ErrCloneWarning = errors.New("passkey: clone warning")
)

// unauthenticated wraps reason as an [authkit.ErrUnauthenticated] so callers
// can detect auth failures with [errors.Is] without inspecting message strings.
func unauthenticated(reason string) error {
	return fmt.Errorf("%w: %s", authkit.ErrUnauthenticated, reason)
}

// cloneWarning returns the error that signals an authenticator clone-warning
// rejection. The error chain carries both authkit.ErrUnauthenticated (so the
// caller treats it as a login failure) and ErrCloneWarning (so the caller can
// surface remediation guidance specific to a possibly-cloned credential).
func cloneWarning() error {
	return fmt.Errorf("%w: %w", authkit.ErrUnauthenticated, ErrCloneWarning)
}

// internalError wraps err as an [authkit.ErrInternal] annotated with the
// failing operation name so collaborator failures stay distinguishable from
// caller-facing rejections.
func internalError(op string, err error) error {
	return fmt.Errorf("%w: passkey: %s: %w", authkit.ErrInternal, op, err)
}
