package middleware

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/access/jwt"
)

const (
	// Name identifies the authkit access-token authenticator.
	Name = "authkit-access-token"

	bearerScheme = "Bearer"
)

// Compile-time assertion that *Authenticator satisfies the authkit.PrincipalAuthenticator port.
var _ authkit.PrincipalAuthenticator = (*Authenticator)(nil)

// Authenticator verifies authkit access JWT bearer tokens from HTTP requests.
type Authenticator struct {
	verifier        *jwt.Verifier
	principalFinder authkit.PrincipalFinder
}

// NewAuthenticator constructs an access JWT request authenticator.
func NewAuthenticator(
	verifier *jwt.Verifier,
	principalFinder authkit.PrincipalFinder,
) (*Authenticator, error) {
	if verifier == nil {
		return nil, errors.New("middleware: verifier is required")
	}
	if principalFinder == nil {
		return nil, errors.New("middleware: principal finder is required")
	}

	return &Authenticator{
		verifier:        verifier,
		principalFinder: principalFinder,
	}, nil
}

// Name returns the stable authenticator name.
func (a *Authenticator) Name() string {
	return Name
}

// AuthenticatePrincipal verifies the request's access JWT and loads its principal.
func (a *Authenticator) AuthenticatePrincipal(
	ctx context.Context,
	req *http.Request,
) (*authkit.PrincipalAuthentication, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, unauthenticated("request is required")
	}

	rawToken, err := bearerToken(req)
	if err != nil {
		return nil, err
	}

	verified, err := a.verifier.VerifyToken(ctx, rawToken)
	if err != nil {
		return nil, err
	}

	principal, err := a.principalFinder.FindPrincipal(ctx, verified.PrincipalID)
	// Missing principal collapses to the generic unauthenticated response so the API does not
	// leak whether a specific PrincipalID exists.
	if errors.Is(err, authkit.ErrPrincipalNotFound) {
		return nil, unauthenticated("principal not found")
	}
	if err != nil {
		return nil, fmt.Errorf("%w: find principal: %w", authkit.ErrInternal, err)
	}
	// Defend against a misbehaving PrincipalFinder that returns (zero-value, nil); a principal
	// with no ID would bypass downstream authorization that keys off Principal.ID.
	if principal.ID == "" {
		return nil, fmt.Errorf("%w: principal finder returned principal without ID", authkit.ErrInternal)
	}

	return &authkit.PrincipalAuthentication{
		Principal: principal,
	}, nil
}

// bearerToken extracts the credential portion of an HTTP Authorization: Bearer <token> header.
// The scheme comparison is case-insensitive per RFC 7235 §2.1.
func bearerToken(req *http.Request) (string, error) {
	header := req.Header.Get("Authorization")
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], bearerScheme) {
		return "", unauthenticated("bearer token is required")
	}

	return parts[1], nil
}

// unauthenticated wraps reason with authkit.ErrUnauthenticated so callers can recognise the
// failure via [errors.Is].
func unauthenticated(reason string) error {
	return fmt.Errorf("%w: %s", authkit.ErrUnauthenticated, reason)
}
