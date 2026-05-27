package exchange

import (
	"context"

	"github.com/meigma/authkit/access/jwt"
)

// AccessTokenIssuer issues short-lived authkit access JWTs bound to a principal. Implementations
// own signing, the kid header, and expiry policy; req.PrincipalID is required. The returned
// IssuedToken carries both the JWT string and its parsed metadata.
type AccessTokenIssuer interface {
	// IssueToken issues an access JWT for req.PrincipalID.
	IssueToken(ctx context.Context, req jwt.IssueRequest) (jwt.IssuedToken, error)
}
