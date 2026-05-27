package exchange

import (
	"context"

	"github.com/meigma/authkit/access/jwt"
)

// AccessTokenIssuer issues authkit access JWTs.
type AccessTokenIssuer interface {
	// IssueToken issues an access JWT for req.PrincipalID.
	IssueToken(ctx context.Context, req jwt.IssueRequest) (jwt.IssuedToken, error)
}
