package jwt

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	jwxjwt "github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/meigma/authkit"
)

// Verifier verifies authkit access JWTs.
type Verifier struct {
	issuer            string
	audience          string
	keySet            jwk.Set
	allowedAlgorithms map[string]jwa.SignatureAlgorithm
	acceptableSkew    time.Duration
	clock             func() time.Time
}

// NewVerifier constructs a Verifier from opts.
func NewVerifier(opts VerifierOptions) (*Verifier, error) {
	if err := validateRequiredString("issuer", opts.Issuer); err != nil {
		return nil, err
	}
	if err := validateRequiredString("audience", opts.Audience); err != nil {
		return nil, err
	}
	if opts.KeySet == nil || opts.KeySet.Len() == 0 {
		return nil, errors.New("jwt: key set is required")
	}
	if opts.AcceptableSkew < 0 {
		return nil, errors.New("jwt: acceptable skew must not be negative")
	}

	algorithmMap, err := signatureAlgorithms(opts.AllowedAlgorithms)
	if err != nil {
		return nil, err
	}
	if validationErr := validateKeySet(opts.KeySet, algorithmMap); validationErr != nil {
		return nil, validationErr
	}

	keySet, err := opts.KeySet.Clone()
	if err != nil {
		return nil, fmt.Errorf("jwt: clone key set: %w", err)
	}

	clock := opts.Clock
	if clock == nil {
		clock = time.Now
	}

	return &Verifier{
		issuer:            opts.Issuer,
		audience:          opts.Audience,
		keySet:            keySet,
		allowedAlgorithms: algorithmMap,
		acceptableSkew:    opts.AcceptableSkew,
		clock:             clock,
	}, nil
}

// VerifyToken verifies a signed compact JWS and returns its principal token metadata.
func (v *Verifier) VerifyToken(ctx context.Context, jwt string) (VerifiedToken, error) {
	if err := ctx.Err(); err != nil {
		return VerifiedToken{}, err
	}
	if jwt == "" {
		return VerifiedToken{}, unauthenticated("token is required")
	}

	if err := v.validateProtectedHeaders([]byte(jwt)); err != nil {
		return VerifiedToken{}, unauthenticated(err.Error())
	}

	token, err := jwxjwt.Parse(
		[]byte(jwt),
		jwxjwt.WithKeySet(v.keySet),
		jwxjwt.WithIssuer(v.issuer),
		jwxjwt.WithAudience(v.audience),
		jwxjwt.WithRequiredClaim(jwxjwt.SubjectKey),
		jwxjwt.WithRequiredClaim(jwxjwt.JwtIDKey),
		jwxjwt.WithRequiredClaim(jwxjwt.IssuedAtKey),
		jwxjwt.WithRequiredClaim(jwxjwt.ExpirationKey),
		jwxjwt.WithClock(jwxjwt.ClockFunc(v.clock)),
		jwxjwt.WithAcceptableSkew(v.acceptableSkew),
	)
	if err != nil {
		return VerifiedToken{}, unauthenticated("JWT verification failed")
	}

	verified, err := v.verifiedToken(token)
	if err != nil {
		return VerifiedToken{}, unauthenticated(err.Error())
	}

	return verified, nil
}

// validateProtectedHeaders is the JWS security gate executed before signature verification.
// Each check defends against a specific JWT attack class; do not relax without an explicit threat
// model review.
func (v *Verifier) validateProtectedHeaders(raw []byte) error {
	message, err := jws.Parse(raw, jws.WithCompact())
	if err != nil {
		return errors.New("malformed JWT")
	}

	// Reject multi-signature JWS: defends against signature-stripping and downgrade variants
	// where extra recipients carry weaker signatures than the one we'd verify.
	signatures := message.Signatures()
	if len(signatures) != 1 {
		return errors.New("JWT must have exactly one signature")
	}

	headers := signatures[0].ProtectedHeaders()
	if headers == nil {
		return errors.New("JWT protected header is required")
	}
	// typ must be at+jwt: defends against token-type confusion (e.g. an OIDC id_token replayed
	// as an access token, or an unrelated signed JWT minted for another purpose).
	tokenType, ok := headers.Type()
	if !ok || tokenType != TokenType {
		return errors.New("JWT type must be at+jwt")
	}
	// kid must be present: enforces unambiguous key selection from the JWKS at verification.
	keyID, ok := headers.KeyID()
	if !ok || keyID == "" {
		return errors.New("JWT key ID is required")
	}
	// alg must be in the allowlist: defends against algorithm-substitution attacks (e.g. RS256 →
	// HS256 confusion, or "none" downgrade).
	algorithm, ok := headers.Algorithm()
	if !ok {
		return errors.New("JWT algorithm is required")
	}
	if _, ok := v.allowedAlgorithms[algorithm.String()]; !ok {
		return errors.New("JWT algorithm is not allowed")
	}
	// crit must be empty: RFC 7515 §4.1.11 requires implementations to reject JWS with
	// unrecognised crit extensions, since we do not understand any such extensions.
	if critical, ok := headers.Critical(); ok && len(critical) > 0 {
		return errors.New("JWT critical headers are not supported")
	}

	return nil
}

// verifiedToken projects a parsed and signature-verified jwx token into the package's
// VerifiedToken contract, rejecting tokens that omit any required claim.
func (v *Verifier) verifiedToken(token jwxjwt.Token) (VerifiedToken, error) {
	principalID, ok := token.Subject()
	if !ok || principalID == "" {
		return VerifiedToken{}, errors.New("subject claim is required")
	}
	tokenID, ok := token.JwtID()
	if !ok || tokenID == "" {
		return VerifiedToken{}, errors.New("JWT ID claim is required")
	}
	issuer, ok := token.Issuer()
	if !ok || issuer == "" {
		return VerifiedToken{}, errors.New("issuer claim is required")
	}
	issuedAt, ok := token.IssuedAt()
	if !ok || issuedAt.IsZero() {
		return VerifiedToken{}, errors.New("issued-at claim is required")
	}
	expiresAt, ok := token.Expiration()
	if !ok || expiresAt.IsZero() {
		return VerifiedToken{}, errors.New("expiration claim is required")
	}

	return VerifiedToken{
		ID:          tokenID,
		PrincipalID: principalID,
		Issuer:      issuer,
		Audience:    v.audience,
		IssuedAt:    issuedAt,
		ExpiresAt:   expiresAt,
	}, nil
}

// unauthenticated wraps reason with authkit.ErrUnauthenticated so callers can recognise the failure
// via [errors.Is].
func unauthenticated(reason string) error {
	return fmt.Errorf("%w: %s", authkit.ErrUnauthenticated, reason)
}
