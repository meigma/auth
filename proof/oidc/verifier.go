package oidc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/meigma/authkit"
)

const (
	maxJWKSBytes = 1 << 20
)

// Verifier verifies OIDC-issued JWT bearer tokens from trusted providers.
type Verifier struct {
	source ProviderSource

	httpClient      *http.Client
	clock           func() time.Time
	acceptableSkew  time.Duration
	forwardedClaims []authkit.ClaimPath
	keySetCacheTTL  time.Duration

	mu       sync.Mutex
	keySets  map[string]cachedKeySet
	requests map[string]*keySetRequest
}

// cachedKeySet pairs a fetched JWKS with the time it ceases to be reusable.
type cachedKeySet struct {
	set       jwk.Set
	expiresAt time.Time
}

// keySetRequest carries the result of an in-flight JWKS fetch so concurrent
// callers can wait for the same provider's keys without duplicating the request.
type keySetRequest struct {
	done chan struct{}
	set  jwk.Set
	err  error
}

// NewVerifier constructs an OIDC JWT bearer token verifier.
func NewVerifier(source ProviderSource, opts ...Option) (*Verifier, error) {
	if source == nil {
		return nil, errors.New("oidc: provider source is required")
	}

	cfg := defaultOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	return &Verifier{
		source:          source,
		httpClient:      cfg.httpClient,
		clock:           cfg.clock,
		acceptableSkew:  cfg.acceptableSkew,
		forwardedClaims: cloneClaimPaths(cfg.forwardedClaims),
		keySetCacheTTL:  cfg.keySetCacheTTL,
		keySets:         make(map[string]cachedKeySet),
		requests:        make(map[string]*keySetRequest),
	}, nil
}

// VerifyToken verifies rawToken and returns its OIDC identity.
//
// The function is the trust gate for externally-issued tokens. Each branch
// below carries a comment naming the attack class it defends against so the
// gate cannot be relaxed accidentally.
func (v *Verifier) VerifyToken(ctx context.Context, rawToken string) (authkit.Identity, error) {
	if err := ctx.Err(); err != nil {
		return authkit.Identity{}, err
	}
	// Reject empty tokens up front so the unverified-issuer parse never sees
	// input that could amplify a nil-handling bug downstream.
	if rawToken == "" {
		return authkit.Identity{}, unauthenticated("token is required")
	}
	// Extract iss without verifying the signature so we can look up the trusted
	// provider config. The same iss value is rechecked against provider.Issuer
	// below and is also enforced inside jwt.Parse via jwt.WithIssuer, so an
	// attacker cannot use a forged iss to slip past the gate.
	issuer, err := unverifiedIssuer(rawToken)
	if err != nil {
		return authkit.Identity{}, err
	}

	provider, err := v.source.FindProvider(ctx, issuer)
	// An unknown issuer is the untrusted-issuer defense: only tokens whose iss
	// matches a configured trust record are considered.
	if errors.Is(err, ErrProviderNotFound) {
		return authkit.Identity{}, unauthenticated("issuer is not trusted")
	}
	if err != nil {
		return authkit.Identity{}, fmt.Errorf("oidc: find provider: %w", err)
	}
	// Defend against a misbehaving ProviderSource that returns a record for a
	// different issuer than the one requested (config swap or storage bug):
	// refuse rather than verify against unrelated trust data.
	if provider.Issuer != issuer {
		return authkit.Identity{}, unauthenticated("provider issuer mismatch")
	}
	// Re-validate the resolved provider so a corrupt trust-store row cannot
	// disable HTTPS-only, audience, or algorithm checks just because it was
	// written without going through the canonical Validate path.
	if validationErr := provider.Validate(); validationErr != nil {
		return authkit.Identity{}, fmt.Errorf("oidc: invalid provider: %w", validationErr)
	}

	set, err := v.keySet(ctx, provider)
	if err != nil {
		return authkit.Identity{}, err
	}

	// jwt.Parse enforces signature verification (forgery), required exp claim
	// plus AcceptableSkew (expiration bypass / time-confusion), required sub
	// claim, and issuer match against the resolved provider. The verifying
	// parse runs against the constrained key set so an attacker cannot smuggle
	// in a JWKS key bound to a different algorithm or use.
	token, err := jwt.Parse(
		[]byte(rawToken),
		jwt.WithKeySet(set),
		jwt.WithIssuer(provider.Issuer),
		jwt.WithRequiredClaim(jwt.SubjectKey),
		jwt.WithRequiredClaim(jwt.ExpirationKey),
		jwt.WithClock(jwt.ClockFunc(v.clock)),
		jwt.WithAcceptableSkew(v.acceptableSkew),
	)
	if err != nil {
		return authkit.Identity{}, unauthenticated("JWT verification failed")
	}

	// jwt.Parse already requires the subject claim, but an explicit non-empty
	// check defends against a present-but-blank sub that would otherwise
	// produce an identity addressing no external account.
	subject, ok := token.Subject()
	if !ok || subject == "" {
		return authkit.Identity{}, unauthenticated("subject claim is required")
	}
	// Audience-confusion defense: refuse tokens whose aud claim does not match
	// any audience this resource server has been told to accept.
	if !audienceAllowed(token, provider.Audiences) {
		return authkit.Identity{}, unauthenticated("audience is not accepted")
	}

	identity := authkit.Identity{
		Provider: provider.Issuer,
		Subject:  subject,
		Claims:   v.forwardClaims(token, provider),
	}
	if jwtID, ok := token.JwtID(); ok {
		identity.CredentialID = jwtID
	}

	return identity, nil
}

// unverifiedIssuer extracts the iss claim from rawToken without verifying its
// signature. Used to look up the trusted provider before the verifying parse
// runs; the same iss value is rechecked against the resolved provider before
// the token is honored.
func unverifiedIssuer(rawToken string) (string, error) {
	token, err := jwt.ParseInsecure([]byte(rawToken))
	if err != nil {
		return "", unauthenticated("malformed JWT bearer token")
	}

	issuer, ok := token.Issuer()
	if !ok || issuer == "" {
		return "", unauthenticated("issuer claim is required")
	}

	return issuer, nil
}

// audienceAllowed reports whether any value in token's aud claim is in the
// resource server's accepted audiences. Returns false for tokens with no
// audience claim so an absent aud cannot accidentally pass the gate.
func audienceAllowed(token jwt.Token, audiences []string) bool {
	tokenAudiences, ok := token.Audience()
	if !ok || len(tokenAudiences) == 0 {
		return false
	}

	accepted := make(map[string]struct{}, len(audiences))
	for _, audience := range audiences {
		accepted[audience] = struct{}{}
	}
	for _, audience := range tokenAudiences {
		if _, ok := accepted[audience]; ok {
			return true
		}
	}

	return false
}

// forwardClaims projects the verified token's claims into the subset selected
// by the verifier and provider configuration. Only paths in the merged
// allow-list reach authkit.Identity.Claims so untrusted claims never leak.
func (v *Verifier) forwardClaims(token jwt.Token, provider Provider) map[string]any {
	paths := mergedForwardedClaims(provider.ForwardedClaims, v.forwardedClaims)
	if len(paths) == 0 {
		return nil
	}

	claims := make(map[string]any, len(paths))
	for _, path := range paths {
		if !path.Valid() {
			continue
		}

		value, ok := tokenClaim(token, path)
		if ok {
			setClaim(claims, path, value)
		}
	}
	if len(claims) == 0 {
		return nil
	}

	return claims
}

// mergedForwardedClaims returns the deduplicated union of the provider's
// forwarded-claim allow-list and the verifier's static allow-list, preserving
// provider order then static order. Invalid paths are dropped.
func mergedForwardedClaims(
	providerClaims []authkit.ClaimPath,
	staticClaims []authkit.ClaimPath,
) []authkit.ClaimPath {
	if len(providerClaims) == 0 && len(staticClaims) == 0 {
		return nil
	}

	claims := make([]authkit.ClaimPath, 0, len(providerClaims)+len(staticClaims))
	seen := make(map[string]struct{}, len(providerClaims)+len(staticClaims))
	for _, path := range append(cloneClaimPaths(providerClaims), staticClaims...) {
		key := claimPathKey(path)
		if key == "" {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}

		seen[key] = struct{}{}
		claims = append(claims, cloneClaimPath(path))
	}

	return claims
}

// tokenClaim returns the value at path inside token's verified claims, deep-copying
// the result so subsequent mutations cannot affect the underlying token.
func tokenClaim(token jwt.Token, path authkit.ClaimPath) (any, bool) {
	var value any
	if err := token.Get(path[0], &value); err != nil {
		return nil, false
	}
	if len(path) == 1 {
		return cloneClaimValue(value), true
	}

	claimMap := map[string]any{
		path[0]: value,
	}
	resolved, ok := path.Lookup(claimMap)
	if !ok {
		return nil, false
	}

	return cloneClaimValue(resolved), true
}

// setClaim writes value into claims under the nested path, creating intermediate
// maps as needed. Non-map intermediate values are overwritten with a fresh map.
func setClaim(claims map[string]any, path authkit.ClaimPath, value any) {
	current := claims
	for _, segment := range path[:len(path)-1] {
		next, ok := current[segment].(map[string]any)
		if !ok {
			next = make(map[string]any)
			current[segment] = next
		}
		current = next
	}

	current[path[len(path)-1]] = value
}

// keySet returns the cached JWKS for provider when fresh, coalesces concurrent
// fetches so multiple verifications never hammer the JWKS endpoint at once, and
// caches successful results until keySetCacheTTL elapses.
func (v *Verifier) keySet(ctx context.Context, provider Provider) (jwk.Set, error) {
	now := v.clock()
	cacheKey, err := keySetCacheKey(provider)
	if err != nil {
		return nil, err
	}

	v.mu.Lock()
	if cached, ok := v.keySets[cacheKey]; ok && now.Before(cached.expiresAt) {
		v.mu.Unlock()

		return cached.set, nil
	}
	if req, ok := v.requests[cacheKey]; ok {
		v.mu.Unlock()

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-req.done:
			return req.set, req.err
		}
	}

	req := &keySetRequest{done: make(chan struct{})}
	v.requests[cacheKey] = req
	v.mu.Unlock()

	req.set, req.err = v.fetchKeySet(ctx, provider)

	v.mu.Lock()
	delete(v.requests, cacheKey)
	if req.err == nil && v.keySetCacheTTL > 0 {
		v.keySets[cacheKey] = cachedKeySet{
			set:       req.set,
			expiresAt: now.Add(v.keySetCacheTTL),
		}
	}
	close(req.done)
	v.mu.Unlock()

	return req.set, req.err
}

// keySetCacheKey derives the cache key for a provider's JWKS by combining the
// JWKS URL with the resolved signing-algorithm allow-list, so an algorithm
// reconfiguration invalidates any previously-cached keys.
func keySetCacheKey(provider Provider) (string, error) {
	algorithms, err := provider.signingAlgorithms()
	if err != nil {
		return "", err
	}

	names := make([]string, len(algorithms))
	for i, algorithm := range algorithms {
		names[i] = algorithm.String()
	}

	return provider.JWKSURL + "\x00" + strings.Join(names, ","), nil
}

// fetchKeySet retrieves and constrains the JWKS at provider.JWKSURL. The body
// is capped at maxJWKSBytes so a hostile or oversized response cannot exhaust
// memory, and only keys allowed by the provider's signing-algorithm list survive.
func (v *Verifier) fetchKeySet(ctx context.Context, provider Provider) (jwk.Set, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, provider.JWKSURL, nil)
	if err != nil {
		return nil, fmt.Errorf("oidc: create JWKS request: %w", err)
	}

	resp, err := v.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("oidc: fetch JWKS: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxJWKSBytes))

		return nil, fmt.Errorf("oidc: fetch JWKS: unexpected status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes))
	if err != nil {
		return nil, fmt.Errorf("oidc: read JWKS: %w", err)
	}

	set, err := jwk.Parse(body)
	if err != nil {
		return nil, fmt.Errorf("oidc: parse JWKS: %w", err)
	}

	constrained, err := constrainKeySet(set, provider)
	if err != nil {
		return nil, err
	}

	return constrained, nil
}

// constrainKeySet narrows set to the public verification keys allowed by the
// provider's signing-algorithm list. Returns an error when no keys survive so
// the caller fails closed rather than verifying against an empty key set.
func constrainKeySet(set jwk.Set, provider Provider) (jwk.Set, error) {
	allowed, err := provider.signingAlgorithms()
	if err != nil {
		return nil, err
	}

	allowedByName := make(map[string]jwa.SignatureAlgorithm, len(allowed))
	for _, algorithm := range allowed {
		allowedByName[algorithm.String()] = algorithm
	}

	constrained := jwk.NewSet()
	for i := range set.Len() {
		key, ok := set.Key(i)
		if !ok {
			continue
		}
		publicKey, ok, err := verificationKey(key, allowed, allowedByName)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		if err := constrained.AddKey(publicKey); err != nil {
			return nil, fmt.Errorf("oidc: add JWKS key: %w", err)
		}
	}
	if constrained.Len() == 0 {
		return nil, errors.New("oidc: JWKS contained no usable signing keys")
	}

	return constrained, nil
}

// verificationKey returns key as a public verification key when the JWKS entry
// is allowed for token verification under the provider's signing-algorithm list.
// Keys with explicit non-matching alg, or unallowed use/key_ops, are skipped.
// The single-allowed-algorithm branch sets alg on the key so jwt.Parse can find it.
func verificationKey(
	key jwk.Key,
	allowed []jwa.SignatureAlgorithm,
	allowedByName map[string]jwa.SignatureAlgorithm,
) (jwk.Key, bool, error) {
	key, err := key.Clone()
	if err != nil {
		return nil, false, fmt.Errorf("oidc: clone JWKS key: %w", err)
	}
	if !keyAllowsVerification(key) {
		return nil, false, nil
	}

	algorithm, ok := key.Algorithm()
	switch {
	case ok:
		if _, allowed := allowedByName[algorithm.String()]; !allowed {
			return nil, false, nil
		}
	case len(allowed) == 1:
		if setErr := key.Set(jwk.AlgorithmKey, allowed[0]); setErr != nil {
			return nil, false, fmt.Errorf("oidc: set JWKS key algorithm: %w", setErr)
		}
	default:
		return nil, false, nil
	}

	publicKey, err := key.PublicKey()
	if err != nil {
		return nil, false, fmt.Errorf("oidc: convert JWKS key to public key: %w", err)
	}

	return publicKey, true, nil
}

// keyAllowsVerification reports whether key's JWK use/key_ops declare it usable
// for signature verification. Keys explicitly marked for encryption or omitting
// the verify key_op are refused so a JWKS that mixes purposes cannot smuggle a
// key intended for a different operation into the verification path.
func keyAllowsVerification(key jwk.Key) bool {
	if usage, ok := key.KeyUsage(); ok && usage != jwk.ForSignature.String() {
		return false
	}

	ops, ok := key.KeyOps()
	if !ok {
		return true
	}

	return slices.Contains(ops, jwk.KeyOpVerify)
}

// unauthenticated wraps reason as an [authkit.ErrUnauthenticated] so callers can
// detect auth failures with [errors.Is] without inspecting message strings.
func unauthenticated(reason string) error {
	return fmt.Errorf("%w: %s", authkit.ErrUnauthenticated, reason)
}
