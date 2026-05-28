package oidc

import (
	"context"
	"fmt"
	"strings"

	"github.com/meigma/authkit"
)

// ProviderSource returns trusted provider configuration for an issuer.
type ProviderSource interface {
	// FindProvider returns the trusted provider for issuer.
	FindProvider(ctx context.Context, issuer string) (Provider, error)
}

// ProviderTrustStore stores and returns trusted provider configuration.
type ProviderTrustStore interface {
	ProviderSource

	// TrustProvider stores provider as trusted for its issuer.
	TrustProvider(ctx context.Context, provider Provider) (Provider, error)
}

// StaticProviderSource stores trusted providers in memory.
type StaticProviderSource struct {
	providers map[string]Provider
}

var _ ProviderSource = (*StaticProviderSource)(nil)

// NewStaticProviderSource constructs a static provider source.
func NewStaticProviderSource(providers ...Provider) (*StaticProviderSource, error) {
	source := &StaticProviderSource{
		providers: make(map[string]Provider, len(providers)),
	}

	for _, provider := range providers {
		if err := provider.Validate(); err != nil {
			return nil, err
		}
		if _, ok := source.providers[provider.Issuer]; ok {
			return nil, fmt.Errorf("oidc: duplicate provider issuer %q", provider.Issuer)
		}

		source.providers[provider.Issuer] = cloneProvider(provider)
	}

	return source, nil
}

// FindProvider returns the trusted provider for issuer.
func (s *StaticProviderSource) FindProvider(ctx context.Context, issuer string) (Provider, error) {
	if err := ctx.Err(); err != nil {
		return Provider{}, err
	}
	if s == nil {
		return Provider{}, ErrProviderNotFound
	}

	provider, ok := s.providers[issuer]
	if !ok {
		return Provider{}, ErrProviderNotFound
	}

	return cloneProvider(provider), nil
}

// cloneProvider returns a deep copy of provider so callers cannot mutate the
// audience, signing-algorithm, or forwarded-claim slices the source retains.
func cloneProvider(provider Provider) Provider {
	provider.Audiences = cloneStrings(provider.Audiences)
	provider.SupportedSigningAlgorithms = cloneStrings(provider.SupportedSigningAlgorithms)
	provider.ForwardedClaims = cloneClaimPaths(provider.ForwardedClaims)

	return provider
}

// cloneStrings returns a defensive copy of values, returning nil for empty input.
func cloneStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}

	cloned := make([]string, len(values))
	copy(cloned, values)

	return cloned
}

// cloneClaimPaths returns a deep copy of paths, returning nil for empty input.
func cloneClaimPaths(paths []authkit.ClaimPath) []authkit.ClaimPath {
	if len(paths) == 0 {
		return nil
	}

	cloned := make([]authkit.ClaimPath, len(paths))
	for i, path := range paths {
		cloned[i] = cloneClaimPath(path)
	}

	return cloned
}

// cloneClaimPath returns a defensive copy of path, returning nil for empty input.
func cloneClaimPath(path authkit.ClaimPath) authkit.ClaimPath {
	if len(path) == 0 {
		return nil
	}

	cloned := make(authkit.ClaimPath, len(path))
	copy(cloned, path)

	return cloned
}

// claimPathKey serializes path into a deterministic dedup key. Returns the empty
// string when path is invalid so the caller can skip it.
func claimPathKey(path authkit.ClaimPath) string {
	if !path.Valid() {
		return ""
	}

	return strings.Join(path, "\x00")
}

// cloneClaimValue returns a deep copy of value covering the JSON-decoded shapes
// that token claims can carry. Other scalars are returned as-is.
func cloneClaimValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		cloned := make(map[string]any, len(typed))
		for key, item := range typed {
			cloned[key] = cloneClaimValue(item)
		}

		return cloned
	case []any:
		cloned := make([]any, len(typed))
		for i, item := range typed {
			cloned[i] = cloneClaimValue(item)
		}

		return cloned
	case []string:
		return cloneStrings(typed)
	default:
		return value
	}
}
