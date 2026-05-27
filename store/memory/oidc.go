package memory

import (
	"context"

	"github.com/meigma/authkit/proof/oidc"
)

// TrustProvider stores provider as trusted for its issuer. The provider is
// validated before storage and stored as a defensive copy; subsequent calls
// for the same issuer overwrite earlier trust records.
func (s *Store) TrustProvider(ctx context.Context, provider oidc.Provider) (oidc.Provider, error) {
	if err := ctx.Err(); err != nil {
		return oidc.Provider{}, err
	}
	if err := provider.Validate(); err != nil {
		return oidc.Provider{}, err
	}

	trusted := cloneProvider(provider)

	s.mu.Lock()
	defer s.mu.Unlock()

	s.providers[trusted.Issuer] = trusted

	return cloneProvider(trusted), nil
}

// FindProvider returns the trusted OIDC provider for issuer, or
// `oidc.ErrProviderNotFound` if no such provider has been trusted.
func (s *Store) FindProvider(ctx context.Context, issuer string) (oidc.Provider, error) {
	if err := ctx.Err(); err != nil {
		return oidc.Provider{}, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	provider, ok := s.providers[issuer]
	if !ok {
		return oidc.Provider{}, oidc.ErrProviderNotFound
	}

	return cloneProvider(provider), nil
}
