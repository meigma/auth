package storetest

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/proof/oidc"
)

// runOIDCSuite exercises trusted OIDC provider storage including upsert,
// missing-issuer lookups, configuration validation, and defensive copying of
// nested audience and claim-path slices.
func runOIDCSuite(t *testing.T, newStore func(t *testing.T) Store) {
	t.Helper()

	t.Run("trusted providers", func(t *testing.T) {
		store := newStore(t)
		provider := providerFixture()
		want := providerFixture()

		trusted, err := store.TrustProvider(context.Background(), provider)
		require.NoError(t, err)
		assert.Equal(t, want, trusted)

		provider.Audiences[0] = "changed before find"
		provider.ForwardedClaims[0][0] = "changed-before-find"
		trusted.Audiences[0] = "changed from returned provider"
		trusted.SupportedSigningAlgorithms[0] = "ES256"
		trusted.ForwardedClaims[0][0] = "changed-from-returned-provider"

		found, err := store.FindProvider(context.Background(), want.Issuer)
		require.NoError(t, err)
		assert.Equal(t, want, found)

		found.Audiences[0] = "changed from found provider"
		found.SupportedSigningAlgorithms[0] = "ES256"
		found.ForwardedClaims[0][0] = "changed-from-found-provider"
		foundAgain, err := store.FindProvider(context.Background(), want.Issuer)
		require.NoError(t, err)
		assert.Equal(t, want, foundAgain)
	})

	t.Run("trusted providers can be updated", func(t *testing.T) {
		store := newStore(t)
		provider := providerFixture()
		_, err := store.TrustProvider(context.Background(), provider)
		require.NoError(t, err)

		updated := oidc.Provider{
			Issuer:                     provider.Issuer,
			Audiences:                  []string{"updated-api"},
			JWKSURL:                    "https://issuer.example/updated-jwks.json",
			SupportedSigningAlgorithms: []string{"RS512"},
			ForwardedClaims:            []authkit.ClaimPath{{"email"}},
		}
		trusted, err := store.TrustProvider(context.Background(), updated)
		require.NoError(t, err)
		assert.Equal(t, updated, trusted)

		found, err := store.FindProvider(context.Background(), provider.Issuer)
		require.NoError(t, err)
		assert.Equal(t, updated, found)
	})

	t.Run("trusted providers missing behavior", func(t *testing.T) {
		store := newStore(t)

		found, err := store.FindProvider(context.Background(), "https://issuer.example")

		require.ErrorIs(t, err, oidc.ErrProviderNotFound)
		assert.Empty(t, found)
	})

	t.Run("trusted providers reject invalid configuration", func(t *testing.T) {
		store := newStore(t)
		invalid := providerFixture()
		invalid.Audiences = nil

		trusted, err := store.TrustProvider(context.Background(), invalid)
		require.Error(t, err)
		assert.Empty(t, trusted)

		found, err := store.FindProvider(context.Background(), invalid.Issuer)
		require.ErrorIs(t, err, oidc.ErrProviderNotFound)
		assert.Empty(t, found)
	})
}
