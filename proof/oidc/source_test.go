package oidc_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	authkitoidc "github.com/meigma/authkit/proof/oidc"
)

func TestStaticProviderSourceFindsProvidersByIssuer(t *testing.T) {
	source, err := authkitoidc.NewStaticProviderSource(authkitoidc.Provider{
		Issuer:                     "https://issuer.example",
		Audiences:                  []string{testAudience},
		JWKSURL:                    "https://issuer.example/jwks",
		SupportedSigningAlgorithms: []string{"RS256"},
	})
	require.NoError(t, err)

	provider, err := source.FindProvider(context.Background(), "https://issuer.example")
	require.NoError(t, err)
	assert.Equal(t, "https://issuer.example", provider.Issuer)

	provider.Audiences[0] = "mutated"
	provider, err = source.FindProvider(context.Background(), "https://issuer.example")
	require.NoError(t, err)
	assert.Equal(t, []string{testAudience}, provider.Audiences)
}

func TestStaticProviderSourceRejectsDuplicateIssuers(t *testing.T) {
	provider := authkitoidc.Provider{
		Issuer:    "https://issuer.example",
		Audiences: []string{testAudience},
		JWKSURL:   "https://issuer.example/jwks",
	}

	source, err := authkitoidc.NewStaticProviderSource(provider, provider)

	require.Error(t, err)
	assert.Nil(t, source)
}

func TestStaticProviderSourceReturnsProviderNotFound(t *testing.T) {
	source, err := authkitoidc.NewStaticProviderSource()
	require.NoError(t, err)

	provider, err := source.FindProvider(context.Background(), "https://issuer.example")

	require.ErrorIs(t, err, authkitoidc.ErrProviderNotFound)
	assert.Empty(t, provider)
}
