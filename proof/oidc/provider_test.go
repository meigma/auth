package oidc_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	authkitoidc "github.com/meigma/authkit/proof/oidc"
)

func TestProviderValidation(t *testing.T) {
	tests := []struct {
		name     string
		provider authkitoidc.Provider
	}{
		{
			name: "missing issuer",
			provider: authkitoidc.Provider{
				Audiences: []string{testAudience},
				JWKSURL:   "https://issuer.example/jwks",
			},
		},
		{
			name: "missing audience",
			provider: authkitoidc.Provider{
				Issuer:  "https://issuer.example",
				JWKSURL: "https://issuer.example/jwks",
			},
		},
		{
			name: "missing JWKS URL",
			provider: authkitoidc.Provider{
				Issuer:    "https://issuer.example",
				Audiences: []string{testAudience},
			},
		},
		{
			name: "insecure issuer",
			provider: authkitoidc.Provider{
				Issuer:    "http://issuer.example",
				Audiences: []string{testAudience},
				JWKSURL:   "https://issuer.example/jwks",
			},
		},
		{
			name: "relative issuer",
			provider: authkitoidc.Provider{
				Issuer:    "/issuer",
				Audiences: []string{testAudience},
				JWKSURL:   "https://issuer.example/jwks",
			},
		},
		{
			name: "insecure JWKS URL",
			provider: authkitoidc.Provider{
				Issuer:    "https://issuer.example",
				Audiences: []string{testAudience},
				JWKSURL:   "http://issuer.example/jwks",
			},
		},
		{
			name: "symmetric algorithm",
			provider: authkitoidc.Provider{
				Issuer:                     "https://issuer.example",
				Audiences:                  []string{testAudience},
				JWKSURL:                    "https://issuer.example/jwks",
				SupportedSigningAlgorithms: []string{"HS256"},
			},
		},
		{
			name: "unknown algorithm",
			provider: authkitoidc.Provider{
				Issuer:                     "https://issuer.example",
				Audiences:                  []string{testAudience},
				JWKSURL:                    "https://issuer.example/jwks",
				SupportedSigningAlgorithms: []string{"unknown"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.provider.Validate()

			require.Error(t, err)
		})
	}
}
