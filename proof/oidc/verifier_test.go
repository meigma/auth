package oidc_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	authkitoidc "github.com/meigma/authkit/proof/oidc"
)

func TestNewVerifierValidatesDependencies(t *testing.T) {
	verifier, err := authkitoidc.NewVerifier(nil)

	require.Error(t, err)
	assert.Nil(t, verifier)
}

func TestVerifierVerifiesValidJWTBearerToken(t *testing.T) {
	now := fixedTime()
	issuer := newTestIssuer(t)
	verifier := issuer.verifier(t, authkitoidc.WithClock(func() time.Time {
		return now
	}))
	token := issuer.sign(t, tokenRequest{
		subject:   testSubject,
		audiences: []string{testAudience},
		expiresAt: now.Add(time.Hour),
		jwtID:     "jwt-123",
	})

	identity, err := verifier.VerifyToken(context.Background(), token)

	require.NoError(t, err)
	assert.Equal(t, authkit.Identity{
		Provider:     issuer.issuer,
		Subject:      testSubject,
		CredentialID: "jwt-123",
	}, identity)
}

func TestVerifierRejectsMissingToken(t *testing.T) {
	now := fixedTime()
	issuer := newTestIssuer(t)
	verifier := issuer.verifier(t, authkitoidc.WithClock(func() time.Time {
		return now
	}))

	identity, err := verifier.VerifyToken(context.Background(), "")

	require.ErrorIs(t, err, authkit.ErrUnauthenticated)
	assert.Empty(t, identity)
}

func TestVerifierForwardsSelectedVerifiedClaims(t *testing.T) {
	now := fixedTime()
	issuer := newTestIssuer(t)
	verifier := issuer.verifier(
		t,
		authkitoidc.WithClock(func() time.Time {
			return now
		}),
		authkitoidc.WithForwardedClaims("email", "scope", "missing"),
	)
	token := issuer.sign(t, tokenRequest{
		subject:   testSubject,
		audiences: []string{testAudience},
		expiresAt: now.Add(time.Hour),
		claims: map[string]any{
			"email": "ada@example.com",
			"scope": "notes:read notes:write",
		},
	})

	identity, err := verifier.VerifyToken(context.Background(), token)

	require.NoError(t, err)
	assert.Equal(t, map[string]any{
		"email": "ada@example.com",
		"scope": "notes:read notes:write",
	}, identity.Claims)
}

func TestVerifierForwardsProviderConfiguredClaims(t *testing.T) {
	now := fixedTime()
	issuer := newTestIssuer(t)
	provider := issuer.provider()
	provider.ForwardedClaims = []authkit.ClaimPath{
		{"groups"},
		{"realm_access", "roles"},
	}
	verifier := newVerifier(
		t,
		provider,
		authkitoidc.WithHTTPClient(issuer.server.Client()),
		authkitoidc.WithClock(func() time.Time {
			return now
		}),
	)
	token := issuer.sign(t, tokenRequest{
		subject:   testSubject,
		audiences: []string{testAudience},
		expiresAt: now.Add(time.Hour),
		claims: map[string]any{
			"groups": []string{"/engineering"},
			"realm_access": map[string]any{
				"roles": []string{"writer"},
				"other": "not forwarded",
			},
			"department": "not-forwarded",
		},
	})

	identity, err := verifier.VerifyToken(context.Background(), token)

	require.NoError(t, err)
	assert.Equal(t, map[string]any{
		"groups": []any{"/engineering"},
		"realm_access": map[string]any{
			"roles": []any{"writer"},
		},
	}, identity.Claims)
}

func TestVerifierRejectsMalformedToken(t *testing.T) {
	now := fixedTime()
	issuer := newTestIssuer(t)
	verifier := issuer.verifier(t, authkitoidc.WithClock(func() time.Time {
		return now
	}))

	tests := []struct {
		name  string
		token string
	}{
		{name: "missing"},
		{name: "non JWT bearer token", token: "ak_token_secret"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			identity, err := verifier.VerifyToken(context.Background(), tt.token)

			require.ErrorIs(t, err, authkit.ErrUnauthenticated)
			assert.Empty(t, identity)
		})
	}
}

func TestVerifierRejectsInvalidTokens(t *testing.T) {
	now := fixedTime()
	issuer := newTestIssuer(t)
	otherIssuer := newTestIssuer(t)
	verifier := issuer.verifier(t, authkitoidc.WithClock(func() time.Time {
		return now
	}))

	futureNotBefore := now.Add(time.Minute)
	tests := []struct {
		name  string
		token string
	}{
		{
			name: "wrong issuer",
			token: issuer.sign(t, tokenRequest{
				issuer:    "https://untrusted.example",
				subject:   testSubject,
				audiences: []string{testAudience},
				expiresAt: now.Add(time.Hour),
			}),
		},
		{
			name: "wrong audience",
			token: issuer.sign(t, tokenRequest{
				subject:   testSubject,
				audiences: []string{"other-api"},
				expiresAt: now.Add(time.Hour),
			}),
		},
		{
			name: "bad signature",
			token: otherIssuer.sign(t, tokenRequest{
				issuer:    issuer.issuer,
				subject:   testSubject,
				audiences: []string{testAudience},
				expiresAt: now.Add(time.Hour),
			}),
		},
		{
			name: "expired",
			token: issuer.sign(t, tokenRequest{
				subject:   testSubject,
				audiences: []string{testAudience},
				expiresAt: now.Add(-time.Minute),
			}),
		},
		{
			name: "not yet valid",
			token: issuer.sign(t, tokenRequest{
				subject:   testSubject,
				audiences: []string{testAudience},
				expiresAt: now.Add(time.Hour),
				notBefore: &futureNotBefore,
			}),
		},
		{
			name: "missing subject",
			token: issuer.sign(t, tokenRequest{
				audiences: []string{testAudience},
				expiresAt: now.Add(time.Hour),
			}),
		},
		{
			name: "missing expiration",
			token: issuer.sign(t, tokenRequest{
				subject:   testSubject,
				audiences: []string{testAudience},
			}),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			identity, err := verifier.VerifyToken(context.Background(), tt.token)

			require.ErrorIs(t, err, authkit.ErrUnauthenticated)
			assert.Empty(t, identity)
		})
	}
}

func TestVerifierAcceptsJWKsMarkedForVerification(t *testing.T) {
	now := fixedTime()
	issuer := newTestIssuerWithPublicKey(t, func(t *testing.T, key jwk.Key) {
		t.Helper()
		require.NoError(t, key.Set(jwk.KeyUsageKey, jwk.ForSignature))
		require.NoError(t, key.Set(jwk.KeyOpsKey, jwk.KeyOperationList{jwk.KeyOpVerify}))
	})
	verifier := issuer.verifier(t, authkitoidc.WithClock(func() time.Time {
		return now
	}))
	token := issuer.sign(t, tokenRequest{
		subject:   testSubject,
		audiences: []string{testAudience},
		expiresAt: now.Add(time.Hour),
	})

	identity, err := verifier.VerifyToken(context.Background(), token)

	require.NoError(t, err)
	assert.Equal(t, testSubject, identity.Subject)
}

func TestVerifierRejectsJWKsNotUsableForVerification(t *testing.T) {
	now := fixedTime()
	tests := []struct {
		name      string
		configure func(*testing.T, jwk.Key)
	}{
		{
			name: "encryption use",
			configure: func(t *testing.T, key jwk.Key) {
				t.Helper()
				require.NoError(t, key.Set(jwk.KeyUsageKey, jwk.ForEncryption))
			},
		},
		{
			name: "key operations without verify",
			configure: func(t *testing.T, key jwk.Key) {
				t.Helper()
				require.NoError(t, key.Set(jwk.KeyOpsKey, jwk.KeyOperationList{jwk.KeyOpSign}))
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issuer := newTestIssuerWithPublicKey(t, tt.configure)
			verifier := issuer.verifier(t, authkitoidc.WithClock(func() time.Time {
				return now
			}))
			token := issuer.sign(t, tokenRequest{
				subject:   testSubject,
				audiences: []string{testAudience},
				expiresAt: now.Add(time.Hour),
			})

			identity, err := verifier.VerifyToken(context.Background(), token)

			require.Error(t, err)
			assert.Empty(t, identity)
		})
	}
}

func TestVerifierReturnsOperationalErrorsForProviderAndJWKSSourceFailures(t *testing.T) {
	now := fixedTime()
	issuer := newTestIssuer(t)
	sourceErr := errors.New("source unavailable")
	sourceFailingVerifier, err := authkitoidc.NewVerifier(
		failingProviderSource{err: sourceErr},
		authkitoidc.WithClock(func() time.Time {
			return now
		}),
	)
	require.NoError(t, err)
	jwksFailingVerifier := newVerifier(
		t,
		authkitoidc.Provider{
			Issuer:    issuer.issuer,
			Audiences: []string{testAudience},
			JWKSURL:   issuer.server.URL + "/unavailable",
		},
		authkitoidc.WithHTTPClient(issuer.server.Client()),
		authkitoidc.WithClock(func() time.Time {
			return now
		}),
	)
	token := issuer.sign(t, tokenRequest{
		subject:   testSubject,
		audiences: []string{testAudience},
		expiresAt: now.Add(time.Hour),
	})

	identity, err := sourceFailingVerifier.VerifyToken(context.Background(), token)
	require.ErrorIs(t, err, sourceErr)
	require.NotErrorIs(t, err, authkit.ErrUnauthenticated)
	assert.Empty(t, identity)

	identity, err = jwksFailingVerifier.VerifyToken(context.Background(), token)
	require.Error(t, err)
	require.NotErrorIs(t, err, authkit.ErrUnauthenticated)
	assert.Empty(t, identity)
}
