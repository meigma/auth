package jwt

import (
	"context"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIssuerRejectsInvalidOptions(t *testing.T) {
	privateKey, _ := newRSAKeyPair(t)

	tests := []struct {
		name string
		opts IssuerOptions
	}{
		{
			name: "missing issuer",
			opts: issuerOptions(privateKey, func(opts *IssuerOptions) {
				opts.Issuer = ""
			}),
		},
		{
			name: "missing audience",
			opts: issuerOptions(privateKey, func(opts *IssuerOptions) {
				opts.Audience = ""
			}),
		},
		{
			name: "missing signing key",
			opts: issuerOptions(privateKey, func(opts *IssuerOptions) {
				opts.SigningKey = nil
			}),
		},
		{
			name: "non-positive TTL",
			opts: issuerOptions(privateKey, func(opts *IssuerOptions) {
				opts.TTL = 0
			}),
		},
		{
			name: "signing key without kid",
			opts: issuerOptions(newRSAKey(t, "", DefaultAlgorithm), nil),
		},
		{
			name: "none algorithm",
			opts: issuerOptions(privateKey, func(opts *IssuerOptions) {
				opts.Algorithm = jwa.NoSignature().String()
			}),
		},
		{
			name: "symmetric algorithm",
			opts: issuerOptions(privateKey, func(opts *IssuerOptions) {
				opts.Algorithm = jwa.HS256().String()
			}),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issuer, err := NewIssuer(tt.opts)

			require.Error(t, err)
			assert.Nil(t, issuer)
		})
	}
}

func TestIssueAndVerifyToken(t *testing.T) {
	issuer, verifier, keySet := newIssuerAndVerifier(t)

	issued, err := issuer.IssueToken(context.Background(), IssueRequest{
		PrincipalID: testPrincipalID,
	})
	require.NoError(t, err)

	assert.Equal(t, testTokenID, issued.ID)
	assert.Equal(t, testPrincipalID, issued.PrincipalID)
	assert.Equal(t, fixedTime(), issued.IssuedAt)
	assert.Equal(t, fixedTime().Add(time.Hour), issued.ExpiresAt)
	assert.NotEmpty(t, issued.JWT)
	assertProtectedHeader(t, issued.JWT, TokenType, DefaultAlgorithm, testKeyID)
	assertNoAuthorizationClaims(t, issued.JWT, keySet)

	verified, err := verifier.VerifyToken(context.Background(), issued.JWT)
	require.NoError(t, err)

	assert.Equal(t, testTokenID, verified.ID)
	assert.Equal(t, testPrincipalID, verified.PrincipalID)
	assert.Equal(t, testIssuer, verified.Issuer)
	assert.Equal(t, testAudience, verified.Audience)
	assert.Equal(t, fixedTime(), verified.IssuedAt)
	assert.Equal(t, fixedTime().Add(time.Hour), verified.ExpiresAt)
}

func TestIssueTokenRejectsInvalidRequest(t *testing.T) {
	issuer, _, _ := newIssuerAndVerifier(t)

	issued, err := issuer.IssueToken(context.Background(), IssueRequest{})

	require.Error(t, err)
	assert.Empty(t, issued)
}

func TestIssueTokenRejectsEmptyGeneratedTokenID(t *testing.T) {
	privateKey, _ := newRSAKeyPair(t)
	issuer, err := NewIssuer(issuerOptions(privateKey, func(opts *IssuerOptions) {
		opts.TokenID = func() (string, error) {
			return "", nil
		}
	}))
	require.NoError(t, err)

	issued, err := issuer.IssueToken(context.Background(), IssueRequest{
		PrincipalID: testPrincipalID,
	})

	require.Error(t, err)
	assert.Empty(t, issued)
}
