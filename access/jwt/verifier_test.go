package jwt

import (
	"context"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/authz/role"
	"github.com/meigma/authkit/store/memory"
)

func TestVerifierRejectsInvalidOptions(t *testing.T) {
	_, publicKey := newRSAKeyPair(t)
	keySet := newKeySet(t, publicKey)

	tests := []struct {
		name string
		opts VerifierOptions
	}{
		{
			name: "missing issuer",
			opts: verifierOptions(keySet, func(opts *VerifierOptions) {
				opts.Issuer = ""
			}),
		},
		{
			name: "missing audience",
			opts: verifierOptions(keySet, func(opts *VerifierOptions) {
				opts.Audience = ""
			}),
		},
		{
			name: "missing key set",
			opts: verifierOptions(keySet, func(opts *VerifierOptions) {
				opts.KeySet = nil
			}),
		},
		{
			name: "negative skew",
			opts: verifierOptions(keySet, func(opts *VerifierOptions) {
				opts.AcceptableSkew = -time.Second
			}),
		},
		{
			name: "empty algorithm entry",
			opts: verifierOptions(keySet, func(opts *VerifierOptions) {
				opts.AllowedAlgorithms = []string{""}
			}),
		},
		{
			name: "unsupported algorithm",
			opts: verifierOptions(keySet, func(opts *VerifierOptions) {
				opts.AllowedAlgorithms = []string{"unsupported"}
			}),
		},
		{
			name: "symmetric algorithm",
			opts: verifierOptions(keySet, func(opts *VerifierOptions) {
				opts.AllowedAlgorithms = []string{jwa.HS256().String()}
			}),
		},
		{
			name: "key without kid",
			opts: verifierOptions(newKeySet(t, newRSAKey(t, "", DefaultAlgorithm)), nil),
		},
		{
			name: "key without algorithm",
			opts: verifierOptions(newKeySet(t, newRSAKey(t, testKeyID, "")), nil),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			verifier, err := NewVerifier(tt.opts)

			require.Error(t, err)
			assert.Nil(t, verifier)
		})
	}
}

func TestVerifyTokenRejectsInvalidTokens(t *testing.T) {
	_, verifier, _ := newIssuerAndVerifier(t)
	wrongIssuer := issueTokenWithOptions(t, func(opts *IssuerOptions) {
		opts.Issuer = "https://other.example.test"
	})
	wrongAudience := issueTokenWithOptions(t, func(opts *IssuerOptions) {
		opts.Audience = "other-api"
	})
	expired := issueTokenWithClock(t, fixedTime().Add(-2*time.Hour))

	tests := []struct {
		name  string
		token string
	}{
		{name: "malformed token", token: "not-a-jwt"},
		{name: "wrong signature", token: issueWithWrongSignature(t)},
		{name: "wrong kid", token: issueWithWrongKeyID(t)},
		{name: "wrong issuer", token: wrongIssuer},
		{name: "wrong audience", token: wrongAudience},
		{name: "expired token", token: expired},
		{name: "missing subject", token: signToken(t, nil, TokenType, DefaultAlgorithm, testKeyID)},
		{name: "wrong typ", token: signToken(t, baseClaims(), "JWT", DefaultAlgorithm, testKeyID)},
		{name: "missing typ", token: signTokenWithoutType(t, baseClaims())},
		{name: "none algorithm", token: unsignedToken(t, baseClaims())},
		{name: "algorithm confusion", token: hmacSignedToken(t, baseClaims())},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			verified, err := verifier.VerifyToken(context.Background(), tt.token)

			require.Error(t, err)
			require.ErrorIs(t, err, authkit.ErrUnauthenticated)
			assert.Empty(t, verified)
		})
	}
}

func TestVerifyTokenRejectsCriticalHeaders(t *testing.T) {
	privateKey, publicKey := newRSAKeyPair(t)
	verifier, err := NewVerifier(verifierOptions(newKeySet(t, publicKey), nil))
	require.NoError(t, err)
	token := signTokenWithHeaders(t, privateKey, baseClaims(), func(headers jws.Headers) {
		require.NoError(t, headers.Set("x-authkit-required", true))
		require.NoError(t, headers.Set(jws.CriticalKey, []string{"x-authkit-required"}))
	})

	verified, err := verifier.VerifyToken(context.Background(), token)

	require.ErrorIs(t, err, authkit.ErrUnauthenticated)
	assert.Empty(t, verified)
}

func TestVerifiedTokenUsesStorageBackedAuthorization(t *testing.T) {
	issuer, verifier, _ := newIssuerAndVerifier(t)
	store := memory.NewStore()
	principal, err := store.CreatePrincipal(context.Background(), authkit.CreatePrincipalRequest{
		Kind:        authkit.PrincipalKindService,
		DisplayName: "publisher",
	})
	require.NoError(t, err)
	_, err = store.CreateRole(context.Background(), authkit.CreateRoleRequest{
		ID:          testRoleID,
		DisplayName: "Reader",
	})
	require.NoError(t, err)
	require.NoError(t, store.GrantRoleAction(context.Background(), authkit.GrantRoleActionRequest{
		RoleID: testRoleID,
		Action: testAction,
	}))
	require.NoError(t, store.AssignPrincipalRole(context.Background(), authkit.AssignPrincipalRoleRequest{
		PrincipalID: principal.ID,
		RoleID:      testRoleID,
	}))

	issued, err := issuer.IssueToken(context.Background(), IssueRequest{
		PrincipalID: principal.ID,
	})
	require.NoError(t, err)
	verified, err := verifier.VerifyToken(context.Background(), issued.JWT)
	require.NoError(t, err)
	loaded, err := store.FindPrincipal(context.Background(), verified.PrincipalID)
	require.NoError(t, err)

	authorizer, err := role.NewAuthorizer(store)
	require.NoError(t, err)
	decision, err := authorizer.Can(context.Background(), authkit.AuthorizationCheck{
		Principal: loaded,
		Action:    testAction,
		Resource:  authkit.Resource{Type: "note", ID: "note-1"},
	})

	require.NoError(t, err)
	assert.True(t, decision.Allowed)
}
