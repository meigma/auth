package storetest

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/proof/apikey"
	"github.com/meigma/authkit/proof/oidc"
	"github.com/meigma/authkit/proof/passkey"
)

// createPrincipal creates a user principal with the standard test display name
// and attributes. It fails the test if the store rejects the request.
func createPrincipal(t *testing.T, store Store) authkit.Principal {
	t.Helper()

	principal, err := store.CreatePrincipal(context.Background(), authkit.CreatePrincipalRequest{
		Kind:        authkit.PrincipalKindUser,
		DisplayName: testDisplayName,
		Attributes: map[string]any{
			"role": "operator",
		},
	})
	require.NoError(t, err)

	return principal
}

// createRole creates a role with the given ID and the standard fixture display
// name and description.
func createRole(t *testing.T, store Store, roleID string) authkit.Role {
	t.Helper()

	role, err := store.CreateRole(context.Background(), authkit.CreateRoleRequest{
		ID:          roleID,
		DisplayName: "Notes reader",
		Description: "Can read notes.",
	})
	require.NoError(t, err)

	return role
}

// trustProvider trusts provider through the store and returns the persisted copy.
func trustProvider(t *testing.T, store Store, provider oidc.Provider) oidc.Provider {
	t.Helper()

	trusted, err := store.TrustProvider(context.Background(), provider)
	require.NoError(t, err)

	return trusted
}

// roleRequest returns the canonical CreateRoleRequest fixture.
func roleRequest() authkit.CreateRoleRequest {
	return authkit.CreateRoleRequest{
		ID:          testRoleID,
		DisplayName: "Notes reader",
		Description: "Can read notes.",
	}
}

// providerFixture returns the canonical trusted OIDC provider fixture.
func providerFixture() oidc.Provider {
	return oidc.Provider{
		Issuer:                     "https://issuer.example",
		Audiences:                  []string{"notes-api"},
		JWKSURL:                    "https://issuer.example/.well-known/jwks.json",
		SupportedSigningAlgorithms: []string{"RS256"},
		ForwardedClaims: []authkit.ClaimPath{
			{"groups"},
			{"realm_access", "roles"},
		},
	}
}

// provisioningRuleRequest returns the canonical CreateProvisioningRuleRequest fixture.
func provisioningRuleRequest() authkit.CreateProvisioningRuleRequest {
	return authkit.CreateProvisioningRuleRequest{
		ID:            testProvisioningRuleID,
		DisplayName:   "Engineering readers",
		Provider:      providerFixture().Issuer,
		Condition:     `hasAny(claims.groups, ["/engineering"])`,
		AssignRoleIDs: []string{testRoleID},
		Enabled:       true,
	}
}

// provisionRequest returns the canonical ProvisionIdentityRequest fixture.
func provisionRequest() authkit.ProvisionIdentityRequest {
	return authkit.ProvisionIdentityRequest{
		Identity: authkit.Identity{
			Provider: testProvider,
			Subject:  testSubject,
		},
		Principal: authkit.CreatePrincipalRequest{
			Kind:        authkit.PrincipalKindUser,
			DisplayName: testDisplayName,
			Attributes: map[string]any{
				"email": "ada@example.test",
			},
		},
	}
}

// createToken stores a token in store and returns the persisted fixture.
func createToken(t *testing.T, store Store, now time.Time, principalID string) apikey.StoredToken {
	t.Helper()

	token := tokenFixture(now, principalID)
	require.NoError(t, store.CreateToken(context.Background(), token))

	return token
}

// tokenFixture returns the canonical StoredToken fixture bound to principalID.
func tokenFixture(now time.Time, principalID string) apikey.StoredToken {
	return apikey.StoredToken{
		ID:          "token_1",
		PrincipalID: principalID,
		Name:        "deploy",
		SecretHash:  sha256.Sum256([]byte("secret")),
		ExpiresAt:   now.Add(time.Hour),
	}
}

// passkeyRegistration returns a full Registration fixture for principalID with
// the supplied credential identifier. Credential ID and WebAuthn ID are both
// derived from credentialID so callers can produce multiple distinct
// credentials by varying that one string.
func passkeyRegistration(principalID string, credentialID string) passkey.Registration {
	userHandle := []byte("passkey-user-handle-1")
	credentialIDBytes := []byte(credentialID)
	user := passkey.User{
		RPID:        "example.test",
		PrincipalID: principalID,
		Handle:      userHandle,
		Name:        "ada@example.test",
		DisplayName: testDisplayName,
	}

	return passkey.Registration{
		User: user,
		Credential: passkey.Credential{
			RPID:         user.RPID,
			PrincipalID:  user.PrincipalID,
			UserHandle:   append([]byte(nil), userHandle...),
			CredentialID: credentialIDBytes,
			WebAuthn: webauthn.Credential{
				ID:        append([]byte(nil), credentialIDBytes...),
				PublicKey: []byte("public-key-" + credentialID),
				Authenticator: webauthn.Authenticator{
					AAGUID:    []byte("authenticator-aaguid"),
					SignCount: 1,
				},
			},
		},
		Identity: authkit.Identity{
			Provider:     "passkey:" + user.RPID,
			Subject:      passkeyUserSubject(userHandle),
			CredentialID: passkeyCredentialSubject(credentialIDBytes),
		},
	}
}

// passkeyUserSubject returns the base64url-encoded user handle that authkit
// uses as the `Identity.Subject` for passkey-derived identities.
func passkeyUserSubject(handle []byte) string {
	return base64.RawURLEncoding.EncodeToString(handle)
}

// passkeyCredentialSubject returns the base64url-encoded credential ID that
// authkit uses as the `Identity.CredentialID` for passkey-derived identities.
func passkeyCredentialSubject(credentialID []byte) string {
	return base64.RawURLEncoding.EncodeToString(credentialID)
}

// fixedStoreTime returns the deterministic timestamp used by suite fixtures.
func fixedStoreTime() time.Time {
	return time.Date(2026, time.May, 7, 18, 0, 0, 0, time.UTC)
}
