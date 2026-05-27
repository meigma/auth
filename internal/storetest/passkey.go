package storetest

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/proof/passkey"
)

// runPasskeySuite exercises passkey user and credential storage including
// atomic registration with identity link, duplicate and conflict detection,
// login metadata updates, and defensive copying of byte-slice fields.
//
//nolint:funlen // Domain sub-suite groups related t.Run blocks so the full passkey contract reads top-to-bottom in one file.
func runPasskeySuite(t *testing.T, newStore func(t *testing.T) Store) {
	t.Helper()

	t.Run("passkey registration creates user credential and link", func(t *testing.T) {
		store := newStore(t)
		principal := createPrincipal(t, store)
		registration := passkeyRegistration(principal.ID, "credential-1")

		result, err := store.CreateRegistration(context.Background(), registration)
		require.NoError(t, err)
		assert.Equal(t, registration.User, result.User)
		assert.Equal(t, registration.Credential, result.Credential)
		assert.Equal(t, authkit.ExternalIdentity{
			Provider:    registration.Identity.Provider,
			Subject:     registration.Identity.Subject,
			PrincipalID: principal.ID,
		}, result.Link)

		foundByPrincipal, err := store.FindUserByPrincipal(
			context.Background(),
			registration.User.RPID,
			principal.ID,
		)
		require.NoError(t, err)
		assert.Equal(t, registration.User, foundByPrincipal)

		foundByHandle, err := store.FindUserByHandle(
			context.Background(),
			registration.User.RPID,
			registration.User.Handle,
		)
		require.NoError(t, err)
		assert.Equal(t, registration.User, foundByHandle)

		credentials, err := store.ListCredentials(
			context.Background(),
			registration.User.RPID,
			registration.User.Handle,
		)
		require.NoError(t, err)
		require.Len(t, credentials, 1)
		assert.Equal(t, registration.Credential, credentials[0])

		resolved, err := store.ResolveIdentity(context.Background(), registration.Identity)
		require.NoError(t, err)
		require.NotNil(t, resolved)
		assert.Equal(t, principal.ID, resolved.ID)
	})

	t.Run("passkey missing user behavior", func(t *testing.T) {
		store := newStore(t)

		foundByPrincipal, err := store.FindUserByPrincipal(context.Background(), "example.test", "missing")
		require.ErrorIs(t, err, passkey.ErrUserNotFound)
		assert.Empty(t, foundByPrincipal)

		foundByHandle, err := store.FindUserByHandle(context.Background(), "example.test", []byte("missing"))
		require.ErrorIs(t, err, passkey.ErrUserNotFound)
		assert.Empty(t, foundByHandle)

		credentials, err := store.ListCredentials(context.Background(), "example.test", []byte("missing"))
		require.NoError(t, err)
		assert.Empty(t, credentials)
	})

	t.Run("passkey registration allows additional credential for same user", func(t *testing.T) {
		store := newStore(t)
		principal := createPrincipal(t, store)
		first := passkeyRegistration(principal.ID, "credential-1")
		second := passkeyRegistration(principal.ID, "credential-2")
		second.Credential.CredentialID = []byte("credential-2")
		second.Credential.WebAuthn.ID = []byte("credential-2")
		second.Identity.CredentialID = passkeyCredentialSubject([]byte("credential-2"))

		_, err := store.CreateRegistration(context.Background(), first)
		require.NoError(t, err)
		result, err := store.CreateRegistration(context.Background(), second)
		require.NoError(t, err)
		assert.Equal(t, first.Identity.Provider, result.Link.Provider)
		assert.Equal(t, first.Identity.Subject, result.Link.Subject)
		assert.Equal(t, principal.ID, result.Link.PrincipalID)

		credentials, err := store.ListCredentials(
			context.Background(),
			first.User.RPID,
			first.User.Handle,
		)
		require.NoError(t, err)
		require.Len(t, credentials, passkeyCredentialCount)
		assert.Equal(t, []byte("credential-1"), credentials[0].CredentialID)
		assert.Equal(t, []byte("credential-2"), credentials[1].CredentialID)
	})

	t.Run("passkey registration rejects duplicate credential", func(t *testing.T) {
		store := newStore(t)
		principal := createPrincipal(t, store)
		registration := passkeyRegistration(principal.ID, "credential-1")

		_, err := store.CreateRegistration(context.Background(), registration)
		require.NoError(t, err)
		result, err := store.CreateRegistration(context.Background(), registration)

		require.ErrorIs(t, err, passkey.ErrCredentialExists)
		assert.Empty(t, result)
	})

	t.Run("passkey registration rejects conflicting users", func(t *testing.T) {
		tests := []struct {
			name   string
			mutate func(passkey.Registration, string) passkey.Registration
		}{
			{
				name: "same principal different handle",
				mutate: func(registration passkey.Registration, _ string) passkey.Registration {
					registration.User.Handle = []byte("other-handle")
					registration.Credential.UserHandle = []byte("other-handle")
					registration.Identity.Subject = passkeyUserSubject(registration.User.Handle)
					return registration
				},
			},
			{
				name: "same handle different principal",
				mutate: func(registration passkey.Registration, otherPrincipalID string) passkey.Registration {
					registration.User.PrincipalID = otherPrincipalID
					registration.Credential.PrincipalID = otherPrincipalID
					return registration
				},
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				store := newStore(t)
				principal := createPrincipal(t, store)
				other := createPrincipal(t, store)
				registration := passkeyRegistration(principal.ID, "credential-1")
				_, err := store.CreateRegistration(context.Background(), registration)
				require.NoError(t, err)

				conflict := tt.mutate(passkeyRegistration(principal.ID, "credential-2"), other.ID)
				result, err := store.CreateRegistration(context.Background(), conflict)

				require.ErrorIs(t, err, passkey.ErrUserExists)
				assert.Empty(t, result)
			})
		}
	})

	t.Run("passkey registration rolls back on identity link conflict", func(t *testing.T) {
		store := newStore(t)
		principal := createPrincipal(t, store)
		other := createPrincipal(t, store)
		registration := passkeyRegistration(principal.ID, "credential-1")
		_, err := store.LinkIdentity(context.Background(), authkit.LinkIdentityRequest{
			Provider:    registration.Identity.Provider,
			Subject:     registration.Identity.Subject,
			PrincipalID: other.ID,
		})
		require.NoError(t, err)

		result, err := store.CreateRegistration(context.Background(), registration)
		require.Error(t, err)
		require.NotErrorIs(t, err, passkey.ErrUserExists)
		require.NotErrorIs(t, err, passkey.ErrCredentialExists)
		assert.Empty(t, result)

		found, err := store.FindUserByPrincipal(context.Background(), registration.User.RPID, principal.ID)
		require.ErrorIs(t, err, passkey.ErrUserNotFound)
		assert.Empty(t, found)
		credentials, err := store.ListCredentials(
			context.Background(),
			registration.User.RPID,
			registration.User.Handle,
		)
		require.NoError(t, err)
		assert.Empty(t, credentials)
	})

	t.Run("passkey credential update persists login metadata", func(t *testing.T) {
		store := newStore(t)
		principal := createPrincipal(t, store)
		registration := passkeyRegistration(principal.ID, "credential-1")
		_, err := store.CreateRegistration(context.Background(), registration)
		require.NoError(t, err)

		updated := registration.Credential
		updated.WebAuthn.PublicKey = []byte("updated-public-key")
		updated.WebAuthn.Authenticator.SignCount = passkeyUpdatedSignCount
		require.NoError(t, store.UpdateCredentialAfterLogin(context.Background(), updated))

		credentials, err := store.ListCredentials(
			context.Background(),
			registration.User.RPID,
			registration.User.Handle,
		)
		require.NoError(t, err)
		require.Len(t, credentials, 1)
		assert.Equal(t, []byte("updated-public-key"), credentials[0].WebAuthn.PublicKey)
		assert.Equal(t, uint32(passkeyUpdatedSignCount), credentials[0].WebAuthn.Authenticator.SignCount)
	})

	t.Run("passkey values are copied", func(t *testing.T) {
		store := newStore(t)
		principal := createPrincipal(t, store)
		registration := passkeyRegistration(principal.ID, "credential-1")
		wantUserHandle := append([]byte(nil), registration.User.Handle...)
		wantPublicKey := append([]byte(nil), registration.Credential.WebAuthn.PublicKey...)

		result, err := store.CreateRegistration(context.Background(), registration)
		require.NoError(t, err)
		registration.User.Handle[0] = 'x'
		registration.Credential.WebAuthn.PublicKey[0] = 'x'
		result.User.Handle[0] = 'y'
		result.Credential.WebAuthn.PublicKey[0] = 'y'

		found, err := store.FindUserByPrincipal(context.Background(), "example.test", principal.ID)
		require.NoError(t, err)
		assert.Equal(t, wantUserHandle, found.Handle)
		found.Handle[0] = 'z'

		foundAgain, err := store.FindUserByPrincipal(context.Background(), "example.test", principal.ID)
		require.NoError(t, err)
		assert.Equal(t, wantUserHandle, foundAgain.Handle)

		credentials, err := store.ListCredentials(context.Background(), "example.test", wantUserHandle)
		require.NoError(t, err)
		require.Len(t, credentials, 1)
		assert.Equal(t, wantPublicKey, credentials[0].WebAuthn.PublicKey)
		credentials[0].WebAuthn.PublicKey[0] = 'z'

		credentialsAgain, err := store.ListCredentials(context.Background(), "example.test", wantUserHandle)
		require.NoError(t, err)
		require.Len(t, credentialsAgain, 1)
		assert.Equal(t, wantPublicKey, credentialsAgain[0].WebAuthn.PublicKey)
	})
}
