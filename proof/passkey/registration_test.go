package passkey

import (
	"context"
	"errors"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
)

func TestBeginRegistrationGeneratesSessionUser(t *testing.T) {
	store := newFakeStore()
	rp := newFakeRelyingParty()
	service := newTestService(t, store, rp)

	result, err := service.BeginRegistration(context.Background(), BeginRegistrationRequest{
		PrincipalID: testPrincipalID,
		Name:        "ada@example.test",
		DisplayName: "Ada Lovelace",
	})

	require.NoError(t, err)
	assert.Same(t, rp.creation, result.Creation)
	assert.Equal(t, *rp.registrationSession, result.SessionData)
	assert.Empty(t, store.usersByPrincipal)
	assert.Empty(t, store.createdRegistrations)
	assert.Equal(t, testRPID, result.User.RPID)
	assert.Equal(t, testPrincipalID, result.User.PrincipalID)
	assert.Len(t, result.User.Handle, userHandleBytes)
	assert.Equal(t, "ada@example.test", result.User.Name)
	assert.Equal(t, "Ada Lovelace", result.User.DisplayName)
	assert.Equal(t, protocol.VerificationRequired, result.SessionData.UserVerification)
	assert.Equal(t, protocol.VerificationRequired, rp.creation.Response.AuthenticatorSelection.UserVerification)
	assert.Equal(t, protocol.ResidentKeyRequirementRequired, rp.creation.Response.AuthenticatorSelection.ResidentKey)
	assert.Equal(t, result.User.Handle, rp.registrationUser.WebAuthnID())
	assert.Empty(t, rp.registrationUser.WebAuthnCredentials())
	assert.Empty(t, result.Creation.Response.CredentialExcludeList)
}

func TestBeginRegistrationReusesPasskeyUserAndCredentials(t *testing.T) {
	store := newFakeStore()
	user := testUser()
	store.putUser(user)
	store.putCredential(Credential{
		RPID:         testRPID,
		PrincipalID:  testPrincipalID,
		UserHandle:   user.Handle,
		CredentialID: []byte("credential-1"),
		WebAuthn: webauthn.Credential{
			ID:        []byte("credential-1"),
			PublicKey: []byte("public-key"),
		},
	})
	rp := newFakeRelyingParty()
	service := newTestService(t, store, rp)

	result, err := service.BeginRegistration(context.Background(), BeginRegistrationRequest{
		PrincipalID: testPrincipalID,
		Name:        "ignored@example.test",
		DisplayName: "Ignored",
	})

	require.NoError(t, err)
	assert.Empty(t, store.createdRegistrations)
	assert.Equal(t, user, result.User)
	credentials := rp.registrationUser.WebAuthnCredentials()
	require.Len(t, credentials, 1)
	assert.Equal(t, []byte("credential-1"), credentials[0].ID)
	assert.Equal(t, []byte("public-key"), credentials[0].PublicKey)
	exclusions := result.Creation.Response.CredentialExcludeList
	require.Len(t, exclusions, 1)
	assert.Equal(t, protocol.PublicKeyCredentialType, exclusions[0].Type)
	assert.Equal(t, []byte("credential-1"), []byte(exclusions[0].CredentialID))
}

func TestFinishRegistrationStoresCredentialAndReturnsIdentity(t *testing.T) {
	store := newFakeStore()
	user := testUser()
	store.putUser(user)
	rp := newFakeRelyingParty()
	rp.createdCredential = &webauthn.Credential{
		ID:        []byte("credential-1"),
		PublicKey: []byte("public-key"),
		Authenticator: webauthn.Authenticator{
			SignCount: 2,
		},
	}
	service := newTestService(t, store, rp)
	response := []byte(`{"id":"credential-1"}`)
	identity := identityForCredential(testRPID, user.Handle, rp.createdCredential.ID)
	service.parseCreationResponse = func(data []byte) (*protocol.ParsedCredentialCreationData, error) {
		assert.Equal(t, response, data)
		return &protocol.ParsedCredentialCreationData{}, nil
	}

	result, err := service.FinishRegistration(context.Background(), FinishRegistrationRequest{
		PrincipalID: testPrincipalID,
		User:        user,
		SessionData: webauthn.SessionData{Challenge: "registration-challenge"},
		Response:    response,
	})

	require.NoError(t, err)
	assert.Equal(t, []string{"createRegistration"}, store.calls)
	require.Len(t, store.createdRegistrations, 1)
	createdRegistration := store.createdRegistrations[0]
	assert.Equal(t, user, createdRegistration.User)
	assert.Equal(t, identity, createdRegistration.Identity)
	createdCredential := createdRegistration.Credential
	assert.Equal(t, testRPID, createdCredential.RPID)
	assert.Equal(t, testPrincipalID, createdCredential.PrincipalID)
	assert.Equal(t, user.Handle, createdCredential.UserHandle)
	assert.Equal(t, []byte("credential-1"), createdCredential.CredentialID)
	assert.Equal(t, []byte("public-key"), createdCredential.WebAuthn.PublicKey)
	assert.Equal(t, uint32(2), createdCredential.WebAuthn.Authenticator.SignCount)
	assert.Equal(t, createdCredential, result.Credential)
	assert.Equal(t, identity, result.Identity)
	assert.Equal(t, authkit.ExternalIdentity{
		Provider:    identity.Provider,
		Subject:     identity.Subject,
		PrincipalID: testPrincipalID,
	}, result.Link)
	assert.Equal(t, user.Handle, rp.createCredentialUser.WebAuthnID())
	assert.Equal(t, webauthn.SessionData{
		Challenge:        "registration-challenge",
		UserVerification: protocol.VerificationRequired,
	}, rp.createCredentialSession)
}

func TestFinishRegistrationRejectsMismatchedRegistrationResult(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(RegistrationResult) RegistrationResult
	}{
		{
			name: "user RP ID",
			mutate: func(result RegistrationResult) RegistrationResult {
				result.User.RPID = "other.example.test"
				return result
			},
		},
		{
			name: "user principal",
			mutate: func(result RegistrationResult) RegistrationResult {
				result.User.PrincipalID = "other-principal"
				return result
			},
		},
		{
			name: "user handle",
			mutate: func(result RegistrationResult) RegistrationResult {
				result.User.Handle = []byte("other-handle")
				return result
			},
		},
		{
			name: "credential RP ID",
			mutate: func(result RegistrationResult) RegistrationResult {
				result.Credential.RPID = "other.example.test"
				return result
			},
		},
		{
			name: "credential principal",
			mutate: func(result RegistrationResult) RegistrationResult {
				result.Credential.PrincipalID = "other-principal"
				return result
			},
		},
		{
			name: "credential user handle",
			mutate: func(result RegistrationResult) RegistrationResult {
				result.Credential.UserHandle = []byte("other-handle")
				return result
			},
		},
		{
			name: "credential ID",
			mutate: func(result RegistrationResult) RegistrationResult {
				result.Credential.CredentialID = []byte("other-credential")
				return result
			},
		},
		{
			name: "credential WebAuthn ID",
			mutate: func(result RegistrationResult) RegistrationResult {
				result.Credential.WebAuthn.ID = []byte("other-credential")
				return result
			},
		},
		{
			name: "link provider",
			mutate: func(result RegistrationResult) RegistrationResult {
				result.Link.Provider = "passkey:other.example.test"
				return result
			},
		},
		{
			name: "link subject",
			mutate: func(result RegistrationResult) RegistrationResult {
				result.Link.Subject = "other-subject"
				return result
			},
		},
		{
			name: "link principal",
			mutate: func(result RegistrationResult) RegistrationResult {
				result.Link.PrincipalID = "other-principal"
				return result
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := newFakeStore()
			user := testUser()
			store.putUser(user)
			store.createRegistrationResult = tt.mutate
			rp := newFakeRelyingParty()
			rp.createdCredential = &webauthn.Credential{
				ID:        []byte("credential-1"),
				PublicKey: []byte("public-key"),
			}
			service := newTestService(t, store, rp)
			service.parseCreationResponse = func([]byte) (*protocol.ParsedCredentialCreationData, error) {
				return &protocol.ParsedCredentialCreationData{}, nil
			}

			result, err := service.FinishRegistration(context.Background(), FinishRegistrationRequest{
				PrincipalID: testPrincipalID,
				User:        user,
				SessionData: webauthn.SessionData{Challenge: "registration-challenge"},
				Response:    []byte(`{"id":"credential-1"}`),
			})

			require.ErrorIs(t, err, authkit.ErrInternal)
			assert.Empty(t, result)
		})
	}
}

func TestFinishRegistrationOverridesDowngradedUserVerification(t *testing.T) {
	store := newFakeStore()
	user := testUser()
	store.putUser(user)
	rp := newFakeRelyingParty()
	rp.createdCredential = &webauthn.Credential{ID: []byte("credential-1")}
	service := newTestService(t, store, rp)
	service.parseCreationResponse = func([]byte) (*protocol.ParsedCredentialCreationData, error) {
		return &protocol.ParsedCredentialCreationData{}, nil
	}

	result, err := service.FinishRegistration(context.Background(), FinishRegistrationRequest{
		PrincipalID: testPrincipalID,
		User:        user,
		SessionData: webauthn.SessionData{
			Challenge:        "registration-challenge",
			UserVerification: protocol.VerificationDiscouraged,
		},
		Response: []byte(`{"id":"credential-1"}`),
	})

	require.NoError(t, err)
	assert.NotEmpty(t, result)
	assert.Equal(t, protocol.VerificationRequired, rp.createCredentialSession.UserVerification)
}

func TestFinishRegistrationReturnsDuplicateCredential(t *testing.T) {
	store := newFakeStore()
	store.putUser(testUser())
	store.createRegistrationErr = ErrCredentialExists
	rp := newFakeRelyingParty()
	rp.createdCredential = &webauthn.Credential{ID: []byte("credential-1")}
	service := newTestService(t, store, rp)
	service.parseCreationResponse = func([]byte) (*protocol.ParsedCredentialCreationData, error) {
		return &protocol.ParsedCredentialCreationData{}, nil
	}

	result, err := service.FinishRegistration(context.Background(), FinishRegistrationRequest{
		PrincipalID: testPrincipalID,
		User:        testUser(),
		SessionData: webauthn.SessionData{Challenge: "registration-challenge"},
		Response:    []byte(`{"id":"credential-1"}`),
	})

	require.ErrorIs(t, err, ErrCredentialExists)
	require.NotErrorIs(t, err, authkit.ErrInternal)
	assert.Empty(t, result)
}

func TestFinishRegistrationReturnsDuplicateUser(t *testing.T) {
	store := newFakeStore()
	store.createRegistrationErr = ErrUserExists
	user := testUser()
	rp := newFakeRelyingParty()
	rp.createdCredential = &webauthn.Credential{ID: []byte("credential-1")}
	service := newTestService(t, store, rp)
	service.parseCreationResponse = func([]byte) (*protocol.ParsedCredentialCreationData, error) {
		return &protocol.ParsedCredentialCreationData{}, nil
	}

	result, err := service.FinishRegistration(context.Background(), FinishRegistrationRequest{
		PrincipalID: testPrincipalID,
		User:        user,
		SessionData: webauthn.SessionData{Challenge: "registration-challenge"},
		Response:    []byte(`{"id":"credential-1"}`),
	})

	require.ErrorIs(t, err, ErrUserExists)
	require.NotErrorIs(t, err, authkit.ErrInternal)
	assert.Empty(t, result)
}

func TestFinishRegistrationWrapsStoreFailures(t *testing.T) {
	storeErr := errors.New("store failed")
	store := newFakeStore()
	store.putUser(testUser())
	store.createRegistrationErr = storeErr
	rp := newFakeRelyingParty()
	rp.createdCredential = &webauthn.Credential{ID: []byte("credential-1")}
	service := newTestService(t, store, rp)
	service.parseCreationResponse = func([]byte) (*protocol.ParsedCredentialCreationData, error) {
		return &protocol.ParsedCredentialCreationData{}, nil
	}

	result, err := service.FinishRegistration(context.Background(), FinishRegistrationRequest{
		PrincipalID: testPrincipalID,
		User:        testUser(),
		SessionData: webauthn.SessionData{Challenge: "registration-challenge"},
		Response:    []byte(`{"id":"credential-1"}`),
	})

	require.ErrorIs(t, err, authkit.ErrInternal)
	require.ErrorIs(t, err, storeErr)
	assert.Empty(t, store.createdRegistrations)
	assert.Empty(t, result)
}

func TestFinishRegistrationRejectsMalformedResponses(t *testing.T) {
	store := newFakeStore()
	user := testUser()
	store.putUser(user)
	service := newTestService(t, store, newFakeRelyingParty())

	result, err := service.FinishRegistration(context.Background(), FinishRegistrationRequest{
		PrincipalID: testPrincipalID,
		User:        user,
		SessionData: webauthn.SessionData{Challenge: "registration-challenge"},
		Response:    []byte(`not-json`),
	})

	require.ErrorIs(t, err, authkit.ErrUnauthenticated)
	assert.Empty(t, result)
}

func TestFinishRegistrationRequiresSessionUser(t *testing.T) {
	service := newTestService(t, newFakeStore(), newFakeRelyingParty())

	result, err := service.FinishRegistration(context.Background(), FinishRegistrationRequest{
		PrincipalID: testPrincipalID,
		SessionData: webauthn.SessionData{Challenge: "registration-challenge"},
		Response:    []byte(`{"id":"credential-1"}`),
	})

	require.ErrorIs(t, err, authkit.ErrUnauthenticated)
	assert.Empty(t, result)
}
