package passkey

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
)

func TestBeginLoginReturnsDiscoverableAssertion(t *testing.T) {
	rp := newFakeRelyingParty()
	service := newTestService(t, newFakeStore(), rp)

	result, err := service.BeginLogin(context.Background(), BeginLoginRequest{})

	require.NoError(t, err)
	assert.Same(t, rp.assertion, result.Assertion)
	assert.Equal(t, *rp.loginSession, result.SessionData)
	assert.Equal(t, protocol.VerificationRequired, result.SessionData.UserVerification)
	assert.Equal(t, protocol.VerificationRequired, result.Assertion.Response.UserVerification)
}

func TestFinishLoginUpdatesCredentialAndReturnsIdentity(t *testing.T) {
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
	store.putLink(identityForCredential(testRPID, user.Handle, []byte("credential-1")), testPrincipalID)
	rp := newFakeRelyingParty()
	rp.validateUserHandle = user.Handle
	rp.validatedCredential = &webauthn.Credential{
		ID:        []byte("credential-1"),
		PublicKey: []byte("public-key"),
		Authenticator: webauthn.Authenticator{
			SignCount: 7,
		},
	}
	service := newTestService(t, store, rp)
	response := []byte(`{"id":"credential-1"}`)
	service.parseAssertionResponse = func(data []byte) (*protocol.ParsedCredentialAssertionData, error) {
		assert.Equal(t, response, data)
		return &protocol.ParsedCredentialAssertionData{}, nil
	}

	result, err := service.FinishLogin(context.Background(), FinishLoginRequest{
		SessionData: webauthn.SessionData{Challenge: "login-challenge"},
		Response:    response,
	})

	require.NoError(t, err)
	require.NotNil(t, store.updatedCredential)
	assert.Equal(t, []byte("credential-1"), store.updatedCredential.CredentialID)
	assert.Equal(t, uint32(7), store.updatedCredential.WebAuthn.Authenticator.SignCount)
	assert.Equal(t, *store.updatedCredential, result.Credential)
	assert.Equal(t, user, result.User)
	assert.Equal(t, authkit.Identity{
		Provider:     "passkey:" + testRPID,
		Subject:      base64.RawURLEncoding.EncodeToString(user.Handle),
		CredentialID: base64.RawURLEncoding.EncodeToString([]byte("credential-1")),
	}, result.Identity)
	require.NotNil(t, rp.validatedHandlerUser)
	assert.Equal(t, user.Handle, rp.validatedHandlerUser.WebAuthnID())
	assert.Equal(t, webauthn.SessionData{
		Challenge:        "login-challenge",
		UserVerification: protocol.VerificationRequired,
	}, rp.validateSession)
}

func TestFinishLoginOverridesDowngradedUserVerification(t *testing.T) {
	store := newFakeStore()
	user := testUser()
	store.putUser(user)
	store.putCredential(testCredential(user))
	store.putLink(identityForCredential(testRPID, user.Handle, []byte("credential-1")), testPrincipalID)
	rp := newFakeRelyingParty()
	rp.validateUserHandle = user.Handle
	rp.validatedCredential = &webauthn.Credential{ID: []byte("credential-1")}
	service := newTestService(t, store, rp)
	service.parseAssertionResponse = func([]byte) (*protocol.ParsedCredentialAssertionData, error) {
		return &protocol.ParsedCredentialAssertionData{}, nil
	}

	result, err := service.FinishLogin(context.Background(), FinishLoginRequest{
		SessionData: webauthn.SessionData{
			Challenge:        "login-challenge",
			UserVerification: protocol.VerificationDiscouraged,
		},
		Response: []byte(`{"id":"credential-1"}`),
	})

	require.NoError(t, err)
	assert.NotEmpty(t, result)
	assert.Equal(t, protocol.VerificationRequired, rp.validateSession.UserVerification)
}

func TestFinishLoginWrapsCredentialUpdateFailures(t *testing.T) {
	updateErr := errors.New("update failed")
	store := newFakeStore()
	user := testUser()
	store.putUser(user)
	store.putCredential(testCredential(user))
	store.putLink(identityForCredential(testRPID, user.Handle, []byte("credential-1")), testPrincipalID)
	store.updateCredentialErr = updateErr
	rp := newFakeRelyingParty()
	rp.validateUserHandle = user.Handle
	rp.validatedCredential = &webauthn.Credential{ID: []byte("credential-1")}
	service := newTestService(t, store, rp)
	service.parseAssertionResponse = func([]byte) (*protocol.ParsedCredentialAssertionData, error) {
		return &protocol.ParsedCredentialAssertionData{}, nil
	}

	result, err := service.FinishLogin(context.Background(), FinishLoginRequest{
		SessionData: webauthn.SessionData{Challenge: "login-challenge"},
		Response:    []byte(`{"id":"credential-1"}`),
	})

	require.ErrorIs(t, err, authkit.ErrInternal)
	require.ErrorIs(t, err, updateErr)
	assert.Empty(t, result)
}

func TestFinishLoginRejectsCloneWarning(t *testing.T) {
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
	rp.validateUserHandle = user.Handle
	rp.validatedCredential = &webauthn.Credential{
		ID: []byte("credential-1"),
		Authenticator: webauthn.Authenticator{
			CloneWarning: true,
		},
	}
	service := newTestService(t, store, rp)
	service.parseAssertionResponse = func([]byte) (*protocol.ParsedCredentialAssertionData, error) {
		return &protocol.ParsedCredentialAssertionData{}, nil
	}

	result, err := service.FinishLogin(context.Background(), FinishLoginRequest{
		SessionData: webauthn.SessionData{Challenge: "login-challenge"},
		Response:    []byte(`{"id":"credential-1"}`),
	})

	require.ErrorIs(t, err, authkit.ErrUnauthenticated)
	require.ErrorIs(t, err, ErrCloneWarning)
	require.NotNil(t, store.updatedCredential)
	assert.True(t, store.updatedCredential.WebAuthn.Authenticator.CloneWarning)
	assert.Empty(t, result)
}

func TestFinishLoginReturnsInternalWhenCloneWarningUpdateFails(t *testing.T) {
	updateErr := errors.New("update failed")
	store := newFakeStore()
	user := testUser()
	store.putUser(user)
	store.putCredential(testCredential(user))
	store.updateCredentialErr = updateErr
	rp := newFakeRelyingParty()
	rp.validateUserHandle = user.Handle
	rp.validatedCredential = &webauthn.Credential{
		ID: []byte("credential-1"),
		Authenticator: webauthn.Authenticator{
			CloneWarning: true,
		},
	}
	service := newTestService(t, store, rp)
	service.parseAssertionResponse = func([]byte) (*protocol.ParsedCredentialAssertionData, error) {
		return &protocol.ParsedCredentialAssertionData{}, nil
	}

	result, err := service.FinishLogin(context.Background(), FinishLoginRequest{
		SessionData: webauthn.SessionData{Challenge: "login-challenge"},
		Response:    []byte(`{"id":"credential-1"}`),
	})

	require.ErrorIs(t, err, authkit.ErrInternal)
	require.ErrorIs(t, err, updateErr)
	require.NotErrorIs(t, err, ErrCloneWarning)
	assert.Empty(t, result)
}

func TestFinishLoginRejectsMismatchedStoredCredential(t *testing.T) {
	store := newFakeStore()
	user := testUser()
	store.putUser(user)
	store.putCredential(Credential{
		RPID:         testRPID,
		PrincipalID:  "principal_other",
		UserHandle:   user.Handle,
		CredentialID: []byte("credential-1"),
		WebAuthn: webauthn.Credential{
			ID:        []byte("credential-1"),
			PublicKey: []byte("public-key"),
		},
	})
	rp := newFakeRelyingParty()
	rp.validateUserHandle = user.Handle
	rp.validatedCredential = &webauthn.Credential{ID: []byte("credential-1")}
	service := newTestService(t, store, rp)
	service.parseAssertionResponse = func([]byte) (*protocol.ParsedCredentialAssertionData, error) {
		return &protocol.ParsedCredentialAssertionData{}, nil
	}

	result, err := service.FinishLogin(context.Background(), FinishLoginRequest{
		SessionData: webauthn.SessionData{Challenge: "login-challenge"},
		Response:    []byte(`{"id":"credential-1"}`),
	})

	require.ErrorIs(t, err, authkit.ErrInternal)
	assert.Nil(t, rp.validatedHandlerUser)
	assert.Nil(t, store.updatedCredential)
	assert.Empty(t, result)
}

func TestFinishLoginRejectsValidatedCredentialNotLoadedFromStore(t *testing.T) {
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
	rp.validateUserHandle = user.Handle
	rp.validatedCredential = &webauthn.Credential{ID: []byte("credential-2")}
	service := newTestService(t, store, rp)
	service.parseAssertionResponse = func([]byte) (*protocol.ParsedCredentialAssertionData, error) {
		return &protocol.ParsedCredentialAssertionData{}, nil
	}

	result, err := service.FinishLogin(context.Background(), FinishLoginRequest{
		SessionData: webauthn.SessionData{Challenge: "login-challenge"},
		Response:    []byte(`{"id":"credential-2"}`),
	})

	require.ErrorIs(t, err, authkit.ErrInternal)
	require.NotErrorIs(t, err, authkit.ErrUnresolvedIdentity)
	assert.Nil(t, store.updatedCredential)
	assert.Empty(t, result)
}

func TestFinishLoginReturnsUnresolvedIdentityForUnlinkedCredential(t *testing.T) {
	store := newFakeStore()
	user := testUser()
	store.putUser(user)
	store.putCredential(testCredential(user))
	rp := newFakeRelyingParty()
	rp.validateUserHandle = user.Handle
	rp.validatedCredential = &webauthn.Credential{ID: []byte("credential-1")}
	service := newTestService(t, store, rp)
	service.parseAssertionResponse = func([]byte) (*protocol.ParsedCredentialAssertionData, error) {
		return &protocol.ParsedCredentialAssertionData{}, nil
	}

	result, err := service.FinishLogin(context.Background(), FinishLoginRequest{
		SessionData: webauthn.SessionData{Challenge: "login-challenge"},
		Response:    []byte(`{"id":"credential-1"}`),
	})

	require.ErrorIs(t, err, authkit.ErrUnresolvedIdentity)
	require.NotErrorIs(t, err, authkit.ErrUnauthenticated)
	assert.Empty(t, result)
}

func TestFinishLoginRejectsDivergedIdentityLink(t *testing.T) {
	store := newFakeStore()
	user := testUser()
	store.putUser(user)
	store.putCredential(testCredential(user))
	store.putLink(identityForCredential(testRPID, user.Handle, []byte("credential-1")), "principal_other")
	rp := newFakeRelyingParty()
	rp.validateUserHandle = user.Handle
	rp.validatedCredential = &webauthn.Credential{ID: []byte("credential-1")}
	service := newTestService(t, store, rp)
	service.parseAssertionResponse = func([]byte) (*protocol.ParsedCredentialAssertionData, error) {
		return &protocol.ParsedCredentialAssertionData{}, nil
	}

	result, err := service.FinishLogin(context.Background(), FinishLoginRequest{
		SessionData: webauthn.SessionData{Challenge: "login-challenge"},
		Response:    []byte(`{"id":"credential-1"}`),
	})

	require.ErrorIs(t, err, authkit.ErrInternal)
	assert.Nil(t, store.updatedCredential)
	assert.Empty(t, result)
}

func TestFinishLoginWrapsDiscoverableLookupFailures(t *testing.T) {
	lookupErr := errors.New("lookup failed")
	store := newFakeStore()
	store.findUserByHandleErr = lookupErr
	rp := newFakeRelyingParty()
	rp.validateUserHandle = []byte("user-handle")
	service := newTestService(t, store, rp)
	service.parseAssertionResponse = func([]byte) (*protocol.ParsedCredentialAssertionData, error) {
		return &protocol.ParsedCredentialAssertionData{}, nil
	}

	result, err := service.FinishLogin(context.Background(), FinishLoginRequest{
		SessionData: webauthn.SessionData{Challenge: "login-challenge"},
		Response:    []byte(`{"id":"credential-1"}`),
	})

	require.ErrorIs(t, err, authkit.ErrInternal)
	require.ErrorIs(t, err, lookupErr)
	assert.Empty(t, result)
}
