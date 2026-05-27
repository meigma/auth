package session_test

import (
	"context"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit/proof/passkey"
	"github.com/meigma/authkit/proof/passkey/session"
)

func TestMemoryStoreRegistrationRoundTrip(t *testing.T) {
	store := session.NewMemoryStore(session.WithClock(fixedTime))
	registration := testRegistration(fixedTime().Add(time.Minute))

	id, err := store.PutRegistration(context.Background(), registration)
	require.NoError(t, err)
	assert.NotEmpty(t, id)

	got, err := store.TakeRegistration(context.Background(), id)
	require.NoError(t, err)

	assert.Equal(t, registration, got)
}

func TestMemoryStoreLoginRoundTrip(t *testing.T) {
	store := session.NewMemoryStore(session.WithClock(fixedTime))
	login := testLogin(fixedTime().Add(time.Minute))

	id, err := store.PutLogin(context.Background(), login)
	require.NoError(t, err)
	assert.NotEmpty(t, id)

	got, err := store.TakeLogin(context.Background(), id)
	require.NoError(t, err)

	assert.Equal(t, login, got)
}

func TestMemoryStoreDeletesSessionsOnTake(t *testing.T) {
	store := session.NewMemoryStore(session.WithClock(fixedTime))
	id, err := store.PutLogin(context.Background(), testLogin(fixedTime().Add(time.Minute)))
	require.NoError(t, err)

	_, err = store.TakeLogin(context.Background(), id)
	require.NoError(t, err)
	_, err = store.TakeLogin(context.Background(), id)
	require.ErrorIs(t, err, session.ErrNotFound)
}

func TestMemoryStoreDeletesExpiredSessionsOnTake(t *testing.T) {
	store := session.NewMemoryStore(session.WithClock(fixedTime))
	id, err := store.PutLogin(context.Background(), testLogin(fixedTime().Add(-time.Minute)))
	require.NoError(t, err)

	_, err = store.TakeLogin(context.Background(), id)
	require.ErrorIs(t, err, session.ErrExpired)
	_, err = store.TakeLogin(context.Background(), id)
	require.ErrorIs(t, err, session.ErrNotFound)
}

func TestMemoryStoreRejectsSessionsWithoutExpiration(t *testing.T) {
	store := session.NewMemoryStore(session.WithClock(fixedTime))

	_, err := store.PutRegistration(context.Background(), testRegistration(time.Time{}))
	require.ErrorIs(t, err, session.ErrExpired)

	_, err = store.PutLogin(context.Background(), testLogin(time.Time{}))
	require.ErrorIs(t, err, session.ErrExpired)
}

func TestMemoryStorePrunesExpiredSessionsOnPut(t *testing.T) {
	now := fixedTime()
	store := session.NewMemoryStore(session.WithClock(func() time.Time {
		return now
	}))
	expiredID, err := store.PutLogin(context.Background(), testLogin(now.Add(time.Minute)))
	require.NoError(t, err)

	now = now.Add(2 * time.Minute)
	activeID, err := store.PutLogin(context.Background(), testLogin(now.Add(time.Minute)))
	require.NoError(t, err)

	_, err = store.TakeLogin(context.Background(), expiredID)
	require.ErrorIs(t, err, session.ErrNotFound)
	_, err = store.TakeLogin(context.Background(), activeID)
	require.NoError(t, err)
}

func TestMemoryStoreDeletesWrongFlowSessionsOnTake(t *testing.T) {
	store := session.NewMemoryStore(session.WithClock(fixedTime))
	id, err := store.PutRegistration(
		context.Background(),
		testRegistration(fixedTime().Add(time.Minute)),
	)
	require.NoError(t, err)

	_, err = store.TakeLogin(context.Background(), id)
	require.ErrorIs(t, err, session.ErrNotFound)
	_, err = store.TakeRegistration(context.Background(), id)
	require.ErrorIs(t, err, session.ErrNotFound)
}

func TestMemoryStoreClonesInputBeforeStoring(t *testing.T) {
	store := session.NewMemoryStore(session.WithClock(fixedTime))
	registration := testRegistration(fixedTime().Add(time.Minute))

	id, err := store.PutRegistration(context.Background(), registration)
	require.NoError(t, err)
	registration.User.Handle[0] = 'X'
	registration.SessionData.UserID[0] = 'X'
	registration.SessionData.AllowedCredentialIDs[0][0] = 'X'
	registration.SessionData.Extensions["bytes"].([]byte)[0] = 'X'
	registration.SessionData.Extensions["nested"].(map[string]any)["bytes"].([]byte)[0] = 'X'

	got, err := store.TakeRegistration(context.Background(), id)
	require.NoError(t, err)

	assert.Equal(t, []byte("handle"), got.User.Handle)
	assert.Equal(t, []byte("user-id"), got.SessionData.UserID)
	assert.Equal(t, [][]byte{[]byte("credential-id")}, got.SessionData.AllowedCredentialIDs)
	assert.Equal(t, []byte("extension"), got.SessionData.Extensions["bytes"])
	assert.Equal(t, []byte("nested"), got.SessionData.Extensions["nested"].(map[string]any)["bytes"])
}

func TestSessionHelpersCloneBeginResults(t *testing.T) {
	registrationBegin := passkey.BeginRegistrationResult{
		User:        testRegistration(fixedTime().Add(time.Minute)).User,
		SessionData: testSessionData(fixedTime().Add(time.Minute)),
	}
	loginBegin := passkey.BeginLoginResult{
		SessionData: testSessionData(fixedTime().Add(time.Minute)),
	}

	registration := session.RegistrationFromBegin(registrationBegin)
	login := session.LoginFromBegin(loginBegin)
	registrationBegin.User.Handle[0] = 'X'
	registrationBegin.SessionData.UserID[0] = 'X'
	loginBegin.SessionData.AllowedCredentialIDs[0][0] = 'X'

	assert.Equal(t, []byte("handle"), registration.User.Handle)
	assert.Equal(t, []byte("user-id"), registration.SessionData.UserID)
	assert.Equal(t, [][]byte{[]byte("credential-id")}, login.SessionData.AllowedCredentialIDs)
}

func TestMemoryStoreHonorsCanceledContext(t *testing.T) {
	store := session.NewMemoryStore(session.WithClock(fixedTime))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := store.PutLogin(ctx, testLogin(fixedTime().Add(time.Minute)))
	require.ErrorIs(t, err, context.Canceled)
	_, err = store.TakeLogin(ctx, "session-id")
	require.ErrorIs(t, err, context.Canceled)
}

func testRegistration(expires time.Time) session.Registration {
	return session.Registration{
		User: passkey.User{
			RPID:        "localhost",
			PrincipalID: "principal-1",
			Handle:      []byte("handle"),
			Name:        "ada@example.test",
			DisplayName: "Ada Lovelace",
		},
		SessionData: testSessionData(expires),
	}
}

func testLogin(expires time.Time) session.Login {
	return session.Login{
		SessionData: testSessionData(expires),
	}
}

func testSessionData(expires time.Time) webauthn.SessionData {
	return webauthn.SessionData{
		Challenge:            "challenge",
		RelyingPartyID:       "localhost",
		UserID:               []byte("user-id"),
		AllowedCredentialIDs: [][]byte{[]byte("credential-id")},
		Expires:              expires,
		UserVerification:     protocol.VerificationRequired,
		Extensions: protocol.AuthenticationExtensions{
			"bytes": []byte("extension"),
			"nested": map[string]any{
				"bytes": []byte("nested"),
			},
		},
	}
}

func fixedTime() time.Time {
	return time.Date(2026, time.May, 21, 14, 0, 0, 0, time.UTC)
}
