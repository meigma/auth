package session_test

import (
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"

	"github.com/meigma/authkit/internal/passkey/sessiontest"
	"github.com/meigma/authkit/proof/passkey"
	"github.com/meigma/authkit/proof/passkey/session"
)

func TestMemoryStoreBehavior(t *testing.T) {
	sessiontest.Run(t, func(t *testing.T) session.Store {
		t.Helper()

		return session.NewMemoryStore()
	})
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
