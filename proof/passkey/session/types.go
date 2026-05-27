package session

import (
	"context"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/meigma/authkit/proof/passkey"
)

// Registration contains the server-side state needed to finish passkey registration.
type Registration struct {
	// User is the exact passkey user returned by passkey.BeginRegistration.
	User passkey.User

	// SessionData is the exact WebAuthn session data returned by passkey.BeginRegistration.
	SessionData webauthn.SessionData
}

// Login contains the server-side state needed to finish passkey login.
type Login struct {
	// SessionData is the exact WebAuthn session data returned by passkey.BeginLogin.
	SessionData webauthn.SessionData
}

// Store stores passkey registration and login sessions between begin and finish calls.
type Store interface {
	// PutRegistration stores registration and returns an opaque session ID for the caller.
	// Implementations should reject sessions without SessionData.Expires.
	PutRegistration(ctx context.Context, registration Registration) (string, error)

	// TakeRegistration returns and removes the registration session identified by id.
	TakeRegistration(ctx context.Context, id string) (Registration, error)

	// PutLogin stores login and returns an opaque session ID for the caller.
	// Implementations should reject sessions without SessionData.Expires.
	PutLogin(ctx context.Context, login Login) (string, error)

	// TakeLogin returns and removes the login session identified by id.
	TakeLogin(ctx context.Context, id string) (Login, error)
}

// RegistrationFromBegin extracts reusable session state from result.
func RegistrationFromBegin(result passkey.BeginRegistrationResult) Registration {
	return Registration{
		User:        cloneUser(result.User),
		SessionData: cloneSessionData(result.SessionData),
	}
}

// LoginFromBegin extracts reusable session state from result.
func LoginFromBegin(result passkey.BeginLoginResult) Login {
	return Login{
		SessionData: cloneSessionData(result.SessionData),
	}
}
