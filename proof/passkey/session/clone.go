package session

import (
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/meigma/authkit/proof/passkey"
)

// Defensive copies in this file protect ceremony session state on the way into
// the store and on the way out. The upstream webauthn.SessionData carries
// several mutable byte slices, credential parameter lists, and extension maps
// that a caller could otherwise mutate post-Put, silently corrupting the
// session a Take would later return.

// cloneRegistration returns a deep copy of registration so caller mutations
// after Put cannot corrupt the stored session.
func cloneRegistration(registration Registration) Registration {
	return Registration{
		User:        cloneUser(registration.User),
		SessionData: cloneSessionData(registration.SessionData),
	}
}

// cloneLogin returns a deep copy of login covering the mutable session data.
func cloneLogin(login Login) Login {
	return Login{
		SessionData: cloneSessionData(login.SessionData),
	}
}

// cloneUser returns a deep copy of user, including the Handle byte slice.
func cloneUser(user passkey.User) passkey.User {
	return passkey.User{
		RPID:        user.RPID,
		PrincipalID: user.PrincipalID,
		Handle:      cloneBytes(user.Handle),
		Name:        user.Name,
		DisplayName: user.DisplayName,
	}
}

// cloneSessionData returns a deep copy of the upstream webauthn.SessionData
// covering the UserID, AllowedCredentialIDs, CredParams, and Extensions
// fields. Missing any would leave a shared backing array reachable through
// both the stored record and the value handed back to callers.
func cloneSessionData(data webauthn.SessionData) webauthn.SessionData {
	clone := data
	clone.UserID = cloneBytes(data.UserID)
	clone.AllowedCredentialIDs = cloneByteSlices(data.AllowedCredentialIDs)
	clone.CredParams = cloneCredentialParameters(data.CredParams)
	clone.Extensions = cloneAuthenticationExtensions(data.Extensions)

	return clone
}

// cloneCredentialParameters returns a defensive copy of the credential
// parameter slice. CredentialParameter is a value type, so a shallow copy of
// the slice is enough.
func cloneCredentialParameters(params []protocol.CredentialParameter) []protocol.CredentialParameter {
	if len(params) == 0 {
		return nil
	}

	clone := make([]protocol.CredentialParameter, len(params))
	copy(clone, params)

	return clone
}

// cloneAuthenticationExtensions returns a deep copy of the authentication
// extensions map. Values can carry nested maps, byte slices, and slice-of-any
// payloads — each variant is handled by cloneExtensionValue below.
func cloneAuthenticationExtensions(
	extensions protocol.AuthenticationExtensions,
) protocol.AuthenticationExtensions {
	if len(extensions) == 0 {
		return nil
	}

	clone := make(protocol.AuthenticationExtensions, len(extensions))
	for name, value := range extensions {
		clone[name] = cloneExtensionValue(value)
	}

	return clone
}

// cloneExtensionValue returns a deep copy of value covering the JSON-decoded
// shapes WebAuthn extension payloads can carry. Other scalars are returned
// as-is because they have no mutable backing array.
func cloneExtensionValue(value any) any {
	switch typed := value.(type) {
	case []byte:
		return cloneBytes(typed)
	case [][]byte:
		return cloneByteSlices(typed)
	case []any:
		clone := make([]any, len(typed))
		for i, item := range typed {
			clone[i] = cloneExtensionValue(item)
		}

		return clone
	case map[string]any:
		clone := make(map[string]any, len(typed))
		for key, item := range typed {
			clone[key] = cloneExtensionValue(item)
		}

		return clone
	case protocol.AuthenticationExtensions:
		return cloneAuthenticationExtensions(typed)
	default:
		return value
	}
}

// cloneBytes returns a defensive copy of value, returning nil for empty input.
func cloneBytes(value []byte) []byte {
	if len(value) == 0 {
		return nil
	}

	clone := make([]byte, len(value))
	copy(clone, value)

	return clone
}

// cloneByteSlices returns a deep copy of values, returning nil for empty input.
func cloneByteSlices(values [][]byte) [][]byte {
	if len(values) == 0 {
		return nil
	}

	clone := make([][]byte, len(values))
	for i, value := range values {
		clone[i] = cloneBytes(value)
	}

	return clone
}
