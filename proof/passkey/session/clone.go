package session

import (
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/meigma/authkit/proof/passkey"
)

func cloneRegistration(registration Registration) Registration {
	return Registration{
		User:        cloneUser(registration.User),
		SessionData: cloneSessionData(registration.SessionData),
	}
}

func cloneLogin(login Login) Login {
	return Login{
		SessionData: cloneSessionData(login.SessionData),
	}
}

func cloneUser(user passkey.User) passkey.User {
	return passkey.User{
		RPID:        user.RPID,
		PrincipalID: user.PrincipalID,
		Handle:      cloneBytes(user.Handle),
		Name:        user.Name,
		DisplayName: user.DisplayName,
	}
}

func cloneSessionData(data webauthn.SessionData) webauthn.SessionData {
	clone := data
	clone.UserID = cloneBytes(data.UserID)
	clone.AllowedCredentialIDs = cloneByteSlices(data.AllowedCredentialIDs)
	clone.CredParams = cloneCredentialParameters(data.CredParams)
	clone.Extensions = cloneAuthenticationExtensions(data.Extensions)

	return clone
}

func cloneCredentialParameters(params []protocol.CredentialParameter) []protocol.CredentialParameter {
	if len(params) == 0 {
		return nil
	}

	clone := make([]protocol.CredentialParameter, len(params))
	copy(clone, params)

	return clone
}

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

func cloneBytes(value []byte) []byte {
	if len(value) == 0 {
		return nil
	}

	clone := make([]byte, len(value))
	copy(clone, value)

	return clone
}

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
