package passkey

import (
	"maps"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/meigma/authkit"
)

// Defensive copies in this file protect ceremony state and credential records
// from in-place mutation after they cross the package boundary. The
	// upstream webauthn.Credential carries several mutable byte slices and maps
// that callers could otherwise overwrite — corrupting stored credentials,
// invalidating clone-warning detection, or skewing the next verification.

// cloneConfig returns a deep copy of config so a Service can outlive any
// caller-owned mutation of the original Config struct.
func cloneConfig(config Config) Config {
	return Config{
		RPID:                config.RPID,
		RPDisplayName:       config.RPDisplayName,
		RPOrigins:           cloneStrings(config.RPOrigins),
		RegistrationTimeout: config.RegistrationTimeout,
		LoginTimeout:        config.LoginTimeout,
	}
}

// cloneUser returns a deep copy of user, including the Handle byte slice.
func cloneUser(user User) User {
	return User{
		RPID:        user.RPID,
		PrincipalID: user.PrincipalID,
		Handle:      cloneBytes(user.Handle),
		Name:        user.Name,
		DisplayName: user.DisplayName,
	}
}

// cloneCredential returns a deep copy of credential, including all mutable
// byte slices in the embedded webauthn.Credential.
func cloneCredential(credential Credential) Credential {
	return Credential{
		RPID:         credential.RPID,
		PrincipalID:  credential.PrincipalID,
		UserHandle:   cloneBytes(credential.UserHandle),
		CredentialID: cloneBytes(credential.CredentialID),
		WebAuthn:     cloneWebAuthnCredential(credential.WebAuthn),
	}
}

// cloneRegistration returns a deep copy of registration so the Store layer
// can hand records back to callers without sharing internal slices.
func cloneRegistration(registration Registration) Registration {
	return Registration{
		User:       cloneUser(registration.User),
		Credential: cloneCredential(registration.Credential),
		Identity:   cloneIdentity(registration.Identity),
	}
}

// cloneCredentials returns a deep copy of credentials. Returns nil for an
// empty input to avoid distinguishing nil from a zero-length slice.
func cloneCredentials(credentials []Credential) []Credential {
	if len(credentials) == 0 {
		return nil
	}
	clones := make([]Credential, 0, len(credentials))
	for _, credential := range credentials {
		clones = append(clones, cloneCredential(credential))
	}

	return clones
}

// cloneWebAuthnCredential returns a deep copy of the upstream webauthn.Credential
// covering every mutable byte slice it carries (ID, PublicKey, Transport,
// AAGUID, and the four Attestation blobs). Missing any of these would leave a
// shared backing array reachable through both the stored record and the value
// handed back to callers.
func cloneWebAuthnCredential(credential webauthn.Credential) webauthn.Credential {
	clone := credential
	clone.ID = cloneBytes(credential.ID)
	clone.PublicKey = cloneBytes(credential.PublicKey)
	clone.Transport = append(clone.Transport[:0:0], credential.Transport...)
	clone.Authenticator.AAGUID = cloneBytes(credential.Authenticator.AAGUID)
	clone.Attestation.ClientDataJSON = cloneBytes(credential.Attestation.ClientDataJSON)
	clone.Attestation.ClientDataHash = cloneBytes(credential.Attestation.ClientDataHash)
	clone.Attestation.AuthenticatorData = cloneBytes(credential.Attestation.AuthenticatorData)
	clone.Attestation.Object = cloneBytes(credential.Attestation.Object)

	return clone
}

// cloneIdentity returns a deep copy of identity, including the Claims map.
func cloneIdentity(identity authkit.Identity) authkit.Identity {
	clone := identity
	if identity.Claims != nil {
		clone.Claims = make(map[string]any, len(identity.Claims))
		maps.Copy(clone.Claims, identity.Claims)
	}

	return clone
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

// cloneStrings returns a defensive copy of values, returning nil for empty input.
func cloneStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}

	clone := make([]string, len(values))
	copy(clone, values)
	return clone
}
