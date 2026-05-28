package passkey

import (
	"bytes"
	"fmt"

	"github.com/go-webauthn/webauthn/webauthn"
)

// webAuthnUser adapts the passkey package's User+Credential pair to the
// webauthn.User interface required by the upstream go-webauthn library.
type webAuthnUser struct {
	user        User
	credentials []Credential
}

// newWebAuthnUser validates that every credential is bound to user across RPID,
// PrincipalID, UserHandle, and CredentialID before constructing the adapter, so
// the upstream library never receives a credential that belongs to someone else.
func newWebAuthnUser(user User, credentials []Credential) (webAuthnUser, error) {
	validCredentials, err := credentialsForUser(user, credentials)
	if err != nil {
		return webAuthnUser{}, err
	}

	return webAuthnUser{
		user:        cloneUser(user),
		credentials: validCredentials,
	}, nil
}

func (u webAuthnUser) WebAuthnID() []byte {
	return cloneBytes(u.user.Handle)
}

func (u webAuthnUser) WebAuthnName() string {
	return u.user.Name
}

func (u webAuthnUser) WebAuthnDisplayName() string {
	return u.user.DisplayName
}

func (u webAuthnUser) WebAuthnCredentials() []webauthn.Credential {
	credentials := make([]webauthn.Credential, 0, len(u.credentials))
	for _, credential := range u.credentials {
		upstream := cloneWebAuthnCredential(credential.WebAuthn)
		if len(upstream.ID) == 0 {
			upstream.ID = cloneBytes(credential.CredentialID)
		}
		credentials = append(credentials, upstream)
	}

	return credentials
}

// credentialsForUser enforces the binding invariant between a passkey User and
// each of its stored Credentials before either reaches the upstream WebAuthn
// library. Every credential must share the user's RPID, PrincipalID, and
// UserHandle, must carry a non-empty CredentialID, and must keep the inner
// WebAuthn.ID consistent with that CredentialID. Failing any of these checks
// would let a stored record bound to a different principal pass through as if
// it were this user's, so the function returns an error rather than skipping
// the offending entry.
func credentialsForUser(user User, credentials []Credential) ([]Credential, error) {
	if len(credentials) == 0 {
		return nil, nil
	}

	valid := make([]Credential, 0, len(credentials))
	for _, credential := range credentials {
		if credential.RPID != user.RPID {
			return nil, fmt.Errorf(
				"credential relying party %q does not match user relying party %q",
				credential.RPID,
				user.RPID,
			)
		}
		if credential.PrincipalID != user.PrincipalID {
			return nil, fmt.Errorf(
				"credential principal %q does not match user principal %q",
				credential.PrincipalID,
				user.PrincipalID,
			)
		}
		if !bytes.Equal(credential.UserHandle, user.Handle) {
			return nil, errorsForCredentialUserHandle(credential)
		}
		if len(credential.CredentialID) == 0 {
			return nil, errorsForCredentialID("credential ID is required")
		}
		if len(credential.WebAuthn.ID) > 0 && !bytes.Equal(credential.WebAuthn.ID, credential.CredentialID) {
			return nil, errorsForCredentialID("credential WebAuthn ID does not match credential ID")
		}

		cloned := cloneCredential(credential)
		if len(cloned.WebAuthn.ID) == 0 {
			cloned.WebAuthn.ID = cloneBytes(cloned.CredentialID)
		}
		valid = append(valid, cloned)
	}

	return valid, nil
}

// credentialByID returns a deep copy of the credential in credentials whose
// CredentialID matches credentialID, reporting ok=false when none does.
func credentialByID(credentials []Credential, credentialID []byte) (Credential, bool) {
	for _, credential := range credentials {
		if bytes.Equal(credential.CredentialID, credentialID) {
			return cloneCredential(credential), true
		}
	}

	return Credential{}, false
}

func errorsForCredentialUserHandle(credential Credential) error {
	return fmt.Errorf(
		"credential %q user handle does not match passkey user",
		credentialIDString(credential.CredentialID),
	)
}

func errorsForCredentialID(reason string) error {
	return fmt.Errorf("credential invalid: %s", reason)
}
