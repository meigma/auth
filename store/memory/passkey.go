package memory

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/proof/passkey"
)

// FindUserByPrincipal returns the passkey user for principalID and rpID.
func (s *Store) FindUserByPrincipal(ctx context.Context, rpID string, principalID string) (passkey.User, error) {
	if err := ctx.Err(); err != nil {
		return passkey.User{}, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	user, ok := s.passkeyUsersByPrincipal[passkeyPrincipalKey{rpID: rpID, principalID: principalID}]
	if !ok {
		return passkey.User{}, passkey.ErrUserNotFound
	}

	return clonePasskeyUser(user), nil
}

// FindUserByHandle returns the passkey user for handle and rpID.
func (s *Store) FindUserByHandle(ctx context.Context, rpID string, handle []byte) (passkey.User, error) {
	if err := ctx.Err(); err != nil {
		return passkey.User{}, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	user, ok := s.passkeyUsersByHandle[passkeyHandleKey{rpID: rpID, handle: string(handle)}]
	if !ok {
		return passkey.User{}, passkey.ErrUserNotFound
	}

	return clonePasskeyUser(user), nil
}

// ListCredentials returns passkey credentials for userHandle and rpID.
func (s *Store) ListCredentials(ctx context.Context, rpID string, userHandle []byte) ([]passkey.Credential, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	handleKey := passkeyHandleKey{rpID: rpID, handle: string(userHandle)}
	credentialIDs := s.passkeyCredentialIDsByHandle[handleKey]
	if len(credentialIDs) == 0 {
		return nil, nil
	}

	keys := make([]passkeyCredentialKey, 0, len(credentialIDs))
	for credentialID := range credentialIDs {
		keys = append(keys, passkeyCredentialKey{rpID: rpID, credentialID: credentialID})
	}
	sort.Slice(keys, func(i, j int) bool {
		return keys[i].credentialID < keys[j].credentialID
	})

	credentials := make([]passkey.Credential, 0, len(keys))
	for _, key := range keys {
		credentials = append(credentials, clonePasskeyCredential(s.passkeyCredentialsByID[key]))
	}

	return credentials, nil
}

// CreateRegistration atomically stores a passkey user, credential, and
// identity link. The write lock is held for the entire operation so partial
// state cannot escape after a mid-flight conflict (duplicate handle,
// duplicate credential, or cross-principal identity rebind).
//
// Returns `passkey.ErrUserExists` when the same handle is already bound to a
// different principal (or the same principal is already bound to a different
// handle), `passkey.ErrCredentialExists` when the credential ID is already
// stored, and a generic error when the identity link conflicts with a
// different principal.
func (s *Store) CreateRegistration(
	ctx context.Context,
	registration passkey.Registration,
) (passkey.RegistrationResult, error) {
	if err := ctx.Err(); err != nil {
		return passkey.RegistrationResult{}, err
	}
	if err := validatePasskeyRegistration(registration); err != nil {
		return passkey.RegistrationResult{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.principals[registration.User.PrincipalID]; !ok {
		return passkey.RegistrationResult{}, fmt.Errorf(
			"memory: principal %q does not exist",
			registration.User.PrincipalID,
		)
	}
	if err := s.validatePasskeyUserAvailableLocked(registration.User); err != nil {
		return passkey.RegistrationResult{}, err
	}

	credentialKey := passkeyCredentialKey{
		rpID:         registration.Credential.RPID,
		credentialID: string(registration.Credential.CredentialID),
	}
	if _, ok := s.passkeyCredentialsByID[credentialKey]; ok {
		return passkey.RegistrationResult{}, passkey.ErrCredentialExists
	}

	link := authkit.ExternalIdentity{
		Provider:    registration.Identity.Provider,
		Subject:     registration.Identity.Subject,
		PrincipalID: registration.User.PrincipalID,
	}
	linkKey := identityKey{provider: link.Provider, subject: link.Subject}
	if existing, ok := s.links[linkKey]; ok {
		// Cross-principal identity rebind is rejected so a passkey enrollment
		// cannot silently steal another principal's external identity.
		if existing.PrincipalID != link.PrincipalID {
			return passkey.RegistrationResult{}, fmt.Errorf(
				"memory: identity %q/%q is already linked to principal %q",
				link.Provider,
				link.Subject,
				existing.PrincipalID,
			)
		}
		link = existing
	} else {
		s.links[linkKey] = link
	}

	user := clonePasskeyUser(registration.User)
	credential := clonePasskeyCredential(registration.Credential)
	principalKey := passkeyPrincipalKey{rpID: user.RPID, principalID: user.PrincipalID}
	handleKey := passkeyHandleKey{rpID: user.RPID, handle: string(user.Handle)}
	s.passkeyUsersByPrincipal[principalKey] = user
	s.passkeyUsersByHandle[handleKey] = user
	s.passkeyCredentialsByID[credentialKey] = credential
	if _, ok := s.passkeyCredentialIDsByHandle[handleKey]; !ok {
		s.passkeyCredentialIDsByHandle[handleKey] = make(map[string]struct{})
	}
	s.passkeyCredentialIDsByHandle[handleKey][credentialKey.credentialID] = struct{}{}

	return passkey.RegistrationResult{
		User:       clonePasskeyUser(user),
		Credential: clonePasskeyCredential(credential),
		Link:       link,
	}, nil
}

// UpdateCredentialAfterLogin stores passkey credential metadata after a
// successful login (typically refreshed PublicKey or SignCount). The
// credential's binding fields (RPID, PrincipalID, UserHandle, CredentialID)
// must match the stored record exactly; a mismatched binding returns an
// error rather than silently rebinding.
func (s *Store) UpdateCredentialAfterLogin(ctx context.Context, credential passkey.Credential) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validatePasskeyCredential(credential); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	key := passkeyCredentialKey{rpID: credential.RPID, credentialID: string(credential.CredentialID)}
	existing, ok := s.passkeyCredentialsByID[key]
	if !ok {
		return fmt.Errorf("memory: passkey credential %q does not exist", string(credential.CredentialID))
	}
	// Security invariant: a credential update must not rebind to a different
	// RP, principal, user handle, or credential ID.
	if !samePasskeyCredentialBinding(existing, credential) {
		return errors.New("memory: passkey credential binding cannot change")
	}

	s.passkeyCredentialsByID[key] = clonePasskeyCredential(credential)

	return nil
}

// validatePasskeyUserAvailableLocked returns `passkey.ErrUserExists` when the
// supplied user collides with a stored user under the same RP — either by
// (principal,RP) being already bound to a different handle, or by
// (handle,RP) being already bound to a different principal. Callers must
// hold s.mu.
func (s *Store) validatePasskeyUserAvailableLocked(user passkey.User) error {
	principalKey := passkeyPrincipalKey{rpID: user.RPID, principalID: user.PrincipalID}
	if existing, ok := s.passkeyUsersByPrincipal[principalKey]; ok && !samePasskeyUser(existing, user) {
		return passkey.ErrUserExists
	}

	handleKey := passkeyHandleKey{rpID: user.RPID, handle: string(user.Handle)}
	if existing, ok := s.passkeyUsersByHandle[handleKey]; ok && !samePasskeyUser(existing, user) {
		return passkey.ErrUserExists
	}

	return nil
}

// validatePasskeyRegistration validates a registration's structural fields
// and the (user, credential) binding consistency.
func validatePasskeyRegistration(registration passkey.Registration) error {
	if err := validatePasskeyUser(registration.User); err != nil {
		return err
	}
	if err := validatePasskeyCredential(registration.Credential); err != nil {
		return err
	}
	if registration.Identity.Provider == "" {
		return errors.New("memory: passkey identity provider is required")
	}
	if registration.Identity.Subject == "" {
		return errors.New("memory: passkey identity subject is required")
	}
	if registration.User.RPID != registration.Credential.RPID ||
		registration.User.PrincipalID != registration.Credential.PrincipalID ||
		!bytes.Equal(registration.User.Handle, registration.Credential.UserHandle) {
		return errors.New("memory: passkey credential does not match user")
	}

	return nil
}

// validatePasskeyUser validates the structural fields of a passkey user.
func validatePasskeyUser(user passkey.User) error {
	if user.RPID == "" {
		return errors.New("memory: passkey RP ID is required")
	}
	if user.PrincipalID == "" {
		return errors.New("memory: passkey principal ID is required")
	}
	if len(user.Handle) == 0 {
		return errors.New("memory: passkey user handle is required")
	}

	return nil
}

// validatePasskeyCredential validates the structural fields of a passkey
// credential including non-empty RPID, PrincipalID, UserHandle, and
// CredentialID.
func validatePasskeyCredential(credential passkey.Credential) error {
	if credential.RPID == "" {
		return errors.New("memory: passkey credential RP ID is required")
	}
	if credential.PrincipalID == "" {
		return errors.New("memory: passkey credential principal ID is required")
	}
	if len(credential.UserHandle) == 0 {
		return errors.New("memory: passkey credential user handle is required")
	}
	if len(credential.CredentialID) == 0 {
		return errors.New("memory: passkey credential ID is required")
	}

	return nil
}

// samePasskeyUser reports whether two passkey users describe the same record
// across every observable field.
func samePasskeyUser(a passkey.User, b passkey.User) bool {
	return a.RPID == b.RPID &&
		a.PrincipalID == b.PrincipalID &&
		bytes.Equal(a.Handle, b.Handle) &&
		a.Name == b.Name &&
		a.DisplayName == b.DisplayName
}

// samePasskeyCredentialBinding reports whether two credentials share the
// fields that pin a credential to a specific (RP, principal, user handle,
// credential ID). It deliberately ignores mutable fields like PublicKey and
// SignCount so callers can distinguish a rebind attempt from a metadata
// refresh.
func samePasskeyCredentialBinding(a passkey.Credential, b passkey.Credential) bool {
	return a.RPID == b.RPID &&
		a.PrincipalID == b.PrincipalID &&
		bytes.Equal(a.UserHandle, b.UserHandle) &&
		bytes.Equal(a.CredentialID, b.CredentialID)
}

// clonePasskeyUser returns a copy of user with an independent Handle slice.
func clonePasskeyUser(user passkey.User) passkey.User {
	return passkey.User{
		RPID:        user.RPID,
		PrincipalID: user.PrincipalID,
		Handle:      clonePasskeyBytes(user.Handle),
		Name:        user.Name,
		DisplayName: user.DisplayName,
	}
}

// clonePasskeyCredential returns a copy of credential with independent
// UserHandle, CredentialID, and WebAuthn byte slices.
func clonePasskeyCredential(credential passkey.Credential) passkey.Credential {
	return passkey.Credential{
		RPID:         credential.RPID,
		PrincipalID:  credential.PrincipalID,
		UserHandle:   clonePasskeyBytes(credential.UserHandle),
		CredentialID: clonePasskeyBytes(credential.CredentialID),
		WebAuthn:     cloneWebAuthnCredential(credential.WebAuthn),
	}
}

// cloneWebAuthnCredential returns a copy of the upstream webauthn.Credential
// with every nested byte slice copied so the stored record cannot mutate
// through aliasing.
func cloneWebAuthnCredential(credential webauthn.Credential) webauthn.Credential {
	clone := credential
	clone.ID = clonePasskeyBytes(credential.ID)
	clone.PublicKey = clonePasskeyBytes(credential.PublicKey)
	clone.Transport = append(clone.Transport[:0:0], credential.Transport...)
	clone.Authenticator.AAGUID = clonePasskeyBytes(credential.Authenticator.AAGUID)
	clone.Attestation.ClientDataJSON = clonePasskeyBytes(credential.Attestation.ClientDataJSON)
	clone.Attestation.ClientDataHash = clonePasskeyBytes(credential.Attestation.ClientDataHash)
	clone.Attestation.AuthenticatorData = clonePasskeyBytes(credential.Attestation.AuthenticatorData)
	clone.Attestation.Object = clonePasskeyBytes(credential.Attestation.Object)

	return clone
}

// clonePasskeyBytes returns an independent copy of value. A nil or empty
// input returns nil.
func clonePasskeyBytes(value []byte) []byte {
	if len(value) == 0 {
		return nil
	}

	clone := make([]byte, len(value))
	copy(clone, value)
	return clone
}
