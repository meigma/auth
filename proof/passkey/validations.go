package passkey

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/meigma/authkit"
)

// validateRegistrationResult enforces that the Store's RegistrationResult
// matches the ceremony-verified Registration the package handed it. The four
// helpers below isolate the user, credential, and link checks so the failing
// invariant is named in the error.
func validateRegistrationResult(result RegistrationResult, expected Registration) error {
	if err := validateRegistrationUser(result.User, expected.User); err != nil {
		return err
	}
	if err := validateRegistrationCredential(result.Credential, expected.Credential); err != nil {
		return err
	}
	if err := validateRegistrationLink(result.Link, expected); err != nil {
		return err
	}

	return nil
}

// validateRegistrationUser confirms the Store returned the same RPID,
// PrincipalID, and Handle as the ceremony produced.
func validateRegistrationUser(got User, want User) error {
	switch {
	case got.RPID != want.RPID:
		return fmt.Errorf("registration user RP ID %q, want %q", got.RPID, want.RPID)
	case got.PrincipalID != want.PrincipalID:
		return fmt.Errorf("registration user principal %q, want %q", got.PrincipalID, want.PrincipalID)
	case !bytes.Equal(got.Handle, want.Handle):
		return errors.New("registration user handle does not match verified ceremony")
	}

	return nil
}

// validateRegistrationCredential confirms the stored Credential carries the
// RPID, PrincipalID, UserHandle, CredentialID, and (if set) inner WebAuthn.ID
// the ceremony verified. A mismatch here would let a Store smuggle in a record
// bound to different principal or RP material.
func validateRegistrationCredential(got Credential, want Credential) error {
	switch {
	case got.RPID != want.RPID:
		return fmt.Errorf("registration credential RP ID %q, want %q", got.RPID, want.RPID)
	case got.PrincipalID != want.PrincipalID:
		return fmt.Errorf("registration credential principal %q, want %q", got.PrincipalID, want.PrincipalID)
	case !bytes.Equal(got.UserHandle, want.UserHandle):
		return errors.New("registration credential user handle does not match verified ceremony")
	case !bytes.Equal(got.CredentialID, want.CredentialID):
		return errors.New("registration credential ID does not match verified ceremony")
	case len(got.WebAuthn.ID) > 0 && !bytes.Equal(got.WebAuthn.ID, want.CredentialID):
		return errors.New("registration credential WebAuthn ID does not match verified ceremony")
	}

	return nil
}

// validateRegistrationLink confirms the Store linked the verified ceremony
// identity to the principal that drove registration. A mismatch here would
// silently link a passkey to the wrong principal.
func validateRegistrationLink(got authkit.ExternalIdentity, expected Registration) error {
	switch {
	case got.Provider != expected.Identity.Provider:
		return fmt.Errorf("registration link provider %q, want %q", got.Provider, expected.Identity.Provider)
	case got.Subject != expected.Identity.Subject:
		return fmt.Errorf("registration link subject %q, want %q", got.Subject, expected.Identity.Subject)
	case got.PrincipalID != expected.User.PrincipalID:
		return fmt.Errorf("registration link principal %q, want %q", got.PrincipalID, expected.User.PrincipalID)
	}

	return nil
}
