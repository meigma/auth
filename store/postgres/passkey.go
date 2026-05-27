package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/proof/passkey"
)

// FindUserByPrincipal returns the passkey user for principalID and rpID, or
// `passkey.ErrUserNotFound` if no such user exists.
func (s *Store) FindUserByPrincipal(ctx context.Context, rpID string, principalID string) (passkey.User, error) {
	if err := ctx.Err(); err != nil {
		return passkey.User{}, err
	}

	user, err := findPasskeyUserByPrincipal(ctx, s.pool, rpID, principalID)
	if errors.Is(err, pgx.ErrNoRows) {
		return passkey.User{}, passkey.ErrUserNotFound
	}
	if err != nil {
		return passkey.User{}, err
	}

	return user, nil
}

// FindUserByHandle returns the passkey user for handle and rpID, or
// `passkey.ErrUserNotFound` if no such user exists.
func (s *Store) FindUserByHandle(ctx context.Context, rpID string, handle []byte) (passkey.User, error) {
	if err := ctx.Err(); err != nil {
		return passkey.User{}, err
	}

	user, err := findPasskeyUserByHandle(ctx, s.pool, rpID, handle)
	if errors.Is(err, pgx.ErrNoRows) {
		return passkey.User{}, passkey.ErrUserNotFound
	}
	if err != nil {
		return passkey.User{}, err
	}

	return user, nil
}

// ListCredentials returns passkey credentials for userHandle and rpID,
// sorted by credential ID. Returns an empty slice (no error) when no user
// matches the handle.
func (s *Store) ListCredentials(ctx context.Context, rpID string, userHandle []byte) ([]passkey.Credential, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	rows, err := s.pool.Query(
		ctx,
		`select rp_id, principal_id, user_handle, credential_id, webauthn::text
		from authkit_passkey_credentials
		where rp_id = $1 and user_handle = $2
		order by credential_id`,
		rpID,
		userHandle,
	)
	if err != nil {
		return nil, fmt.Errorf("postgres: list passkey credentials: %w", err)
	}
	defer rows.Close()

	var credentials []passkey.Credential
	for rows.Next() {
		credential, scanErr := scanPasskeyCredential(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		credentials = append(credentials, credential)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: read passkey credentials: %w", err)
	}

	return credentials, nil
}

// CreateRegistration atomically stores a passkey user, credential, and
// identity link in one transaction. Returns `passkey.ErrUserExists` when
// the same handle is already bound to a different principal (or the same
// principal to a different handle), `passkey.ErrCredentialExists` when the
// credential ID is already stored, and a generic error when the identity
// link conflicts with a different principal.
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

	return withTx(ctx, s.pool, "passkey registration", func(tx pgx.Tx) (passkey.RegistrationResult, error) {
		if userErr := ensurePasskeyUser(ctx, tx, registration.User); userErr != nil {
			return passkey.RegistrationResult{}, userErr
		}

		encodedCredential, err := encodeWebAuthnCredential(registration.Credential.WebAuthn)
		if err != nil {
			return passkey.RegistrationResult{}, err
		}
		if _, execErr := tx.Exec(
			ctx,
			`insert into authkit_passkey_credentials
				(rp_id, credential_id, principal_id, user_handle, webauthn)
			values ($1, $2, $3, $4, $5::jsonb)`,
			registration.Credential.RPID,
			registration.Credential.CredentialID,
			registration.Credential.PrincipalID,
			registration.Credential.UserHandle,
			encodedCredential,
		); execErr != nil {
			if isPostgresCode(execErr, uniqueViolation) {
				return passkey.RegistrationResult{}, passkey.ErrCredentialExists
			}
			if isPostgresCode(execErr, foreignKeyViolation) {
				return passkey.RegistrationResult{}, fmt.Errorf(
					"postgres: passkey user or principal does not exist: %w",
					execErr,
				)
			}

			return passkey.RegistrationResult{}, fmt.Errorf("postgres: create passkey credential: %w", execErr)
		}

		link, err := linkPasskeyIdentity(ctx, tx, authkit.LinkIdentityRequest{
			Provider:    registration.Identity.Provider,
			Subject:     registration.Identity.Subject,
			PrincipalID: registration.User.PrincipalID,
		})
		if err != nil {
			return passkey.RegistrationResult{}, err
		}

		return passkey.RegistrationResult{
			User:       clonePasskeyUser(registration.User),
			Credential: clonePasskeyCredential(registration.Credential),
			Link:       link,
		}, nil
	})
}

// UpdateCredentialAfterLogin stores passkey credential metadata after a
// successful login. The credential's binding fields (RPID, PrincipalID,
// UserHandle, CredentialID) are part of the WHERE clause so a rebind
// attempt updates zero rows and returns an error rather than silently
// rebinding.
func (s *Store) UpdateCredentialAfterLogin(ctx context.Context, credential passkey.Credential) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validatePasskeyCredential(credential); err != nil {
		return err
	}

	encodedCredential, err := encodeWebAuthnCredential(credential.WebAuthn)
	if err != nil {
		return err
	}
	// Security invariant: the WHERE clause pins (RP, credential, principal,
	// user handle) so this update never rebinds a credential to a
	// different user.
	tag, err := s.pool.Exec(
		ctx,
		`update authkit_passkey_credentials
		set webauthn = $5::jsonb,
			updated_at = now()
		where rp_id = $1
			and credential_id = $2
			and principal_id = $3
			and user_handle = $4`,
		credential.RPID,
		credential.CredentialID,
		credential.PrincipalID,
		credential.UserHandle,
		encodedCredential,
	)
	if err != nil {
		return fmt.Errorf("postgres: update passkey credential after login: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return errors.New("postgres: passkey credential does not exist")
	}

	return nil
}

// ensurePasskeyUser inserts the passkey user when neither (principal, RP)
// nor (handle, RP) is bound, returns nil when both indexes already point
// at an identical user, and returns `passkey.ErrUserExists` when either
// index resolves to a different user. The third disagreement case (one
// index hits, the other misses, with the hit not matching the input)
// signals a corrupted store and surfaces as a generic error.
func ensurePasskeyUser(ctx context.Context, tx pgx.Tx, user passkey.User) error {
	existingByPrincipal, principalErr := findPasskeyUserByPrincipal(ctx, tx, user.RPID, user.PrincipalID)
	if principalErr != nil && !errors.Is(principalErr, pgx.ErrNoRows) {
		return principalErr
	}
	if principalErr == nil && !samePasskeyUser(existingByPrincipal, user) {
		return passkey.ErrUserExists
	}

	existingByHandle, handleErr := findPasskeyUserByHandle(ctx, tx, user.RPID, user.Handle)
	if handleErr != nil && !errors.Is(handleErr, pgx.ErrNoRows) {
		return handleErr
	}
	if handleErr == nil && !samePasskeyUser(existingByHandle, user) {
		return passkey.ErrUserExists
	}
	if principalErr == nil && handleErr == nil {
		return nil
	}
	if principalErr == nil || handleErr == nil {
		return errors.New("postgres: passkey user indexes disagree")
	}

	if _, err := tx.Exec(
		ctx,
		`insert into authkit_passkey_users
			(rp_id, principal_id, user_handle, name, display_name)
		values ($1, $2, $3, $4, $5)`,
		user.RPID,
		user.PrincipalID,
		user.Handle,
		user.Name,
		user.DisplayName,
	); err != nil {
		if isPostgresCode(err, uniqueViolation) {
			return passkey.ErrUserExists
		}
		if isPostgresCode(err, foreignKeyViolation) {
			return fmt.Errorf("postgres: principal %q does not exist", user.PrincipalID)
		}

		return fmt.Errorf("postgres: create passkey user: %w", err)
	}

	return nil
}

// findPasskeyUserByPrincipal reads the passkey user row keyed by (rpID,
// principalID). Returns `pgx.ErrNoRows` when no such user exists.
func findPasskeyUserByPrincipal(
	ctx context.Context,
	query rowQuerier,
	rpID string,
	principalID string,
) (passkey.User, error) {
	return scanPasskeyUser(query.QueryRow(
		ctx,
		`select rp_id, principal_id, user_handle, name, display_name
		from authkit_passkey_users
		where rp_id = $1 and principal_id = $2`,
		rpID,
		principalID,
	))
}

// findPasskeyUserByHandle reads the passkey user row keyed by (rpID,
// handle). Returns `pgx.ErrNoRows` when no such user exists.
func findPasskeyUserByHandle(
	ctx context.Context,
	query rowQuerier,
	rpID string,
	handle []byte,
) (passkey.User, error) {
	return scanPasskeyUser(query.QueryRow(
		ctx,
		`select rp_id, principal_id, user_handle, name, display_name
		from authkit_passkey_users
		where rp_id = $1 and user_handle = $2`,
		rpID,
		handle,
	))
}

// scanPasskeyUser reads a passkey-user row. The row must select rp_id,
// principal_id, user_handle, name, and display_name in that order.
func scanPasskeyUser(row scanner) (passkey.User, error) {
	var user passkey.User
	if err := row.Scan(
		&user.RPID,
		&user.PrincipalID,
		&user.Handle,
		&user.Name,
		&user.DisplayName,
	); err != nil {
		return passkey.User{}, err
	}

	return clonePasskeyUser(user), nil
}

// scanPasskeyCredential reads a passkey-credential row. The row must
// select rp_id, principal_id, user_handle, credential_id, and the
// JSONB-encoded WebAuthn record (as text) in that order.
func scanPasskeyCredential(row scanner) (passkey.Credential, error) {
	var credential passkey.Credential
	var encodedCredential string
	if err := row.Scan(
		&credential.RPID,
		&credential.PrincipalID,
		&credential.UserHandle,
		&credential.CredentialID,
		&encodedCredential,
	); err != nil {
		return passkey.Credential{}, err
	}
	if err := json.Unmarshal([]byte(encodedCredential), &credential.WebAuthn); err != nil {
		return passkey.Credential{}, fmt.Errorf("postgres: decode passkey credential: %w", err)
	}

	return clonePasskeyCredential(credential), nil
}

// linkPasskeyIdentity links the supplied identity to req.PrincipalID inside
// the passkey-registration transaction. Returns the existing link when it
// already binds to the same principal (idempotent), or an error when it
// binds to a different principal (cross-principal rebind rejection).
func linkPasskeyIdentity(
	ctx context.Context,
	query queryExecutor,
	req authkit.LinkIdentityRequest,
) (authkit.ExternalIdentity, error) {
	link, err := findIdentityLink(ctx, query, req.Provider, req.Subject)
	if err == nil {
		// Cross-principal rebind is rejected so a passkey enrollment
		// cannot silently steal another principal's external identity.
		if link.PrincipalID == req.PrincipalID {
			return link, nil
		}

		return authkit.ExternalIdentity{}, fmt.Errorf(
			"postgres: identity %q/%q is already linked to principal %q",
			req.Provider,
			req.Subject,
			link.PrincipalID,
		)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return authkit.ExternalIdentity{}, fmt.Errorf("postgres: find identity link: %w", err)
	}

	link = authkit.ExternalIdentity(req)
	if _, err := query.Exec(
		ctx,
		`insert into authkit_external_identities (provider, subject, principal_id)
		values ($1, $2, $3)`,
		link.Provider,
		link.Subject,
		link.PrincipalID,
	); err != nil {
		if isPostgresCode(err, foreignKeyViolation) {
			return authkit.ExternalIdentity{}, fmt.Errorf(
				"postgres: principal %q does not exist",
				req.PrincipalID,
			)
		}

		return authkit.ExternalIdentity{}, fmt.Errorf("postgres: link passkey identity: %w", err)
	}

	return link, nil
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
		return errors.New("postgres: passkey identity provider is required")
	}
	if registration.Identity.Subject == "" {
		return errors.New("postgres: passkey identity subject is required")
	}
	if registration.User.RPID != registration.Credential.RPID ||
		registration.User.PrincipalID != registration.Credential.PrincipalID ||
		!bytes.Equal(registration.User.Handle, registration.Credential.UserHandle) {
		return errors.New("postgres: passkey credential does not match user")
	}

	return nil
}

// validatePasskeyUser validates the structural fields of a passkey user.
func validatePasskeyUser(user passkey.User) error {
	if user.RPID == "" {
		return errors.New("postgres: passkey RP ID is required")
	}
	if user.PrincipalID == "" {
		return errors.New("postgres: passkey principal ID is required")
	}
	if len(user.Handle) == 0 {
		return errors.New("postgres: passkey user handle is required")
	}

	return nil
}

// validatePasskeyCredential validates the structural fields of a passkey
// credential including non-empty RPID, PrincipalID, UserHandle, and
// CredentialID.
func validatePasskeyCredential(credential passkey.Credential) error {
	if credential.RPID == "" {
		return errors.New("postgres: passkey credential RP ID is required")
	}
	if credential.PrincipalID == "" {
		return errors.New("postgres: passkey credential principal ID is required")
	}
	if len(credential.UserHandle) == 0 {
		return errors.New("postgres: passkey credential user handle is required")
	}
	if len(credential.CredentialID) == 0 {
		return errors.New("postgres: passkey credential ID is required")
	}

	return nil
}

// samePasskeyUser reports whether two passkey users describe the same
// record across every observable field.
func samePasskeyUser(a passkey.User, b passkey.User) bool {
	return a.RPID == b.RPID &&
		a.PrincipalID == b.PrincipalID &&
		bytes.Equal(a.Handle, b.Handle) &&
		a.Name == b.Name &&
		a.DisplayName == b.DisplayName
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
