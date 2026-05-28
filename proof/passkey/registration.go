package passkey

import (
	"context"
	"crypto/rand"
	"errors"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// BeginRegistration starts a passkey registration ceremony for an existing authkit principal.
func (s *Service) BeginRegistration(
	ctx context.Context,
	req BeginRegistrationRequest,
) (BeginRegistrationResult, error) {
	if err := ctx.Err(); err != nil {
		return BeginRegistrationResult{}, err
	}
	if req.PrincipalID == "" {
		return BeginRegistrationResult{}, errors.New("passkey: principal ID is required")
	}
	if req.Name == "" {
		return BeginRegistrationResult{}, errors.New("passkey: user name is required")
	}
	if req.DisplayName == "" {
		return BeginRegistrationResult{}, errors.New("passkey: user display name is required")
	}

	user, credentials, err := s.registrationUser(ctx, req)
	if err != nil {
		return BeginRegistrationResult{}, err
	}

	webUser, err := newWebAuthnUser(user, credentials)
	if err != nil {
		return BeginRegistrationResult{}, internalError("validate credentials", err)
	}

	creation, session, err := s.rp.BeginRegistration(
		webUser,
		webauthn.WithAuthenticatorSelection(passkeyAuthenticatorSelection()),
		webauthn.WithExclusions(credentialExclusions(webUser)),
	)
	if err != nil {
		return BeginRegistrationResult{}, internalError("begin registration", err)
	}
	if creation == nil || session == nil {
		return BeginRegistrationResult{}, internalError(
			"begin registration",
			errors.New("relying party returned nil result"),
		)
	}

	return BeginRegistrationResult{
		Creation:    creation,
		SessionData: *session,
		User:        cloneUser(user),
	}, nil
}

// FinishRegistration verifies a passkey registration response and stores its credential.
func (s *Service) FinishRegistration(
	ctx context.Context,
	req FinishRegistrationRequest,
) (FinishRegistrationResult, error) {
	if err := ctx.Err(); err != nil {
		return FinishRegistrationResult{}, err
	}
	if req.PrincipalID == "" {
		return FinishRegistrationResult{}, errors.New("passkey: principal ID is required")
	}
	user, err := s.finishRegistrationUser(req)
	if err != nil {
		return FinishRegistrationResult{}, err
	}
	if len(req.Response) == 0 {
		return FinishRegistrationResult{}, unauthenticated("registration response is required")
	}

	credentials, err := s.store.ListCredentials(ctx, s.config.RPID, user.Handle)
	if err != nil {
		return FinishRegistrationResult{}, internalError("list credentials", err)
	}

	parsed, err := s.parseCreationResponse(req.Response)
	if err != nil {
		return FinishRegistrationResult{}, unauthenticated("invalid registration response")
	}
	webUser, err := newWebAuthnUser(user, credentials)
	if err != nil {
		return FinishRegistrationResult{}, internalError("validate credentials", err)
	}

	session := sessionRequiringUserVerification(req.SessionData)
	upstreamCredential, err := s.rp.CreateCredential(webUser, session, parsed)
	if err != nil {
		return FinishRegistrationResult{}, unauthenticated("registration verification failed")
	}
	if upstreamCredential == nil {
		return FinishRegistrationResult{}, internalError(
			"finish registration",
			errors.New("relying party returned nil credential"),
		)
	}

	identity := identityForCredential(s.config.RPID, user.Handle, upstreamCredential.ID)
	credential := Credential{
		RPID:         s.config.RPID,
		PrincipalID:  user.PrincipalID,
		UserHandle:   cloneBytes(user.Handle),
		CredentialID: cloneBytes(upstreamCredential.ID),
		WebAuthn:     cloneWebAuthnCredential(*upstreamCredential),
	}
	expectedRegistration := Registration{
		User:       user,
		Credential: credential,
		Identity:   identity,
	}
	registration, err := s.store.CreateRegistration(ctx, expectedRegistration)
	if err != nil {
		if errors.Is(err, ErrCredentialExists) || errors.Is(err, ErrUserExists) {
			return FinishRegistrationResult{}, err
		}
		return FinishRegistrationResult{}, internalError("create registration", err)
	}
	if err := validateRegistrationResult(registration, expectedRegistration); err != nil {
		return FinishRegistrationResult{}, internalError("validate registration result", err)
	}

	return FinishRegistrationResult{
		Identity:   identity,
		Link:       registration.Link,
		Credential: cloneCredential(registration.Credential),
	}, nil
}

// registrationUser returns the passkey user for a Begin ceremony. It reuses
// the existing user record when the principal already has one (so additional
// passkeys join the same UserHandle) and otherwise mints a fresh random handle.
func (s *Service) registrationUser(
	ctx context.Context,
	req BeginRegistrationRequest,
) (User, []Credential, error) {
	user, err := s.store.FindUserByPrincipal(ctx, s.config.RPID, req.PrincipalID)
	if err == nil {
		credentials, listErr := s.store.ListCredentials(ctx, s.config.RPID, user.Handle)
		if listErr != nil {
			return User{}, nil, internalError("list credentials", listErr)
		}

		return cloneUser(user), credentials, nil
	}
	if !errors.Is(err, ErrUserNotFound) {
		return User{}, nil, internalError("find user by principal", err)
	}

	handle := make([]byte, userHandleBytes)
	if _, err := rand.Read(handle); err != nil {
		return User{}, nil, internalError("generate user handle", err)
	}

	user = User{
		RPID:        s.config.RPID,
		PrincipalID: req.PrincipalID,
		Handle:      handle,
		Name:        req.Name,
		DisplayName: req.DisplayName,
	}

	return cloneUser(user), nil, nil
}

// finishRegistrationUser validates the caller-supplied session user from
// FinishRegistration against the relying party and the request's PrincipalID.
// Rejects sessions whose user fields disagree with the begin step so a
// tampered session cannot bind a credential to the wrong principal.
func (s *Service) finishRegistrationUser(req FinishRegistrationRequest) (User, error) {
	user := req.User
	if user.RPID == "" && user.PrincipalID == "" && len(user.Handle) == 0 {
		return User{}, unauthenticated("registration user session data is required")
	}
	if user.RPID != s.config.RPID {
		return User{}, unauthenticated("registration user relying party does not match")
	}
	if user.PrincipalID != req.PrincipalID {
		return User{}, unauthenticated("registration user principal does not match")
	}
	if len(user.Handle) == 0 {
		return User{}, unauthenticated("registration user handle is required")
	}
	if user.Name == "" {
		return User{}, unauthenticated("registration user name is required")
	}
	if user.DisplayName == "" {
		return User{}, unauthenticated("registration user display name is required")
	}

	return cloneUser(user), nil
}

// credentialExclusions builds the WebAuthn excludeCredentials list so an
// authenticator the user has already registered will not be re-registered
// silently (preventing a duplicate that the user thinks is a separate device).
func credentialExclusions(user webAuthnUser) []protocol.CredentialDescriptor {
	credentials := user.WebAuthnCredentials()
	if len(credentials) == 0 {
		return nil
	}

	return webauthn.Credentials(credentials).CredentialDescriptors()
}
