package passkey

import (
	"context"
	"errors"
	"fmt"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/meigma/authkit"
)

// BeginLogin starts a discoverable passkey login ceremony.
func (s *Service) BeginLogin(ctx context.Context, _ BeginLoginRequest) (BeginLoginResult, error) {
	if err := ctx.Err(); err != nil {
		return BeginLoginResult{}, err
	}

	assertion, session, err := s.rp.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return BeginLoginResult{}, internalError("begin login", err)
	}
	if assertion == nil || session == nil {
		return BeginLoginResult{}, internalError("begin login", errors.New("relying party returned nil result"))
	}

	return BeginLoginResult{
		Assertion:   assertion,
		SessionData: *session,
	}, nil
}

// FinishLogin verifies a discoverable passkey login response.
func (s *Service) FinishLogin(ctx context.Context, req FinishLoginRequest) (FinishLoginResult, error) {
	if err := ctx.Err(); err != nil {
		return FinishLoginResult{}, err
	}
	if len(req.Response) == 0 {
		return FinishLoginResult{}, unauthenticated("login response is required")
	}

	parsed, err := s.parseAssertionResponse(req.Response)
	if err != nil {
		return FinishLoginResult{}, unauthenticated("invalid login response")
	}
	session := sessionRequiringUserVerification(req.SessionData)
	user, upstreamCredential, err := s.rp.ValidatePasskeyLogin(s.discoverableUserHandler(ctx), session, parsed)
	if err != nil {
		if errors.Is(err, authkit.ErrInternal) {
			return FinishLoginResult{}, err
		}
		return FinishLoginResult{}, unauthenticated("login verification failed")
	}
	if upstreamCredential == nil {
		return FinishLoginResult{}, internalError("finish login", errors.New("relying party returned nil credential"))
	}
	passkeyUser, ok := user.(webAuthnUser)
	if !ok {
		return FinishLoginResult{}, internalError("finish login", errors.New("unexpected WebAuthn user type"))
	}
	storedCredential, ok := credentialByID(passkeyUser.credentials, upstreamCredential.ID)
	if !ok {
		return FinishLoginResult{}, internalError(
			"match credential",
			fmt.Errorf("credential %q is not stored for passkey user", credentialIDString(upstreamCredential.ID)),
		)
	}

	credential := Credential{
		RPID:         storedCredential.RPID,
		PrincipalID:  storedCredential.PrincipalID,
		UserHandle:   cloneBytes(storedCredential.UserHandle),
		CredentialID: cloneBytes(storedCredential.CredentialID),
		WebAuthn:     cloneWebAuthnCredential(*upstreamCredential),
	}
	if upstreamCredential.Authenticator.CloneWarning {
		if err := s.store.UpdateCredentialAfterLogin(ctx, credential); err != nil {
			return FinishLoginResult{}, internalError("update credential after clone warning", err)
		}

		return FinishLoginResult{}, cloneWarning()
	}

	identity := identityForCredential(s.config.RPID, storedCredential.UserHandle, storedCredential.CredentialID)
	if err := s.validateLinkedPrincipal(ctx, identity, passkeyUser.user.PrincipalID); err != nil {
		return FinishLoginResult{}, err
	}
	if err := s.store.UpdateCredentialAfterLogin(ctx, credential); err != nil {
		return FinishLoginResult{}, internalError("update credential after login", err)
	}

	return FinishLoginResult{
		Identity:   identity,
		User:       cloneUser(passkeyUser.user),
		Credential: cloneCredential(credential),
	}, nil
}

func (s *Service) validateLinkedPrincipal(
	ctx context.Context,
	identity authkit.Identity,
	wantPrincipalID string,
) error {
	principal, err := s.store.ResolveIdentity(ctx, identity)
	if errors.Is(err, authkit.ErrUnresolvedIdentity) {
		return err
	}
	if err != nil {
		return internalError("resolve identity", err)
	}
	if principal == nil {
		return internalError("resolve identity", errors.New("store returned nil principal"))
	}
	if principal.ID != wantPrincipalID {
		return internalError(
			"resolve identity",
			fmt.Errorf("identity resolved to principal %q, want %q", principal.ID, wantPrincipalID),
		)
	}

	return nil
}

func (s *Service) discoverableUserHandler(ctx context.Context) webauthn.DiscoverableUserHandler {
	return func(_, userHandle []byte) (webauthn.User, error) {
		user, err := s.store.FindUserByHandle(ctx, s.config.RPID, userHandle)
		if errors.Is(err, ErrUserNotFound) {
			return nil, err
		}
		if err != nil {
			return nil, internalError("find user by handle", err)
		}
		credentials, err := s.store.ListCredentials(ctx, s.config.RPID, user.Handle)
		if err != nil {
			return nil, internalError("list credentials", err)
		}

		webUser, err := newWebAuthnUser(user, credentials)
		if err != nil {
			return nil, internalError("validate credentials", err)
		}

		return webUser, nil
	}
}
