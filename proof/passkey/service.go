package passkey

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/meigma/authkit"
)

const (
	providerPrefix             = "passkey:"
	userHandleBytes            = 64
	defaultRegistrationTimeout = 5 * time.Minute
	defaultLoginTimeout        = 5 * time.Minute
)

// relyingParty is the narrow seam onto go-webauthn so the package can swap in
// a test double without depending on the concrete *webauthn.WebAuthn type.
type relyingParty interface {
	BeginRegistration(user webauthn.User, opts ...webauthn.RegistrationOption) (
		*protocol.CredentialCreation,
		*webauthn.SessionData,
		error,
	)
	CreateCredential(
		user webauthn.User,
		session webauthn.SessionData,
		parsedResponse *protocol.ParsedCredentialCreationData,
	) (*webauthn.Credential, error)
	BeginDiscoverableLogin(opts ...webauthn.LoginOption) (*protocol.CredentialAssertion, *webauthn.SessionData, error)
	ValidatePasskeyLogin(
		handler webauthn.DiscoverableUserHandler,
		session webauthn.SessionData,
		parsedResponse *protocol.ParsedCredentialAssertionData,
	) (webauthn.User, *webauthn.Credential, error)
}

// creationParser parses a registration response body into the upstream
// ParsedCredentialCreationData. Pluggable so tests can inject malformed input
// without going through HTTP encoding rules.
type creationParser func([]byte) (*protocol.ParsedCredentialCreationData, error)

// assertionParser parses a login response body into the upstream
// ParsedCredentialAssertionData. Mirror of creationParser for the login path.
type assertionParser func([]byte) (*protocol.ParsedCredentialAssertionData, error)

// Service runs WebAuthn passkey registration and login ceremonies.
type Service struct {
	store                  Store
	config                 Config
	rp                     relyingParty
	parseCreationResponse  creationParser
	parseAssertionResponse assertionParser
}

// NewService constructs a passkey service for config.
func NewService(store Store, config Config) (*Service, error) {
	if store == nil {
		return nil, errors.New("passkey: store is required")
	}
	if err := validateConfig(config); err != nil {
		return nil, err
	}

	rp, err := webauthn.New(&webauthn.Config{
		RPID:                   config.RPID,
		RPDisplayName:          config.RPDisplayName,
		RPOrigins:              cloneStrings(config.RPOrigins),
		AuthenticatorSelection: passkeyAuthenticatorSelection(),
		Timeouts: webauthn.TimeoutsConfig{
			Registration: enforcedTimeout(registrationTimeout(config)),
			Login:        enforcedTimeout(loginTimeout(config)),
		},
	})
	if err != nil {
		return nil, fmt.Errorf("passkey: create relying party: %w", err)
	}

	return newService(store, config, rp)
}

// newService is the test seam used to inject a fake relyingParty. Production
// code routes through NewService, which constructs the real upstream library.
func newService(store Store, config Config, rp relyingParty) (*Service, error) {
	if store == nil {
		return nil, errors.New("passkey: store is required")
	}
	if rp == nil {
		return nil, errors.New("passkey: relying party is required")
	}
	if err := validateConfig(config); err != nil {
		return nil, err
	}

	return &Service{
		store:                  store,
		config:                 cloneConfig(config),
		rp:                     rp,
		parseCreationResponse:  protocol.ParseCredentialCreationResponseBytes,
		parseAssertionResponse: protocol.ParseCredentialRequestResponseBytes,
	}, nil
}

// validateConfig rejects Config values missing the relying-party fields that
// the upstream library and ceremony correctness rely on.
func validateConfig(config Config) error {
	if strings.TrimSpace(config.RPID) == "" {
		return errors.New("passkey: RP ID is required")
	}
	if strings.TrimSpace(config.RPDisplayName) == "" {
		return errors.New("passkey: RP display name is required")
	}
	if len(config.RPOrigins) == 0 {
		return errors.New("passkey: RP origins are required")
	}
	for i, origin := range config.RPOrigins {
		if strings.TrimSpace(origin) == "" {
			return fmt.Errorf("passkey: RP origin %d is required", i)
		}
	}
	if config.RegistrationTimeout < 0 {
		return errors.New("passkey: registration timeout must be positive")
	}
	if config.LoginTimeout < 0 {
		return errors.New("passkey: login timeout must be positive")
	}

	return nil
}

// passkeyAuthenticatorSelection returns the AuthenticatorSelection criteria
// the package mandates for every ceremony: resident-key required, user
// verification required. Centralizing the choice keeps Begin and Finish in
// agreement and makes the security posture explicit at one read.
func passkeyAuthenticatorSelection() protocol.AuthenticatorSelection {
	return protocol.AuthenticatorSelection{
		RequireResidentKey: protocol.ResidentKeyRequired(),
		ResidentKey:        protocol.ResidentKeyRequirementRequired,
		UserVerification:   protocol.VerificationRequired,
	}
}

// sessionRequiringUserVerification overwrites the session's UserVerification
// flag to Required before the ceremony-finish call.
//
// Defends against a downgrade attack where the verifying parse runs against a
// session whose UserVerification was lowered after the begin step: even if a
// stale or tampered SessionData claims a weaker flag, the upstream library
// receives Required.
func sessionRequiringUserVerification(session webauthn.SessionData) webauthn.SessionData {
	session.UserVerification = protocol.VerificationRequired

	return session
}

// enforcedTimeout produces a TimeoutConfig that the upstream library actually
// honors. Without Enforce=true the library treats the duration as advisory.
func enforcedTimeout(timeout time.Duration) webauthn.TimeoutConfig {
	return webauthn.TimeoutConfig{
		Enforce:    true,
		Timeout:    timeout,
		TimeoutUVD: timeout,
	}
}

// registrationTimeout returns the configured registration ceremony timeout
// or the package default when unset.
func registrationTimeout(config Config) time.Duration {
	if config.RegistrationTimeout != 0 {
		return config.RegistrationTimeout
	}

	return defaultRegistrationTimeout
}

// loginTimeout returns the configured login ceremony timeout or the package
// default when unset.
func loginTimeout(config Config) time.Duration {
	if config.LoginTimeout != 0 {
		return config.LoginTimeout
	}

	return defaultLoginTimeout
}

// identityForCredential derives the authkit.Identity that names the verified
// passkey ceremony output: Provider scoped to the relying party, Subject as
// base64url(userHandle), CredentialID as base64url(credentialID).
func identityForCredential(rpID string, userHandle []byte, credentialID []byte) authkit.Identity {
	return authkit.Identity{
		Provider:     providerPrefix + rpID,
		Subject:      base64.RawURLEncoding.EncodeToString(userHandle),
		CredentialID: base64.RawURLEncoding.EncodeToString(credentialID),
	}
}

// credentialIDString renders credentialID as the base64url form used in
// authkit identity subjects and error messages.
func credentialIDString(credentialID []byte) string {
	return base64.RawURLEncoding.EncodeToString(credentialID)
}
