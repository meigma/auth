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

type creationParser func([]byte) (*protocol.ParsedCredentialCreationData, error)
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

func passkeyAuthenticatorSelection() protocol.AuthenticatorSelection {
	return protocol.AuthenticatorSelection{
		RequireResidentKey: protocol.ResidentKeyRequired(),
		ResidentKey:        protocol.ResidentKeyRequirementRequired,
		UserVerification:   protocol.VerificationRequired,
	}
}

func sessionRequiringUserVerification(session webauthn.SessionData) webauthn.SessionData {
	session.UserVerification = protocol.VerificationRequired

	return session
}

func enforcedTimeout(timeout time.Duration) webauthn.TimeoutConfig {
	return webauthn.TimeoutConfig{
		Enforce:    true,
		Timeout:    timeout,
		TimeoutUVD: timeout,
	}
}

func registrationTimeout(config Config) time.Duration {
	if config.RegistrationTimeout != 0 {
		return config.RegistrationTimeout
	}

	return defaultRegistrationTimeout
}

func loginTimeout(config Config) time.Duration {
	if config.LoginTimeout != 0 {
		return config.LoginTimeout
	}

	return defaultLoginTimeout
}

func identityForCredential(rpID string, userHandle []byte, credentialID []byte) authkit.Identity {
	return authkit.Identity{
		Provider:     providerPrefix + rpID,
		Subject:      base64.RawURLEncoding.EncodeToString(userHandle),
		CredentialID: base64.RawURLEncoding.EncodeToString(credentialID),
	}
}

func credentialIDString(credentialID []byte) string {
	return base64.RawURLEncoding.EncodeToString(credentialID)
}
