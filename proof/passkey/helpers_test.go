package passkey

import (
	"context"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
)

const (
	testRPID        = "example.test"
	testPrincipalID = "principal_123"
)

func newTestService(t *testing.T, store Store, rp *fakeRelyingParty) *Service {
	t.Helper()

	service, err := newService(store, testConfig(), rp)
	require.NoError(t, err)

	return service
}

func testConfig() Config {
	return Config{
		RPID:          testRPID,
		RPDisplayName: "Authkit Test",
		RPOrigins:     []string{"https://example.test"},
	}
}

func testUser() User {
	return User{
		RPID:        testRPID,
		PrincipalID: testPrincipalID,
		Handle:      []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
		Name:        "ada@example.test",
		DisplayName: "Ada Lovelace",
	}
}

func testCredential(user User) Credential {
	credentialID := []byte("credential-1")

	return Credential{
		RPID:         user.RPID,
		PrincipalID:  user.PrincipalID,
		UserHandle:   user.Handle,
		CredentialID: credentialID,
		WebAuthn: webauthn.Credential{
			ID:        credentialID,
			PublicKey: []byte("public-key"),
		},
	}
}

type fakeRelyingParty struct {
	creation            *protocol.CredentialCreation
	registrationSession *webauthn.SessionData
	registrationUser    webauthn.User

	createdCredential       *webauthn.Credential
	createCredentialUser    webauthn.User
	createCredentialSession webauthn.SessionData
	createCredentialErr     error

	assertion    *protocol.CredentialAssertion
	loginSession *webauthn.SessionData

	validateUserHandle    []byte
	validatedHandlerUser  webauthn.User
	validatedCredential   *webauthn.Credential
	validateSession       webauthn.SessionData
	validateCredentialErr error
}

func newFakeRelyingParty() *fakeRelyingParty {
	return &fakeRelyingParty{
		creation:            &protocol.CredentialCreation{},
		registrationSession: &webauthn.SessionData{Challenge: "registration-challenge"},
		assertion:           &protocol.CredentialAssertion{},
		loginSession:        &webauthn.SessionData{Challenge: "login-challenge"},
	}
}

func (f *fakeRelyingParty) BeginRegistration(
	user webauthn.User,
	opts ...webauthn.RegistrationOption,
) (*protocol.CredentialCreation, *webauthn.SessionData, error) {
	f.registrationUser = user
	for _, opt := range opts {
		opt(&f.creation.Response)
	}
	session := *f.registrationSession
	session.UserVerification = f.creation.Response.AuthenticatorSelection.UserVerification
	f.registrationSession = &session

	return f.creation, f.registrationSession, nil
}

func (f *fakeRelyingParty) CreateCredential(
	user webauthn.User,
	session webauthn.SessionData,
	_ *protocol.ParsedCredentialCreationData,
) (*webauthn.Credential, error) {
	f.createCredentialUser = user
	f.createCredentialSession = session
	if f.createCredentialErr != nil {
		return nil, f.createCredentialErr
	}

	return f.createdCredential, nil
}

func (f *fakeRelyingParty) BeginDiscoverableLogin(
	opts ...webauthn.LoginOption,
) (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	for _, opt := range opts {
		opt(&f.assertion.Response)
	}
	session := *f.loginSession
	session.UserVerification = f.assertion.Response.UserVerification
	f.loginSession = &session

	return f.assertion, f.loginSession, nil
}

func (f *fakeRelyingParty) ValidatePasskeyLogin(
	handler webauthn.DiscoverableUserHandler,
	session webauthn.SessionData,
	_ *protocol.ParsedCredentialAssertionData,
) (webauthn.User, *webauthn.Credential, error) {
	f.validateSession = session
	if f.validateCredentialErr != nil {
		return nil, nil, f.validateCredentialErr
	}

	user, err := handler([]byte("credential-1"), f.validateUserHandle)
	if err != nil {
		return nil, nil, err
	}
	f.validatedHandlerUser = user

	return user, f.validatedCredential, nil
}

type fakeStore struct {
	usersByPrincipal map[string]User
	usersByHandle    map[string]User
	credentials      map[string][]Credential
	links            map[string]authkit.ExternalIdentity

	createdRegistrations []Registration
	updatedCredential    *Credential
	calls                []string

	createRegistrationErr    error
	createRegistrationResult func(RegistrationResult) RegistrationResult
	updateCredentialErr      error
	findUserByHandleErr      error
	resolveIdentityErr       error
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		usersByPrincipal: make(map[string]User),
		usersByHandle:    make(map[string]User),
		credentials:      make(map[string][]Credential),
		links:            make(map[string]authkit.ExternalIdentity),
	}
}

func (s *fakeStore) ResolveIdentity(
	_ context.Context,
	identity authkit.Identity,
) (*authkit.Principal, error) {
	if s.resolveIdentityErr != nil {
		return nil, s.resolveIdentityErr
	}

	link, ok := s.links[identityKey(identity.Provider, identity.Subject)]
	if !ok {
		return nil, authkit.ErrUnresolvedIdentity
	}

	return &authkit.Principal{
		ID: link.PrincipalID,
	}, nil
}

func (s *fakeStore) FindUserByPrincipal(_ context.Context, rpID string, principalID string) (User, error) {
	user, ok := s.usersByPrincipal[rpID+"\x00"+principalID]
	if !ok {
		return User{}, ErrUserNotFound
	}

	return cloneUser(user), nil
}

func (s *fakeStore) FindUserByHandle(_ context.Context, rpID string, handle []byte) (User, error) {
	if s.findUserByHandleErr != nil {
		return User{}, s.findUserByHandleErr
	}

	user, ok := s.usersByHandle[handleKey(rpID, handle)]
	if !ok {
		return User{}, ErrUserNotFound
	}

	return cloneUser(user), nil
}

func (s *fakeStore) ListCredentials(_ context.Context, rpID string, userHandle []byte) ([]Credential, error) {
	return cloneCredentials(s.credentials[handleKey(rpID, userHandle)]), nil
}

func (s *fakeStore) CreateRegistration(
	_ context.Context,
	registration Registration,
) (RegistrationResult, error) {
	s.calls = append(s.calls, "createRegistration")
	if s.createRegistrationErr != nil {
		return RegistrationResult{}, s.createRegistrationErr
	}

	cloned := cloneRegistration(registration)
	s.createdRegistrations = append(s.createdRegistrations, cloned)
	s.putUser(cloned.User)
	s.putCredential(cloned.Credential)
	link := authkit.ExternalIdentity{
		Provider:    cloned.Identity.Provider,
		Subject:     cloned.Identity.Subject,
		PrincipalID: cloned.User.PrincipalID,
	}
	s.links[identityKey(link.Provider, link.Subject)] = link

	result := RegistrationResult{
		User:       cloneUser(cloned.User),
		Credential: cloneCredential(cloned.Credential),
		Link:       link,
	}
	if s.createRegistrationResult != nil {
		result = s.createRegistrationResult(result)
	}

	return result, nil
}

func (s *fakeStore) UpdateCredentialAfterLogin(_ context.Context, credential Credential) error {
	if s.updateCredentialErr != nil {
		return s.updateCredentialErr
	}

	clone := cloneCredential(credential)
	s.updatedCredential = &clone

	return nil
}

func (s *fakeStore) putUser(user User) {
	cloned := cloneUser(user)
	s.usersByPrincipal[cloned.RPID+"\x00"+cloned.PrincipalID] = cloned
	s.usersByHandle[handleKey(cloned.RPID, cloned.Handle)] = cloned
}

func (s *fakeStore) putCredential(credential Credential) {
	cloned := cloneCredential(credential)
	key := handleKey(cloned.RPID, cloned.UserHandle)
	s.credentials[key] = append(s.credentials[key], cloned)
}

func (s *fakeStore) putLink(identity authkit.Identity, principalID string) {
	s.links[identityKey(identity.Provider, identity.Subject)] = authkit.ExternalIdentity{
		Provider:    identity.Provider,
		Subject:     identity.Subject,
		PrincipalID: principalID,
	}
}

func handleKey(rpID string, handle []byte) string {
	return rpID + "\x00" + string(handle)
}

func identityKey(provider string, subject string) string {
	return provider + "\x00" + subject
}
