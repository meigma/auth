package memory

import (
	"sync"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/proof/apikey"
	"github.com/meigma/authkit/proof/oidc"
	"github.com/meigma/authkit/proof/passkey"
)

const principalIDPrefix = "principal_"

// Store keeps principals, external identity links, API tokens, and OIDC
// provider trust in memory. A single Store implements every authkit storage
// port (see `internal/storetest.Store`); domain methods are split across
// sibling files in this package by domain (principal, role, provisioning,
// identity, oidc, token, passkey).
//
// All exported methods are safe for concurrent use. Reads take s.mu.RLock;
// writes take s.mu.Lock. Multi-write operations such as ProvisionIdentity and
// CreateRegistration hold the write lock for the full operation so partial
// state never escapes after a mid-flight error.
type Store struct {
	mu                           sync.RWMutex
	nextPrincipalNumber          int
	principals                   map[string]authkit.Principal
	roles                        map[string]authkit.Role
	roleActions                  map[string]map[string]struct{}
	principalRoles               map[string]map[string]struct{}
	provisioningRules            map[string]authkit.ProvisioningRule
	links                        map[identityKey]authkit.ExternalIdentity
	tokens                       map[string]apikey.StoredToken
	providers                    map[string]oidc.Provider
	passkeyUsersByPrincipal      map[passkeyPrincipalKey]passkey.User
	passkeyUsersByHandle         map[passkeyHandleKey]passkey.User
	passkeyCredentialsByID       map[passkeyCredentialKey]passkey.Credential
	passkeyCredentialIDsByHandle map[passkeyHandleKey]map[string]struct{}
}

// identityKey indexes external identity links by provider and subject.
type identityKey struct {
	provider string
	subject  string
}

// passkeyPrincipalKey indexes passkey users by relying-party ID and the
// authkit principal that owns the passkey credentials.
type passkeyPrincipalKey struct {
	rpID        string
	principalID string
}

// passkeyHandleKey indexes passkey users by relying-party ID and WebAuthn
// user handle. The handle is stored as a string for map-keying only; treat it
// as opaque bytes everywhere else.
type passkeyHandleKey struct {
	rpID   string
	handle string
}

// passkeyCredentialKey indexes passkey credentials by relying-party ID and
// credential ID.
type passkeyCredentialKey struct {
	rpID         string
	credentialID string
}

// NewStore creates an empty in-memory store. The returned store is ready for
// concurrent use and implements every authkit storage port satisfied in
// `internal/storetest.Store`.
func NewStore() *Store {
	return &Store{
		nextPrincipalNumber:          1,
		principals:                   make(map[string]authkit.Principal),
		roles:                        make(map[string]authkit.Role),
		roleActions:                  make(map[string]map[string]struct{}),
		principalRoles:               make(map[string]map[string]struct{}),
		provisioningRules:            make(map[string]authkit.ProvisioningRule),
		links:                        make(map[identityKey]authkit.ExternalIdentity),
		tokens:                       make(map[string]apikey.StoredToken),
		providers:                    make(map[string]oidc.Provider),
		passkeyUsersByPrincipal:      make(map[passkeyPrincipalKey]passkey.User),
		passkeyUsersByHandle:         make(map[passkeyHandleKey]passkey.User),
		passkeyCredentialsByID:       make(map[passkeyCredentialKey]passkey.Credential),
		passkeyCredentialIDsByHandle: make(map[passkeyHandleKey]map[string]struct{}),
	}
}
