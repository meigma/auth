// Package storetest is the shared behavior suite that every authkit store
// adapter is expected to pass. It exercises principals, roles, provisioning
// rules, identity links, passkeys, API tokens, and OIDC provider trust so the
// memory and PostgreSQL adapters can be held to a single observable contract.
package storetest

import (
	"testing"
	"time"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/proof/apikey"
	"github.com/meigma/authkit/proof/oidc"
	"github.com/meigma/authkit/proof/passkey"
)

const (
	concurrentProvisionAttempts = 8
	listedTokenMetadataCount    = 2
	passkeyCredentialCount      = 2
	passkeyUpdatedSignCount     = 9
	secondTokenRevokeOffset     = 2 * time.Hour
	testAction                  = "notes:read"
	testProvider                = "oidc"
	testProvisioningRuleID      = "engineering-readers"
	testRoleID                  = "notes-reader"
	testSubject                 = "user-123"
	testDisplayName             = "Ada Lovelace"
)

// Store is the complete storage surface exercised by Run.
type Store interface {
	authkit.PrincipalCreator
	authkit.PrincipalFinder
	authkit.PrincipalLister
	authkit.RoleCreator
	authkit.RoleActionGranter
	authkit.PrincipalRoleAssigner
	authkit.PrincipalRoleUnassigner
	authkit.PrincipalRoleAssignmentLister
	authkit.PrincipalActionResolver
	authkit.ProvisioningRuleCreator
	authkit.ProvisioningRuleUpdater
	authkit.ProvisioningRuleDeleter
	authkit.ProvisioningRuleFinder
	authkit.ProvisioningRuleLister
	authkit.IdentityLinker
	authkit.IdentityProvisioner
	authkit.PrincipalResolver
	apikey.TokenStore
	apikey.TokenMetadataLister
	oidc.ProviderTrustStore
	passkey.Store
}

// Run runs the shared storage behavior suite against newStore.
//
// Each sub-suite owns one domain (principals, roles, provisioning rules,
// identities, passkeys, API tokens, OIDC providers) plus a cross-cutting
// context-cancellation sweep. Adding a new domain means adding a sub-suite and
// a call below.
func Run(t *testing.T, newStore func(t *testing.T) Store) {
	t.Helper()

	runPrincipalSuite(t, newStore)
	runRoleSuite(t, newStore)
	runProvisioningRuleSuite(t, newStore)
	runIdentitySuite(t, newStore)
	runPasskeySuite(t, newStore)
	runOIDCSuite(t, newStore)
	runTokenSuite(t, newStore)
	runContextCancellationSuite(t, newStore)
}
