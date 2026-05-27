package management

import (
	"github.com/meigma/authkit"
	"github.com/meigma/authkit/proof/apikey"
)

// Options configures a Service.
type Options struct {
	// PrincipalCreator creates internal principals.
	PrincipalCreator authkit.PrincipalCreator

	// PrincipalFinder finds internal principals.
	PrincipalFinder authkit.PrincipalFinder

	// PrincipalLister lists internal principals.
	PrincipalLister authkit.PrincipalLister

	// RoleCreator creates local roles.
	RoleCreator authkit.RoleCreator

	// RoleActionGranter grants authorization actions to roles.
	RoleActionGranter authkit.RoleActionGranter

	// PrincipalRoleAssigner assigns principals to roles.
	PrincipalRoleAssigner authkit.PrincipalRoleAssigner

	// PrincipalRoleUnassigner removes principals from roles.
	PrincipalRoleUnassigner authkit.PrincipalRoleUnassigner

	// PrincipalRoleAssignmentLister lists role assignments for principals.
	PrincipalRoleAssignmentLister authkit.PrincipalRoleAssignmentLister

	// ProvisioningRuleCreator creates provisioning rules.
	ProvisioningRuleCreator authkit.ProvisioningRuleCreator

	// ProvisioningRuleUpdater updates provisioning rules.
	ProvisioningRuleUpdater authkit.ProvisioningRuleUpdater

	// ProvisioningRuleDeleter deletes provisioning rules.
	ProvisioningRuleDeleter authkit.ProvisioningRuleDeleter

	// ProvisioningRuleFinder finds provisioning rules.
	ProvisioningRuleFinder authkit.ProvisioningRuleFinder

	// ProvisioningRuleLister lists provisioning rules.
	ProvisioningRuleLister authkit.ProvisioningRuleLister

	// IdentityLinker links external identities to internal principals.
	IdentityLinker authkit.IdentityLinker

	// APITokens issues and revokes API tokens.
	APITokens APITokens

	// APITokenMetadataLister lists API-token metadata.
	APITokenMetadataLister apikey.TokenMetadataLister
}

// Service composes common authkit management operations into a single facade for app-owned setup
// flows (CLIs, seed scripts, migrations, admin handlers). Options accepts a sparse set of ports;
// each method validates the ports it needs and returns an error when one is missing.
type Service struct {
	principalCreator        authkit.PrincipalCreator
	principalFinder         authkit.PrincipalFinder
	principalLister         authkit.PrincipalLister
	roleCreator             authkit.RoleCreator
	roleActionGranter       authkit.RoleActionGranter
	principalRoleAssigner   authkit.PrincipalRoleAssigner
	principalRoleUnassigner authkit.PrincipalRoleUnassigner
	roleAssignmentLister    authkit.PrincipalRoleAssignmentLister
	provisioningRuleCreator authkit.ProvisioningRuleCreator
	provisioningRuleUpdater authkit.ProvisioningRuleUpdater
	provisioningRuleDeleter authkit.ProvisioningRuleDeleter
	provisioningRuleFinder  authkit.ProvisioningRuleFinder
	provisioningRuleLister  authkit.ProvisioningRuleLister
	identityLinker          authkit.IdentityLinker
	apiTokens               APITokens
	apiTokenMetadataLister  apikey.TokenMetadataLister
}

// NewService constructs a management service from opts.
func NewService(opts Options) *Service {
	return &Service{
		principalCreator:        opts.PrincipalCreator,
		principalFinder:         opts.PrincipalFinder,
		principalLister:         opts.PrincipalLister,
		roleCreator:             opts.RoleCreator,
		roleActionGranter:       opts.RoleActionGranter,
		principalRoleAssigner:   opts.PrincipalRoleAssigner,
		principalRoleUnassigner: opts.PrincipalRoleUnassigner,
		roleAssignmentLister:    opts.PrincipalRoleAssignmentLister,
		provisioningRuleCreator: opts.ProvisioningRuleCreator,
		provisioningRuleUpdater: opts.ProvisioningRuleUpdater,
		provisioningRuleDeleter: opts.ProvisioningRuleDeleter,
		provisioningRuleFinder:  opts.ProvisioningRuleFinder,
		provisioningRuleLister:  opts.ProvisioningRuleLister,
		identityLinker:          opts.IdentityLinker,
		apiTokens:               opts.APITokens,
		apiTokenMetadataLister:  opts.APITokenMetadataLister,
	}
}
