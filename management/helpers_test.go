package management_test

import (
	"context"
	"testing"
	"time"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/management"
	"github.com/meigma/authkit/proof/apikey"
	"github.com/meigma/authkit/store/memory"
)

const (
	testPrincipalID   = "principal_1"
	testTokenID       = "token_1"
	testTokenName     = "deploy token"
	testTokenSecret   = "ak_token_1_secret"
	testProvider      = "oidc"
	testSubject       = "user-123"
	testPrincipalName = "deploy service"
)

func newService(
	t *testing.T,
	principals principalStore,
	linker authkit.IdentityLinker,
	apiTokens management.APITokens,
) *management.Service {
	t.Helper()

	return newServiceWithRoles(t, principals, newFakeRoleStore(), linker, apiTokens)
}

func newServiceWithRoles(
	t *testing.T,
	principals principalStore,
	roles roleStore,
	linker authkit.IdentityLinker,
	apiTokens management.APITokens,
) *management.Service {
	t.Helper()

	service := management.NewService(management.Options{
		PrincipalCreator:              principals,
		PrincipalFinder:               principals,
		RoleCreator:                   roles,
		RoleActionGranter:             roles,
		PrincipalRoleAssigner:         roles,
		PrincipalRoleUnassigner:       roles,
		PrincipalRoleAssignmentLister: roles,
		IdentityLinker:                linker,
		APITokens:                     apiTokens,
	})

	return service
}

func newServiceWithProvisioningRules(
	t *testing.T,
	principals principalStore,
	roles roleStore,
	rules provisioningRuleStore,
	linker authkit.IdentityLinker,
	apiTokens management.APITokens,
) *management.Service {
	t.Helper()

	service := management.NewService(management.Options{
		PrincipalCreator:              principals,
		PrincipalFinder:               principals,
		RoleCreator:                   roles,
		RoleActionGranter:             roles,
		PrincipalRoleAssigner:         roles,
		PrincipalRoleUnassigner:       roles,
		PrincipalRoleAssignmentLister: roles,
		ProvisioningRuleCreator:       rules,
		ProvisioningRuleUpdater:       rules,
		ProvisioningRuleDeleter:       rules,
		ProvisioningRuleFinder:        rules,
		ProvisioningRuleLister:        rules,
		IdentityLinker:                linker,
		APITokens:                     apiTokens,
	})

	return service
}

func newManagementService(
	t *testing.T,
	store *memory.Store,
	tokenService *apikey.Service,
) *management.Service {
	t.Helper()

	return management.NewService(management.Options{
		PrincipalCreator:              store,
		PrincipalFinder:               store,
		PrincipalLister:               store,
		RoleCreator:                   store,
		RoleActionGranter:             store,
		PrincipalRoleAssigner:         store,
		PrincipalRoleUnassigner:       store,
		PrincipalRoleAssignmentLister: store,
		ProvisioningRuleCreator:       store,
		ProvisioningRuleUpdater:       store,
		ProvisioningRuleDeleter:       store,
		ProvisioningRuleFinder:        store,
		ProvisioningRuleLister:        store,
		IdentityLinker:                store,
		APITokens:                     tokenService,
		APITokenMetadataLister:        store,
	})
}

type roleStore interface {
	authkit.RoleCreator
	authkit.RoleActionGranter
	authkit.PrincipalRoleAssigner
	authkit.PrincipalRoleUnassigner
	authkit.PrincipalRoleAssignmentLister
}

type principalStore interface {
	authkit.PrincipalCreator
	authkit.PrincipalFinder
}

type provisioningRuleStore interface {
	authkit.ProvisioningRuleCreator
	authkit.ProvisioningRuleUpdater
	authkit.ProvisioningRuleDeleter
	authkit.ProvisioningRuleFinder
	authkit.ProvisioningRuleLister
}

func newFakePrincipalCreator() *fakePrincipalCreator {
	return &fakePrincipalCreator{}
}

func newFakeIdentityLinker() *fakeIdentityLinker {
	return &fakeIdentityLinker{}
}

func newFakeRoleStore() *fakeRoleStore {
	return &fakeRoleStore{}
}

func newFakeProvisioningRuleStore() *fakeProvisioningRuleStore {
	return &fakeProvisioningRuleStore{}
}

func newFakeAPITokens() *fakeAPITokens {
	return &fakeAPITokens{}
}

func fixedTime() time.Time {
	return time.Date(2026, time.May, 8, 12, 0, 0, 0, time.UTC)
}

func provisioningRule() authkit.ProvisioningRule {
	return authkit.ProvisioningRule{
		ID:            "engineering-readers",
		DisplayName:   "Engineering readers",
		Provider:      "https://issuer.example",
		Condition:     `hasAny(claims.groups, ["/engineering"])`,
		AssignRoleIDs: []string{"notes-reader"},
		Enabled:       true,
	}
}

type fakePrincipalCreator struct {
	requests   []authkit.CreatePrincipalRequest
	findIDs    []string
	listCalls  int
	principal  authkit.Principal
	principals []authkit.Principal
	err        error
}

func (f *fakePrincipalCreator) CreatePrincipal(
	_ context.Context,
	req authkit.CreatePrincipalRequest,
) (authkit.Principal, error) {
	f.requests = append(f.requests, req)
	if f.err != nil {
		return authkit.Principal{}, f.err
	}

	return f.principal, nil
}

func (f *fakePrincipalCreator) FindPrincipal(_ context.Context, id string) (authkit.Principal, error) {
	f.findIDs = append(f.findIDs, id)
	if f.err != nil {
		return authkit.Principal{}, f.err
	}

	return f.principal, nil
}

func (f *fakePrincipalCreator) ListPrincipals(_ context.Context) ([]authkit.Principal, error) {
	f.listCalls++
	if f.err != nil {
		return nil, f.err
	}

	return f.principals, nil
}

type fakeIdentityLinker struct {
	requests []authkit.LinkIdentityRequest
	identity authkit.ExternalIdentity
	err      error
}

func (f *fakeIdentityLinker) LinkIdentity(
	_ context.Context,
	req authkit.LinkIdentityRequest,
) (authkit.ExternalIdentity, error) {
	f.requests = append(f.requests, req)
	if f.err != nil {
		return authkit.ExternalIdentity{}, f.err
	}

	return f.identity, nil
}

type fakeRoleStore struct {
	createRequests   []authkit.CreateRoleRequest
	grantRequests    []authkit.GrantRoleActionRequest
	assignRequests   []authkit.AssignPrincipalRoleRequest
	unassignRequests []authkit.UnassignPrincipalRoleRequest
	listPrincipalIDs []string
	role             authkit.Role
	assignments      []authkit.PrincipalRoleAssignment
	err              error
}

func (f *fakeRoleStore) CreateRole(
	_ context.Context,
	req authkit.CreateRoleRequest,
) (authkit.Role, error) {
	f.createRequests = append(f.createRequests, req)
	if f.err != nil {
		return authkit.Role{}, f.err
	}

	return f.role, nil
}

func (f *fakeRoleStore) GrantRoleAction(
	_ context.Context,
	req authkit.GrantRoleActionRequest,
) error {
	f.grantRequests = append(f.grantRequests, req)
	if f.err != nil {
		return f.err
	}

	return nil
}

func (f *fakeRoleStore) AssignPrincipalRole(
	_ context.Context,
	req authkit.AssignPrincipalRoleRequest,
) error {
	f.assignRequests = append(f.assignRequests, req)
	if f.err != nil {
		return f.err
	}

	return nil
}

func (f *fakeRoleStore) UnassignPrincipalRole(
	_ context.Context,
	req authkit.UnassignPrincipalRoleRequest,
) error {
	f.unassignRequests = append(f.unassignRequests, req)
	if f.err != nil {
		return f.err
	}

	return nil
}

func (f *fakeRoleStore) ListPrincipalRoleAssignments(
	_ context.Context,
	principalID string,
) ([]authkit.PrincipalRoleAssignment, error) {
	f.listPrincipalIDs = append(f.listPrincipalIDs, principalID)
	if f.err != nil {
		return nil, f.err
	}

	return f.assignments, nil
}

type fakeProvisioningRuleStore struct {
	createRequests []authkit.CreateProvisioningRuleRequest
	updateRequests []authkit.UpdateProvisioningRuleRequest
	deleteIDs      []string
	findIDs        []string
	listCalls      int
	rule           authkit.ProvisioningRule
	err            error
}

func (f *fakeProvisioningRuleStore) CreateProvisioningRule(
	_ context.Context,
	req authkit.CreateProvisioningRuleRequest,
) (authkit.ProvisioningRule, error) {
	f.createRequests = append(f.createRequests, req)
	if f.err != nil {
		return authkit.ProvisioningRule{}, f.err
	}

	return f.rule, nil
}

func (f *fakeProvisioningRuleStore) UpdateProvisioningRule(
	_ context.Context,
	req authkit.UpdateProvisioningRuleRequest,
) (authkit.ProvisioningRule, error) {
	f.updateRequests = append(f.updateRequests, req)
	if f.err != nil {
		return authkit.ProvisioningRule{}, f.err
	}

	return f.rule, nil
}

func (f *fakeProvisioningRuleStore) DeleteProvisioningRule(_ context.Context, id string) error {
	f.deleteIDs = append(f.deleteIDs, id)
	if f.err != nil {
		return f.err
	}

	return nil
}

func (f *fakeProvisioningRuleStore) FindProvisioningRule(
	_ context.Context,
	id string,
) (authkit.ProvisioningRule, error) {
	f.findIDs = append(f.findIDs, id)
	if f.err != nil {
		return authkit.ProvisioningRule{}, f.err
	}

	return f.rule, nil
}

func (f *fakeProvisioningRuleStore) ListProvisioningRules(
	context.Context,
) ([]authkit.ProvisioningRule, error) {
	f.listCalls++
	if f.err != nil {
		return nil, f.err
	}

	return []authkit.ProvisioningRule{f.rule}, nil
}

type fakeAPITokens struct {
	issueRequests        []apikey.IssueRequest
	issued               apikey.IssuedToken
	issueErr             error
	revokedIDs           []string
	revokeErr            error
	metadataPrincipalIDs []string
	metadata             []apikey.TokenMetadata
	metadataErr          error
}

func (f *fakeAPITokens) IssueToken(
	_ context.Context,
	req apikey.IssueRequest,
) (apikey.IssuedToken, error) {
	f.issueRequests = append(f.issueRequests, req)
	if f.issueErr != nil {
		return apikey.IssuedToken{}, f.issueErr
	}

	return f.issued, nil
}

func (f *fakeAPITokens) RevokeToken(_ context.Context, tokenID string) error {
	f.revokedIDs = append(f.revokedIDs, tokenID)
	if f.revokeErr != nil {
		return f.revokeErr
	}

	return nil
}

func (f *fakeAPITokens) ListPrincipalTokenMetadata(
	_ context.Context,
	principalID string,
) ([]apikey.TokenMetadata, error) {
	f.metadataPrincipalIDs = append(f.metadataPrincipalIDs, principalID)
	if f.metadataErr != nil {
		return nil, f.metadataErr
	}

	return f.metadata, nil
}
