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

func newFakeAPITokens() *fakeAPITokens {
	return &fakeAPITokens{}
}

// newManagementService composes a Service wired entirely against a real memory.Store and
// apikey.Service. Used only by the two integration anchors in service_test.go.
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

// fakeAPITokens implements the package-local management.APITokens port plus the
// apikey.TokenMetadataLister sub-package port. Both stay hand-rolled per the project's
// mockery pattern (root-package ports only).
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
