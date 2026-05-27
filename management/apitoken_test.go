package management_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/management"
	"github.com/meigma/authkit/proof/apikey"
)

func TestServiceIssueAPITokenIssuesForExistingPrincipal(t *testing.T) {
	now := fixedTime()
	expiresAt := now.Add(time.Hour)
	apiTokens := newFakeAPITokens()
	apiTokens.issued = apikey.IssuedToken{
		ID:        testTokenID,
		Plaintext: testTokenSecret,
		ExpiresAt: expiresAt,
	}
	principals := newFakePrincipalCreator()
	principals.principal = authkit.Principal{
		ID:          testPrincipalID,
		Kind:        authkit.PrincipalKindService,
		DisplayName: testPrincipalName,
	}
	service := newService(t, principals, newFakeIdentityLinker(), apiTokens)
	req := management.IssueAPITokenRequest{
		PrincipalID: testPrincipalID,
		Name:        testTokenName,
		ExpiresAt:   expiresAt,
	}

	issued, err := service.IssueAPIToken(context.Background(), req)

	require.NoError(t, err)
	assert.Equal(t, []string{testPrincipalID}, principals.findIDs)
	assert.Equal(t, []apikey.IssueRequest{{
		PrincipalID: testPrincipalID,
		Name:        testTokenName,
		ExpiresAt:   expiresAt,
	}}, apiTokens.issueRequests)
	assert.Equal(t, management.IssuedAPIToken{
		ID:          testTokenID,
		PrincipalID: testPrincipalID,
		Plaintext:   testTokenSecret,
		ExpiresAt:   expiresAt,
	}, issued)
}

func TestServiceIssueAPITokenRejectsMissingPrincipal(t *testing.T) {
	principals := newFakePrincipalCreator()
	principals.err = authkit.ErrPrincipalNotFound
	apiTokens := newFakeAPITokens()
	service := newService(t, principals, newFakeIdentityLinker(), apiTokens)

	issued, err := service.IssueAPIToken(context.Background(), management.IssueAPITokenRequest{
		PrincipalID: testPrincipalID,
		ExpiresAt:   fixedTime().Add(time.Hour),
	})

	require.ErrorIs(t, err, authkit.ErrPrincipalNotFound)
	assert.Empty(t, issued)
	assert.Equal(t, []string{testPrincipalID}, principals.findIDs)
	assert.Empty(t, apiTokens.issueRequests)
}

func TestServiceIssueAPITokenReturnsIssueErrorWithoutLinkingIdentity(t *testing.T) {
	issueErr := errors.New("issue failed")
	apiTokens := newFakeAPITokens()
	apiTokens.issueErr = issueErr
	linker := newFakeIdentityLinker()
	principals := newFakePrincipalCreator()
	principals.principal = authkit.Principal{ID: testPrincipalID}
	service := newService(t, principals, linker, apiTokens)

	issued, err := service.IssueAPIToken(context.Background(), management.IssueAPITokenRequest{
		PrincipalID: testPrincipalID,
		ExpiresAt:   fixedTime().Add(time.Hour),
	})

	require.ErrorIs(t, err, issueErr)
	assert.Empty(t, issued)
	assert.Empty(t, linker.requests)
	assert.Empty(t, apiTokens.revokedIDs)
}

func TestServiceRevokeAPIToken(t *testing.T) {
	apiTokens := newFakeAPITokens()
	service := newService(t, newFakePrincipalCreator(), newFakeIdentityLinker(), apiTokens)

	err := service.RevokeAPIToken(context.Background(), testTokenID)

	require.NoError(t, err)
	assert.Equal(t, []string{testTokenID}, apiTokens.revokedIDs)
}

func TestServiceRevokeAPITokenReturnsError(t *testing.T) {
	revokeErr := errors.New("revoke failed")
	apiTokens := newFakeAPITokens()
	apiTokens.revokeErr = revokeErr
	service := newService(t, newFakePrincipalCreator(), newFakeIdentityLinker(), apiTokens)

	err := service.RevokeAPIToken(context.Background(), testTokenID)

	require.ErrorIs(t, err, revokeErr)
}

func TestServiceListPrincipalAPITokenMetadata(t *testing.T) {
	apiTokens := newFakeAPITokens()
	apiTokens.metadata = []apikey.TokenMetadata{{
		ID:          testTokenID,
		PrincipalID: testPrincipalID,
		Name:        testTokenName,
		ExpiresAt:   fixedTime().Add(time.Hour),
	}}
	service := management.NewService(management.Options{
		APITokenMetadataLister: apiTokens,
	})

	tokens, err := service.ListPrincipalAPITokenMetadata(context.Background(), testPrincipalID)

	require.NoError(t, err)
	assert.Equal(t, apiTokens.metadata, tokens)
	assert.Equal(t, []string{testPrincipalID}, apiTokens.metadataPrincipalIDs)
}
