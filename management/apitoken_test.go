package management_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/management"
	authkitmocks "github.com/meigma/authkit/mocks/authkit"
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
	principal := authkit.Principal{
		ID:          testPrincipalID,
		Kind:        authkit.PrincipalKindService,
		DisplayName: testPrincipalName,
	}
	finder := authkitmocks.NewPrincipalFinder(t)
	finder.EXPECT().FindPrincipal(mock.Anything, testPrincipalID).Return(principal, nil)
	service := management.NewService(management.Options{
		PrincipalFinder: finder,
		APITokens:       apiTokens,
	})
	req := management.IssueAPITokenRequest{
		PrincipalID: testPrincipalID,
		Name:        testTokenName,
		ExpiresAt:   expiresAt,
	}

	issued, err := service.IssueAPIToken(context.Background(), req)

	require.NoError(t, err)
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
	apiTokens := newFakeAPITokens()
	finder := authkitmocks.NewPrincipalFinder(t)
	finder.EXPECT().
		FindPrincipal(mock.Anything, testPrincipalID).
		Return(authkit.Principal{}, authkit.ErrPrincipalNotFound)
	service := management.NewService(management.Options{
		PrincipalFinder: finder,
		APITokens:       apiTokens,
	})

	issued, err := service.IssueAPIToken(context.Background(), management.IssueAPITokenRequest{
		PrincipalID: testPrincipalID,
		ExpiresAt:   fixedTime().Add(time.Hour),
	})

	require.ErrorIs(t, err, authkit.ErrPrincipalNotFound)
	assert.Empty(t, issued)
	assert.Empty(t, apiTokens.issueRequests)
}

func TestServiceIssueAPITokenReturnsIssueErrorWithoutLinkingIdentity(t *testing.T) {
	issueErr := errors.New("issue failed")
	apiTokens := newFakeAPITokens()
	apiTokens.issueErr = issueErr
	finder := authkitmocks.NewPrincipalFinder(t)
	finder.EXPECT().
		FindPrincipal(mock.Anything, testPrincipalID).
		Return(authkit.Principal{ID: testPrincipalID}, nil)
	service := management.NewService(management.Options{
		PrincipalFinder: finder,
		APITokens:       apiTokens,
	})

	issued, err := service.IssueAPIToken(context.Background(), management.IssueAPITokenRequest{
		PrincipalID: testPrincipalID,
		ExpiresAt:   fixedTime().Add(time.Hour),
	})

	require.ErrorIs(t, err, issueErr)
	assert.Empty(t, issued)
	assert.Empty(t, apiTokens.revokedIDs)
}

func TestServiceRevokeAPIToken(t *testing.T) {
	apiTokens := newFakeAPITokens()
	service := management.NewService(management.Options{APITokens: apiTokens})

	err := service.RevokeAPIToken(context.Background(), testTokenID)

	require.NoError(t, err)
	assert.Equal(t, []string{testTokenID}, apiTokens.revokedIDs)
}

func TestServiceRevokeAPITokenReturnsError(t *testing.T) {
	revokeErr := errors.New("revoke failed")
	apiTokens := newFakeAPITokens()
	apiTokens.revokeErr = revokeErr
	service := management.NewService(management.Options{APITokens: apiTokens})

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
