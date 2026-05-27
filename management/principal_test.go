package management_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/management"
)

func TestServiceCreatePrincipal(t *testing.T) {
	creator := newFakePrincipalCreator()
	creator.principal = authkit.Principal{
		ID:          testPrincipalID,
		Kind:        authkit.PrincipalKindService,
		DisplayName: testPrincipalName,
	}
	service := newService(t, creator, newFakeIdentityLinker(), newFakeAPITokens())
	req := authkit.CreatePrincipalRequest{
		Kind:        authkit.PrincipalKindService,
		DisplayName: testPrincipalName,
	}

	principal, err := service.CreatePrincipal(context.Background(), req)

	require.NoError(t, err)
	assert.Equal(t, creator.principal, principal)
	assert.Equal(t, []authkit.CreatePrincipalRequest{req}, creator.requests)
}

func TestServiceFindAndListPrincipals(t *testing.T) {
	principals := newFakePrincipalCreator()
	principals.principal = authkit.Principal{
		ID:          testPrincipalID,
		Kind:        authkit.PrincipalKindService,
		DisplayName: testPrincipalName,
	}
	principals.principals = []authkit.Principal{principals.principal}
	service := management.NewService(management.Options{
		PrincipalFinder: principals,
		PrincipalLister: principals,
	})

	found, err := service.FindPrincipal(context.Background(), testPrincipalID)
	require.NoError(t, err)
	assert.Equal(t, principals.principal, found)
	assert.Equal(t, []string{testPrincipalID}, principals.findIDs)

	listed, err := service.ListPrincipals(context.Background())
	require.NoError(t, err)
	assert.Equal(t, principals.principals, listed)
	assert.Equal(t, 1, principals.listCalls)
}
