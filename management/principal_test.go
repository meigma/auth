package management_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/management"
	authkitmocks "github.com/meigma/authkit/mocks/authkit"
)

func TestServiceCreatePrincipal(t *testing.T) {
	want := authkit.Principal{
		ID:          testPrincipalID,
		Kind:        authkit.PrincipalKindService,
		DisplayName: testPrincipalName,
	}
	req := authkit.CreatePrincipalRequest{
		Kind:        authkit.PrincipalKindService,
		DisplayName: testPrincipalName,
	}
	creator := authkitmocks.NewPrincipalCreator(t)
	creator.EXPECT().CreatePrincipal(mock.Anything, req).Return(want, nil)
	service := management.NewService(management.Options{PrincipalCreator: creator})

	principal, err := service.CreatePrincipal(context.Background(), req)

	require.NoError(t, err)
	assert.Equal(t, want, principal)
}

func TestServiceFindAndListPrincipals(t *testing.T) {
	want := authkit.Principal{
		ID:          testPrincipalID,
		Kind:        authkit.PrincipalKindService,
		DisplayName: testPrincipalName,
	}
	finder := authkitmocks.NewPrincipalFinder(t)
	finder.EXPECT().FindPrincipal(mock.Anything, testPrincipalID).Return(want, nil)
	lister := authkitmocks.NewPrincipalLister(t)
	lister.EXPECT().ListPrincipals(mock.Anything).Return([]authkit.Principal{want}, nil)
	service := management.NewService(management.Options{
		PrincipalFinder: finder,
		PrincipalLister: lister,
	})

	found, err := service.FindPrincipal(context.Background(), testPrincipalID)
	require.NoError(t, err)
	assert.Equal(t, want, found)

	listed, err := service.ListPrincipals(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []authkit.Principal{want}, listed)
}
