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

func TestServiceLinkIdentity(t *testing.T) {
	want := authkit.ExternalIdentity{
		Provider:    testProvider,
		Subject:     testSubject,
		PrincipalID: testPrincipalID,
	}
	req := authkit.LinkIdentityRequest(want)
	linker := authkitmocks.NewIdentityLinker(t)
	linker.EXPECT().LinkIdentity(mock.Anything, req).Return(want, nil)
	service := management.NewService(management.Options{IdentityLinker: linker})

	identity, err := service.LinkIdentity(context.Background(), req)

	require.NoError(t, err)
	assert.Equal(t, want, identity)
}
