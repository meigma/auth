package management_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
)

func TestServiceLinkIdentity(t *testing.T) {
	linker := newFakeIdentityLinker()
	linker.identity = authkit.ExternalIdentity{
		Provider:    testProvider,
		Subject:     testSubject,
		PrincipalID: testPrincipalID,
	}
	service := newService(t, newFakePrincipalCreator(), linker, newFakeAPITokens())
	req := authkit.LinkIdentityRequest(linker.identity)

	identity, err := service.LinkIdentity(context.Background(), req)

	require.NoError(t, err)
	assert.Equal(t, linker.identity, identity)
	assert.Equal(t, []authkit.LinkIdentityRequest{req}, linker.requests)
}
