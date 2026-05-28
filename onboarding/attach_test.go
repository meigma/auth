package onboarding_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/onboarding"
)

func TestAttachIdentityValidatesRequest(t *testing.T) {
	attacher := onboarding.NewAttacher(newFakePrincipalFinder(), newFakeIdentityLinker())

	tests := []struct {
		name string
		req  onboarding.AttachIdentityRequest
		want string
	}{
		{
			name: "missing identity provider",
			req: onboarding.AttachIdentityRequest{
				Identity: authkit.Identity{
					Subject: testSubject,
				},
				PrincipalID: testPrincipalID,
			},
			want: "onboarding: identity provider is required",
		},
		{
			name: "missing identity subject",
			req: onboarding.AttachIdentityRequest{
				Identity: authkit.Identity{
					Provider: testProvider,
				},
				PrincipalID: testPrincipalID,
			},
			want: "onboarding: identity subject is required",
		},
		{
			name: "missing principal ID",
			req: onboarding.AttachIdentityRequest{
				Identity: verifiedIdentity(),
			},
			want: "onboarding: principal ID is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := attacher.AttachIdentity(context.Background(), tt.req)

			require.EqualError(t, err, tt.want)
			assert.Empty(t, result)
		})
	}
}

func TestAttachIdentityFindsPrincipalThenLinksIdentity(t *testing.T) {
	finder := newFakePrincipalFinder()
	linker := newFakeIdentityLinker()
	attacher := onboarding.NewAttacher(finder, linker)
	req := attachRequest()

	result, err := attacher.AttachIdentity(context.Background(), req)

	require.NoError(t, err)
	assert.Equal(t, finder.principal, result.Principal)
	assert.Equal(t, linker.link, result.Link)
	assert.Equal(t, []string{testPrincipalID}, finder.findIDs)
	assert.Equal(t, []authkit.LinkIdentityRequest{
		{
			Provider:    testProvider,
			Subject:     testSubject,
			PrincipalID: testPrincipalID,
		},
	}, linker.requests)
}

func TestAttachIdentityPropagatesPrincipalNotFound(t *testing.T) {
	finder := newFakePrincipalFinder()
	finder.err = authkit.ErrPrincipalNotFound
	linker := newFakeIdentityLinker()
	attacher := onboarding.NewAttacher(finder, linker)

	result, err := attacher.AttachIdentity(context.Background(), attachRequest())

	require.ErrorIs(t, err, authkit.ErrPrincipalNotFound)
	assert.Empty(t, result)
	assert.Empty(t, linker.requests)
}

func TestAttachIdentityPropagatesLinkConflict(t *testing.T) {
	linker := newFakeIdentityLinker()
	linker.err = errLinkConflict
	attacher := onboarding.NewAttacher(newFakePrincipalFinder(), linker)

	result, err := attacher.AttachIdentity(context.Background(), attachRequest())

	require.ErrorIs(t, err, errLinkConflict)
	assert.Empty(t, result)
}

func TestAttacherPropagatesContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	attacher := onboarding.NewAttacher(newFakePrincipalFinder(), newFakeIdentityLinker())

	_, err := attacher.AttachIdentity(ctx, attachRequest())

	require.ErrorIs(t, err, context.Canceled)
}
