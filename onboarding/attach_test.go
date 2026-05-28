package onboarding_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	authkitmocks "github.com/meigma/authkit/mocks/authkit"
	"github.com/meigma/authkit/onboarding"
)

func TestAttachIdentityValidatesRequest(t *testing.T) {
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
			// Mocks pass through unused — a stray port call would panic the test.
			finder := authkitmocks.NewPrincipalFinder(t)
			linker := authkitmocks.NewIdentityLinker(t)
			attacher := onboarding.NewAttacher(finder, linker)

			result, err := attacher.AttachIdentity(context.Background(), tt.req)

			require.EqualError(t, err, tt.want)
			assert.Empty(t, result)
		})
	}
}

func TestAttachIdentityFindsPrincipalThenLinksIdentity(t *testing.T) {
	finder := authkitmocks.NewPrincipalFinder(t)
	finder.EXPECT().FindPrincipal(mock.Anything, testPrincipalID).Return(testPrincipal(), nil)
	linker := authkitmocks.NewIdentityLinker(t)
	linker.EXPECT().LinkIdentity(mock.Anything, authkit.LinkIdentityRequest{
		Provider:    testProvider,
		Subject:     testSubject,
		PrincipalID: testPrincipalID,
	}).Return(testLink(), nil)
	attacher := onboarding.NewAttacher(finder, linker)

	result, err := attacher.AttachIdentity(context.Background(), attachRequest())

	require.NoError(t, err)
	assert.Equal(t, testPrincipal(), result.Principal)
	assert.Equal(t, testLink(), result.Link)
}

func TestAttachIdentityPropagatesPrincipalNotFound(t *testing.T) {
	finder := authkitmocks.NewPrincipalFinder(t)
	finder.EXPECT().
		FindPrincipal(mock.Anything, testPrincipalID).
		Return(authkit.Principal{}, authkit.ErrPrincipalNotFound)
	// Linker stays unconfigured: a stray LinkIdentity call panics the test.
	linker := authkitmocks.NewIdentityLinker(t)
	attacher := onboarding.NewAttacher(finder, linker)

	result, err := attacher.AttachIdentity(context.Background(), attachRequest())

	require.ErrorIs(t, err, authkit.ErrPrincipalNotFound)
	assert.Empty(t, result)
}

func TestAttachIdentityPropagatesLinkConflict(t *testing.T) {
	finder := authkitmocks.NewPrincipalFinder(t)
	finder.EXPECT().FindPrincipal(mock.Anything, testPrincipalID).Return(testPrincipal(), nil)
	linker := authkitmocks.NewIdentityLinker(t)
	linker.EXPECT().
		LinkIdentity(mock.Anything, mock.Anything).
		Return(authkit.ExternalIdentity{}, errLinkConflict)
	attacher := onboarding.NewAttacher(finder, linker)

	result, err := attacher.AttachIdentity(context.Background(), attachRequest())

	require.ErrorIs(t, err, errLinkConflict)
	assert.Empty(t, result)
}

func TestAttacherPropagatesContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	finder := authkitmocks.NewPrincipalFinder(t)
	finder.EXPECT().
		FindPrincipal(mock.Anything, testPrincipalID).
		Return(authkit.Principal{}, context.Canceled)
	linker := authkitmocks.NewIdentityLinker(t)
	attacher := onboarding.NewAttacher(finder, linker)

	_, err := attacher.AttachIdentity(ctx, attachRequest())

	require.ErrorIs(t, err, context.Canceled)
}
