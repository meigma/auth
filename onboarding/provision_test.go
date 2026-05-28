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

func TestProvisionIdentityValidatesRequest(t *testing.T) {
	tests := []struct {
		name string
		req  authkit.ProvisionIdentityRequest
		want string
	}{
		{
			name: "missing identity provider",
			req: authkit.ProvisionIdentityRequest{
				Identity: authkit.Identity{
					Subject: testSubject,
				},
			},
			want: "onboarding: identity provider is required",
		},
		{
			name: "missing identity subject",
			req: authkit.ProvisionIdentityRequest{
				Identity: authkit.Identity{
					Provider: testProvider,
				},
			},
			want: "onboarding: identity subject is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Mock stays unused — a stray port call would panic the test.
			fake := authkitmocks.NewIdentityProvisioner(t)
			provisioner := onboarding.NewProvisioner(fake)

			result, err := provisioner.ProvisionIdentity(context.Background(), tt.req)

			require.EqualError(t, err, tt.want)
			assert.Empty(t, result)
		})
	}
}

func TestProvisionIdentityDelegatesToIdentityProvisioner(t *testing.T) {
	want := authkit.ProvisionIdentityResult{
		Principal: testPrincipal(),
		Link:      testLink(),
		Created:   true,
	}
	req := provisionRequest()
	fake := authkitmocks.NewIdentityProvisioner(t)
	fake.EXPECT().ProvisionIdentity(mock.Anything, req).Return(want, nil)
	provisioner := onboarding.NewProvisioner(fake)

	result, err := provisioner.ProvisionIdentity(context.Background(), req)

	require.NoError(t, err)
	assert.Equal(t, want, result)
}

func TestProvisionerPropagatesContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	fake := authkitmocks.NewIdentityProvisioner(t)
	fake.EXPECT().
		ProvisionIdentity(mock.Anything, mock.Anything).
		Return(authkit.ProvisionIdentityResult{}, context.Canceled)
	provisioner := onboarding.NewProvisioner(fake)

	_, err := provisioner.ProvisionIdentity(ctx, provisionRequest())

	require.ErrorIs(t, err, context.Canceled)
}
