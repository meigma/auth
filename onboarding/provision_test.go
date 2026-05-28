package onboarding_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/onboarding"
)

func TestProvisionIdentityValidatesRequest(t *testing.T) {
	provisioner := onboarding.NewProvisioner(newFakeIdentityProvisioner())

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
			result, err := provisioner.ProvisionIdentity(context.Background(), tt.req)

			require.EqualError(t, err, tt.want)
			assert.Empty(t, result)
		})
	}
}

func TestProvisionIdentityDelegatesToIdentityProvisioner(t *testing.T) {
	fake := newFakeIdentityProvisioner()
	provisioner := onboarding.NewProvisioner(fake)
	req := provisionRequest()

	result, err := provisioner.ProvisionIdentity(context.Background(), req)

	require.NoError(t, err)
	assert.Equal(t, fake.result.Principal, result.Principal)
	assert.Equal(t, fake.result.Link, result.Link)
	assert.True(t, result.Created)
	assert.Equal(t, []authkit.ProvisionIdentityRequest{req}, fake.requests)
}

func TestProvisionerPropagatesContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	provisioner := onboarding.NewProvisioner(newFakeIdentityProvisioner())

	_, err := provisioner.ProvisionIdentity(ctx, provisionRequest())

	require.ErrorIs(t, err, context.Canceled)
}
