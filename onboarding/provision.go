package onboarding

import (
	"context"
	"fmt"

	"github.com/meigma/authkit"
)

// Provisioner creates a new internal principal for a verified external identity.
//
// Provisioner is the explicit/unconditional entry point: callers have already
// decided the identity should become a new principal. Compare with
// provisioning.Resolver, which auto-provisions only after a CEL-gated
// resolver miss.
type Provisioner struct {
	provisioner authkit.IdentityProvisioner
}

// NewProvisioner constructs a Provisioner from the port it requires.
func NewProvisioner(provisioner authkit.IdentityProvisioner) *Provisioner {
	return &Provisioner{
		provisioner: provisioner,
	}
}

// ProvisionIdentity validates the identity then delegates atomic create-and-link
// to the configured IdentityProvisioner.
func (p *Provisioner) ProvisionIdentity(
	ctx context.Context,
	req authkit.ProvisionIdentityRequest,
) (authkit.ProvisionIdentityResult, error) {
	// Validate external input before touching the port so malformed identities
	// never reach the store.
	if err := validateIdentity(req.Identity); err != nil {
		return authkit.ProvisionIdentityResult{}, err
	}

	result, err := p.provisioner.ProvisionIdentity(ctx, req)
	if err != nil {
		return authkit.ProvisionIdentityResult{}, fmt.Errorf("onboarding: provision identity: %w", err)
	}

	return result, nil
}
