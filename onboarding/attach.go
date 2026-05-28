package onboarding

import (
	"context"
	"errors"
	"fmt"

	"github.com/meigma/authkit"
)

// Attacher links a verified external identity to an existing internal principal.
type Attacher struct {
	finder authkit.PrincipalFinder
	linker authkit.IdentityLinker
}

// NewAttacher constructs an Attacher from the ports it requires.
func NewAttacher(finder authkit.PrincipalFinder, linker authkit.IdentityLinker) *Attacher {
	return &Attacher{
		finder: finder,
		linker: linker,
	}
}

// AttachIdentity finds the named principal then links the verified identity to it.
//
// Both steps must succeed: a missing principal short-circuits before any link
// is recorded, so a failed attach never leaves a dangling external identity.
func (a *Attacher) AttachIdentity(
	ctx context.Context,
	req AttachIdentityRequest,
) (AttachIdentityResult, error) {
	// Validate external input before touching any port so a malformed identity
	// never reaches the store and never produces a partial side effect.
	if err := validateIdentity(req.Identity); err != nil {
		return AttachIdentityResult{}, err
	}
	if req.PrincipalID == "" {
		return AttachIdentityResult{}, errors.New("onboarding: principal ID is required")
	}

	principal, err := a.finder.FindPrincipal(ctx, req.PrincipalID)
	if err != nil {
		return AttachIdentityResult{}, fmt.Errorf("onboarding: find principal: %w", err)
	}

	link, err := a.linker.LinkIdentity(ctx, authkit.LinkIdentityRequest{
		Provider:    req.Identity.Provider,
		Subject:     req.Identity.Subject,
		PrincipalID: req.PrincipalID,
	})
	if err != nil {
		return AttachIdentityResult{}, fmt.Errorf("onboarding: link identity: %w", err)
	}

	return AttachIdentityResult{
		Principal: principal,
		Link:      link,
	}, nil
}

// AttachIdentityRequest describes a request to attach a verified identity to
// an existing principal.
type AttachIdentityRequest struct {
	// Identity is the verified external identity to attach.
	Identity authkit.Identity

	// PrincipalID identifies the existing principal receiving the identity link.
	PrincipalID string
}

// AttachIdentityResult describes the outcome of attaching an identity to a principal.
type AttachIdentityResult struct {
	// Principal is the existing principal that received the identity link.
	Principal authkit.Principal

	// Link is the external identity link recorded for Principal.
	Link authkit.ExternalIdentity
}
