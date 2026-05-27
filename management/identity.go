package management

import (
	"context"
	"errors"
	"fmt"

	"github.com/meigma/authkit"
)

// LinkIdentity links an external identity to an internal principal.
func (s *Service) LinkIdentity(
	ctx context.Context,
	req authkit.LinkIdentityRequest,
) (authkit.ExternalIdentity, error) {
	if s.identityLinker == nil {
		return authkit.ExternalIdentity{}, errors.New("management: identity linker is required")
	}

	identity, err := s.identityLinker.LinkIdentity(ctx, req)
	if err != nil {
		return authkit.ExternalIdentity{}, fmt.Errorf("management: link identity: %w", err)
	}

	return identity, nil
}
