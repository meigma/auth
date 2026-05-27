package management

import (
	"context"
	"errors"
	"fmt"

	"github.com/meigma/authkit"
)

// CreatePrincipal creates an internal principal.
func (s *Service) CreatePrincipal(
	ctx context.Context,
	req authkit.CreatePrincipalRequest,
) (authkit.Principal, error) {
	if s.principalCreator == nil {
		return authkit.Principal{}, errors.New("management: principal creator is required")
	}

	principal, err := s.principalCreator.CreatePrincipal(ctx, req)
	if err != nil {
		return authkit.Principal{}, fmt.Errorf("management: create principal: %w", err)
	}

	return principal, nil
}

// FindPrincipal returns a principal by ID.
func (s *Service) FindPrincipal(ctx context.Context, id string) (authkit.Principal, error) {
	if s.principalFinder == nil {
		return authkit.Principal{}, errors.New("management: principal finder is required")
	}

	principal, err := s.principalFinder.FindPrincipal(ctx, id)
	if err != nil {
		return authkit.Principal{}, fmt.Errorf("management: find principal: %w", err)
	}

	return principal, nil
}

// ListPrincipals returns principals.
func (s *Service) ListPrincipals(ctx context.Context) ([]authkit.Principal, error) {
	if s.principalLister == nil {
		return nil, errors.New("management: principal lister is required")
	}

	principals, err := s.principalLister.ListPrincipals(ctx)
	if err != nil {
		return nil, fmt.Errorf("management: list principals: %w", err)
	}

	return principals, nil
}
