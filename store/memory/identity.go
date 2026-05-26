package memory

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/meigma/authkit"
)

// LinkIdentity links an external identity to an existing principal. Linking
// the same identity to the same principal twice is idempotent; linking the
// same identity to a different principal returns an error so a credential
// rebind never silently swaps principals.
func (s *Store) LinkIdentity(ctx context.Context, req authkit.LinkIdentityRequest) (authkit.ExternalIdentity, error) {
	if err := ctx.Err(); err != nil {
		return authkit.ExternalIdentity{}, err
	}

	if req.Provider == "" {
		return authkit.ExternalIdentity{}, errors.New("memory: provider is required")
	}
	if req.Subject == "" {
		return authkit.ExternalIdentity{}, errors.New("memory: subject is required")
	}
	if req.PrincipalID == "" {
		return authkit.ExternalIdentity{}, errors.New("memory: principal ID is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.principals[req.PrincipalID]; !ok {
		return authkit.ExternalIdentity{}, fmt.Errorf("memory: principal %q does not exist", req.PrincipalID)
	}

	key := identityKey{
		provider: req.Provider,
		subject:  req.Subject,
	}
	if link, ok := s.links[key]; ok {
		if link.PrincipalID == req.PrincipalID {
			return link, nil
		}

		// Cross-principal rebind is rejected to keep external identities
		// pinned to one principal; an admin must unlink first.
		return authkit.ExternalIdentity{}, fmt.Errorf(
			"memory: identity %q/%q is already linked to principal %q",
			req.Provider,
			req.Subject,
			link.PrincipalID,
		)
	}

	link := authkit.ExternalIdentity(req)
	s.links[key] = link

	return link, nil
}

// ResolveIdentity returns the principal linked to identity, or wraps
// `authkit.ErrUnresolvedIdentity` when the identity is missing required
// fields, has no link, or points at a missing principal.
func (s *Store) ResolveIdentity(ctx context.Context, identity authkit.Identity) (*authkit.Principal, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if identity.Provider == "" || identity.Subject == "" {
		return nil, fmt.Errorf("%w: provider and subject are required", authkit.ErrUnresolvedIdentity)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	link, ok := s.links[identityKey{
		provider: identity.Provider,
		subject:  identity.Subject,
	}]
	if !ok {
		return nil, fmt.Errorf(
			"%w: identity %q/%q is not linked",
			authkit.ErrUnresolvedIdentity,
			identity.Provider,
			identity.Subject,
		)
	}

	principal, ok := s.principals[link.PrincipalID]
	if !ok {
		return nil, fmt.Errorf(
			"%w: linked principal %q does not exist",
			authkit.ErrUnresolvedIdentity,
			link.PrincipalID,
		)
	}

	resolved := clonePrincipal(principal)

	return &resolved, nil
}

// ProvisionIdentity creates a principal and links the supplied external
// identity to it in one atomic step, or returns the existing link when the
// identity is already provisioned. Initial roles, when supplied, are assigned
// to the newly created principal; existing principals are never mutated by a
// subsequent ProvisionIdentity call.
//
// The write lock is held for the entire operation so concurrent provisioning
// of the same identity converges on exactly one principal even when many
// callers race.
func (s *Store) ProvisionIdentity(
	ctx context.Context,
	req authkit.ProvisionIdentityRequest,
) (authkit.ProvisionIdentityResult, error) {
	if err := ctx.Err(); err != nil {
		return authkit.ProvisionIdentityResult{}, err
	}
	if req.Identity.Provider == "" || req.Identity.Subject == "" {
		return authkit.ProvisionIdentityResult{}, fmt.Errorf(
			"%w: provider and subject are required",
			authkit.ErrUnresolvedIdentity,
		)
	}
	if req.Principal.Kind != authkit.PrincipalKindUser && req.Principal.Kind != authkit.PrincipalKindService {
		return authkit.ProvisionIdentityResult{}, fmt.Errorf(
			"memory: unsupported principal kind %q",
			req.Principal.Kind,
		)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	key := identityKey{
		provider: req.Identity.Provider,
		subject:  req.Identity.Subject,
	}
	// Existing-link short-circuit: never mutate the principal or its roles for
	// an already-provisioned identity.
	if link, ok := s.links[key]; ok {
		principal, ok := s.principals[link.PrincipalID]
		if !ok {
			return authkit.ProvisionIdentityResult{}, fmt.Errorf(
				"%w: linked principal %q does not exist",
				authkit.ErrUnresolvedIdentity,
				link.PrincipalID,
			)
		}

		return authkit.ProvisionIdentityResult{
			Principal: clonePrincipal(principal),
			Link:      link,
			Created:   false,
		}, nil
	}
	if err := s.validateInitialRolesLocked(req.InitialRoleIDs); err != nil {
		return authkit.ProvisionIdentityResult{}, err
	}

	principal := authkit.Principal{
		ID:          principalIDPrefix + strconv.Itoa(s.nextPrincipalNumber),
		Kind:        req.Principal.Kind,
		DisplayName: req.Principal.DisplayName,
		Attributes:  cloneAttributes(req.Principal.Attributes),
	}
	s.nextPrincipalNumber++
	s.principals[principal.ID] = principal

	link := authkit.ExternalIdentity{
		Provider:    req.Identity.Provider,
		Subject:     req.Identity.Subject,
		PrincipalID: principal.ID,
	}
	s.links[key] = link
	assignInitialRoles(s.principalRoles, principal.ID, req.InitialRoleIDs)

	return authkit.ProvisionIdentityResult{
		Principal: clonePrincipal(principal),
		Link:      link,
		Created:   true,
	}, nil
}
