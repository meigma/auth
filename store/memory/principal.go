package memory

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"

	"github.com/meigma/authkit"
)

// CreatePrincipal creates a principal in the store. The returned principal
// owns a defensive copy of the request attributes.
func (s *Store) CreatePrincipal(ctx context.Context, req authkit.CreatePrincipalRequest) (authkit.Principal, error) {
	if err := ctx.Err(); err != nil {
		return authkit.Principal{}, err
	}

	if req.Kind != authkit.PrincipalKindUser && req.Kind != authkit.PrincipalKindService {
		return authkit.Principal{}, fmt.Errorf("memory: unsupported principal kind %q", req.Kind)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	principal := authkit.Principal{
		ID:          principalIDPrefix + strconv.Itoa(s.nextPrincipalNumber),
		Kind:        req.Kind,
		DisplayName: req.DisplayName,
		Attributes:  cloneAttributes(req.Attributes),
	}
	s.nextPrincipalNumber++
	s.principals[principal.ID] = principal

	return clonePrincipal(principal), nil
}

// FindPrincipal returns the principal identified by id, or
// `authkit.ErrPrincipalNotFound` if no such principal exists.
func (s *Store) FindPrincipal(ctx context.Context, id string) (authkit.Principal, error) {
	if err := ctx.Err(); err != nil {
		return authkit.Principal{}, err
	}
	if id == "" {
		return authkit.Principal{}, errors.New("memory: principal ID is required")
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	principal, ok := s.principals[id]
	if !ok {
		return authkit.Principal{}, authkit.ErrPrincipalNotFound
	}

	return clonePrincipal(principal), nil
}

// ListPrincipals returns every principal in the store, sorted by ID. Each
// returned principal carries an independent defensive copy of its attributes.
func (s *Store) ListPrincipals(ctx context.Context) ([]authkit.Principal, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	principals := make([]authkit.Principal, 0, len(s.principals))
	for _, principal := range s.principals {
		principals = append(principals, clonePrincipal(principal))
	}
	sort.Slice(principals, func(i, j int) bool {
		return principals[i].ID < principals[j].ID
	})

	return principals, nil
}
