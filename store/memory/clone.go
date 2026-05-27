package memory

import (
	"maps"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/proof/oidc"
)

// cloneAttributes returns an independent copy of attrs. A nil or empty map
// returns nil so an empty principal carries no allocated attribute map.
func cloneAttributes(attrs map[string]any) map[string]any {
	if len(attrs) == 0 {
		return nil
	}

	cloned := make(map[string]any, len(attrs))
	maps.Copy(cloned, attrs)

	return cloned
}

// clonePrincipal returns a copy of principal with an independent Attributes
// map.
func clonePrincipal(principal authkit.Principal) authkit.Principal {
	principal.Attributes = cloneAttributes(principal.Attributes)

	return principal
}

// cloneProvider returns a copy of provider with independent Audiences,
// SupportedSigningAlgorithms, and ForwardedClaims slices.
func cloneProvider(provider oidc.Provider) oidc.Provider {
	provider.Audiences = cloneStrings(provider.Audiences)
	provider.SupportedSigningAlgorithms = cloneStrings(provider.SupportedSigningAlgorithms)
	provider.ForwardedClaims = cloneClaimPaths(provider.ForwardedClaims)

	return provider
}

// cloneProvisioningRule returns a copy of rule with an independent
// AssignRoleIDs slice.
func cloneProvisioningRule(rule authkit.ProvisioningRule) authkit.ProvisioningRule {
	rule.AssignRoleIDs = cloneStrings(rule.AssignRoleIDs)

	return rule
}

// cloneStrings returns an independent copy of values. A nil or empty input
// returns nil.
func cloneStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}

	cloned := make([]string, len(values))
	copy(cloned, values)

	return cloned
}

// cloneClaimPaths returns an independent copy of paths, with every inner
// ClaimPath copied as well.
func cloneClaimPaths(paths []authkit.ClaimPath) []authkit.ClaimPath {
	if len(paths) == 0 {
		return nil
	}

	cloned := make([]authkit.ClaimPath, len(paths))
	for i, path := range paths {
		cloned[i] = cloneClaimPath(path)
	}

	return cloned
}

// cloneClaimPath returns an independent copy of path.
func cloneClaimPath(path authkit.ClaimPath) authkit.ClaimPath {
	if len(path) == 0 {
		return nil
	}

	cloned := make(authkit.ClaimPath, len(path))
	copy(cloned, path)

	return cloned
}
