// Package onboarding binds verified external identities to internal principals.
//
// Credential proof packages authenticate or verify provider-specific material
// and return authkit.Identity values. Onboarding then offers two alternative
// workflows for turning those identities into principals:
//
//   - Attacher links a verified identity to an existing principal. Use it
//     when a signed-in user adds another credential to their account.
//   - Provisioner creates a new principal for a verified identity. Use it
//     as the explicit entry point when an app admits a new user on first proof.
//
// Both flows validate the identity before any side effects. They are
// alternatives, not collaborators, so each type takes only the ports it
// needs.
package onboarding
