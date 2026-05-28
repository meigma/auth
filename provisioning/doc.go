// Package provisioning resolves existing principals and can auto-provision allowed identities.
//
// Provisioning wraps an [authkit.PrincipalResolver] and adds opt-in auto-provisioning behind a
// caller-supplied decision callback. The wrapped resolver is consulted first; only an
// [authkit.ErrUnresolvedIdentity] result triggers the provisioning path.
//
// CEL conditions on optional provisioning rules are compiled, type-checked as boolean
// expressions, and cached process-wide. Matching enabled rules contribute deduplicated initial
// role IDs to the resulting [authkit.ProvisionIdentityRequest].
//
// Callers decide which verified identities may create principals; the package does not
// authenticate credentials.
package provisioning
