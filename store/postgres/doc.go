// Package postgres provides PostgreSQL storage for authkit.
//
// Store persists principals, local roles, provisioning rules, identity links,
// API tokens, OIDC provider trust, passkeys, and temporary passkey ceremony
// sessions. Applications own connection pool configuration and must call
// Migrate explicitly before constructing a Store. NewStore only validates and
// wraps the supplied pool.
package postgres
