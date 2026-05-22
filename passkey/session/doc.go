// Package session stores server-side WebAuthn passkey session data between
// begin and finish calls.
//
// The package intentionally does not provide HTTP handlers, cookies, CSRF
// protection, or response helpers. It only preserves the WebAuthn session data
// and passkey user values that consumers must pass back into the passkey
// package after the browser returns a registration or login response.
//
// MemoryStore is process-local storage. It is suitable for single-process
// applications and tests, but callers still need their own request throttling
// and should provide a distributed Store implementation when sessions must
// survive process restarts or multiple application instances.
package session
