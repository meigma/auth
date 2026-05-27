package session

import "errors"

var (
	// ErrNotFound indicates that a passkey session ID is unknown or belongs to a different flow.
	ErrNotFound = errors.New("passkey/session: session not found")

	// ErrExpired indicates that a passkey session expired or has no expiration.
	ErrExpired = errors.New("passkey/session: session expired")
)
