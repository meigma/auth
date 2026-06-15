package postgres

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5"

	"github.com/meigma/authkit/proof/passkey"
	passkeysession "github.com/meigma/authkit/proof/passkey/session"
)

const (
	passkeySessionIDBytes    = 32
	passkeySessionIDAttempts = 4
)

type passkeySessionKind string

const (
	passkeySessionKindRegistration passkeySessionKind = "registration"
	passkeySessionKindLogin        passkeySessionKind = "login"
)

var _ passkeysession.Store = (*Store)(nil)

// passkeySessionPayload is the JSONB record stored for one temporary WebAuthn
// ceremony. The WebAuthn session itself is stored as upstream MessagePack
// bytes so extension values are not reshaped by JSON decoding.
type passkeySessionPayload struct {
	Registration *passkeyRegistrationSessionPayload `json:"registration,omitempty"`
	Login        *passkeyLoginSessionPayload        `json:"login,omitempty"`
}

// passkeyRegistrationSessionPayload is the tagged JSON shape for registration
// ceremony state.
type passkeyRegistrationSessionPayload struct {
	User        passkeyUserSessionPayload `json:"user"`
	SessionData []byte                    `json:"session_data"`
}

// passkeyLoginSessionPayload is the tagged JSON shape for login ceremony state.
type passkeyLoginSessionPayload struct {
	SessionData []byte `json:"session_data"`
}

// passkeyUserSessionPayload is the tagged JSON shape for a passkey user.
type passkeyUserSessionPayload struct {
	RPID        string `json:"rp_id"`
	PrincipalID string `json:"principal_id"`
	Handle      []byte `json:"handle"`
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
}

// storedPasskeySession is the row shape returned by a one-time delete.
type storedPasskeySession struct {
	kind    passkeySessionKind
	payload string
	expired bool
}

// PutRegistration stores registration and returns an opaque session ID.
func (s *Store) PutRegistration(ctx context.Context, registration passkeysession.Registration) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if registration.SessionData.Expires.IsZero() {
		return "", passkeysession.ErrExpired
	}

	payload, err := passkeySessionPayloadFromRegistration(registration)
	if err != nil {
		return "", err
	}

	return s.putPasskeySession(ctx, passkeySessionKindRegistration, payload, registration.SessionData.Expires)
}

// TakeRegistration returns and removes the registration session identified by id.
func (s *Store) TakeRegistration(ctx context.Context, id string) (passkeysession.Registration, error) {
	if err := ctx.Err(); err != nil {
		return passkeysession.Registration{}, err
	}

	stored, err := s.takePasskeySession(ctx, id)
	if err != nil {
		return passkeysession.Registration{}, err
	}
	if stored.kind != passkeySessionKindRegistration {
		return passkeysession.Registration{}, passkeysession.ErrNotFound
	}
	if stored.expired {
		return passkeysession.Registration{}, passkeysession.ErrExpired
	}

	payload, err := decodePasskeySessionPayload(stored.payload)
	if err != nil {
		return passkeysession.Registration{}, err
	}
	if payload.Registration == nil {
		return passkeysession.Registration{}, errors.New("postgres: passkey registration session payload is empty")
	}

	registration, err := payload.Registration.registration()
	if err != nil {
		return passkeysession.Registration{}, err
	}

	return registration, nil
}

// PutLogin stores login and returns an opaque session ID.
func (s *Store) PutLogin(ctx context.Context, login passkeysession.Login) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if login.SessionData.Expires.IsZero() {
		return "", passkeysession.ErrExpired
	}

	payload, err := passkeySessionPayloadFromLogin(login)
	if err != nil {
		return "", err
	}

	return s.putPasskeySession(ctx, passkeySessionKindLogin, payload, login.SessionData.Expires)
}

// TakeLogin returns and removes the login session identified by id.
func (s *Store) TakeLogin(ctx context.Context, id string) (passkeysession.Login, error) {
	if err := ctx.Err(); err != nil {
		return passkeysession.Login{}, err
	}

	stored, err := s.takePasskeySession(ctx, id)
	if err != nil {
		return passkeysession.Login{}, err
	}
	if stored.kind != passkeySessionKindLogin {
		return passkeysession.Login{}, passkeysession.ErrNotFound
	}
	if stored.expired {
		return passkeysession.Login{}, passkeysession.ErrExpired
	}

	payload, err := decodePasskeySessionPayload(stored.payload)
	if err != nil {
		return passkeysession.Login{}, err
	}
	if payload.Login == nil {
		return passkeysession.Login{}, errors.New("postgres: passkey login session payload is empty")
	}

	login, err := payload.Login.login()
	if err != nil {
		return passkeysession.Login{}, err
	}

	return login, nil
}

// passkeySessionPayloadFromRegistration returns the JSON DTO for registration.
func passkeySessionPayloadFromRegistration(
	registration passkeysession.Registration,
) (passkeySessionPayload, error) {
	sessionData, err := encodeWebAuthnSessionData(registration.SessionData)
	if err != nil {
		return passkeySessionPayload{}, err
	}
	payload := passkeyRegistrationSessionPayload{
		User:        passkeyUserSessionPayloadFromUser(registration.User),
		SessionData: sessionData,
	}

	return passkeySessionPayload{Registration: &payload}, nil
}

// passkeySessionPayloadFromLogin returns the JSON DTO for login.
func passkeySessionPayloadFromLogin(login passkeysession.Login) (passkeySessionPayload, error) {
	sessionData, err := encodeWebAuthnSessionData(login.SessionData)
	if err != nil {
		return passkeySessionPayload{}, err
	}
	payload := passkeyLoginSessionPayload{SessionData: sessionData}

	return passkeySessionPayload{Login: &payload}, nil
}

// passkeyUserSessionPayloadFromUser returns the JSON DTO for user.
func passkeyUserSessionPayloadFromUser(user passkey.User) passkeyUserSessionPayload {
	return passkeyUserSessionPayload{
		RPID:        user.RPID,
		PrincipalID: user.PrincipalID,
		Handle:      user.Handle,
		Name:        user.Name,
		DisplayName: user.DisplayName,
	}
}

// registration returns the public session value from payload.
func (p passkeyRegistrationSessionPayload) registration() (passkeysession.Registration, error) {
	sessionData, err := decodeWebAuthnSessionData(p.SessionData)
	if err != nil {
		return passkeysession.Registration{}, err
	}

	return passkeysession.Registration{
		User:        p.User.user(),
		SessionData: sessionData,
	}, nil
}

// login returns the public session value from payload.
func (p passkeyLoginSessionPayload) login() (passkeysession.Login, error) {
	sessionData, err := decodeWebAuthnSessionData(p.SessionData)
	if err != nil {
		return passkeysession.Login{}, err
	}

	return passkeysession.Login{
		SessionData: sessionData,
	}, nil
}

// user returns the public passkey user value from payload.
func (p passkeyUserSessionPayload) user() passkey.User {
	return passkey.User{
		RPID:        p.RPID,
		PrincipalID: p.PrincipalID,
		Handle:      p.Handle,
		Name:        p.Name,
		DisplayName: p.DisplayName,
	}
}

// putPasskeySession stores payload under a fresh opaque ID and prunes expired
// sessions first so abandoned ceremonies do not accumulate indefinitely.
func (s *Store) putPasskeySession(
	ctx context.Context,
	kind passkeySessionKind,
	payload passkeySessionPayload,
	expiresAt time.Time,
) (string, error) {
	if err := pruneExpiredPasskeySessions(ctx, s.pool); err != nil {
		return "", err
	}

	encodedPayload, err := encodePasskeySessionPayload(payload)
	if err != nil {
		return "", err
	}

	for range passkeySessionIDAttempts {
		id, idErr := newPasskeySessionID()
		if idErr != nil {
			return "", idErr
		}

		_, err = s.pool.Exec(
			ctx,
			`insert into authkit_passkey_sessions (id, kind, payload, expires_at)
			values ($1, $2, $3::jsonb, $4)`,
			id,
			string(kind),
			encodedPayload,
			expiresAt,
		)
		if err == nil {
			return id, nil
		}
		if isPostgresCode(err, uniqueViolation) {
			continue
		}

		return "", fmt.Errorf("postgres: store passkey session: %w", err)
	}

	return "", errors.New("postgres: generate unique passkey session ID")
}

// takePasskeySession deletes and returns a passkey session row in one
// statement. The delete happens before callers check kind or expiration so
// wrong-flow and expired redemptions consume the session ID.
func (s *Store) takePasskeySession(ctx context.Context, id string) (storedPasskeySession, error) {
	var stored storedPasskeySession
	var kind string
	err := s.pool.QueryRow(
		ctx,
		`delete from authkit_passkey_sessions
		where id = $1
		returning kind, payload::text, expires_at <= now()`,
		id,
	).Scan(&kind, &stored.payload, &stored.expired)
	if errors.Is(err, pgx.ErrNoRows) {
		return storedPasskeySession{}, passkeysession.ErrNotFound
	}
	if err != nil {
		return storedPasskeySession{}, fmt.Errorf("postgres: take passkey session: %w", err)
	}

	stored.kind = passkeySessionKind(kind)

	return stored, nil
}

// pruneExpiredPasskeySessions removes sessions whose ceremony window has
// closed. It is called opportunistically on Put; no background worker is
// required for correctness.
func pruneExpiredPasskeySessions(ctx context.Context, exec sqlExecutor) error {
	if _, err := exec.Exec(ctx, `delete from authkit_passkey_sessions where expires_at <= now()`); err != nil {
		return fmt.Errorf("postgres: prune expired passkey sessions: %w", err)
	}

	return nil
}

// encodePasskeySessionPayload returns the JSON encoding of payload for
// storage as a JSONB column.
func encodePasskeySessionPayload(payload passkeySessionPayload) (string, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("postgres: encode passkey session: %w", err)
	}

	return string(encoded), nil
}

// decodePasskeySessionPayload parses a JSONB-encoded passkey session payload.
func decodePasskeySessionPayload(encoded string) (passkeySessionPayload, error) {
	var payload passkeySessionPayload
	if err := json.Unmarshal([]byte(encoded), &payload); err != nil {
		return passkeySessionPayload{}, fmt.Errorf("postgres: decode passkey session: %w", err)
	}

	return payload, nil
}

// encodeWebAuthnSessionData returns the upstream MessagePack encoding of data.
func encodeWebAuthnSessionData(data webauthn.SessionData) ([]byte, error) {
	encoded, err := data.MarshalMsg(nil)
	if err != nil {
		return nil, fmt.Errorf("postgres: encode WebAuthn session data: %w", err)
	}

	return encoded, nil
}

// decodeWebAuthnSessionData parses upstream MessagePack-encoded session data.
func decodeWebAuthnSessionData(encoded []byte) (webauthn.SessionData, error) {
	var data webauthn.SessionData
	left, err := data.UnmarshalMsg(encoded)
	if err != nil {
		return webauthn.SessionData{}, fmt.Errorf("postgres: decode WebAuthn session data: %w", err)
	}
	if len(left) != 0 {
		return webauthn.SessionData{}, errors.New("postgres: decode WebAuthn session data: trailing bytes")
	}

	return data, nil
}

// newPasskeySessionID returns a cryptographically-random base64url session ID.
func newPasskeySessionID() (string, error) {
	raw := make([]byte, passkeySessionIDBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("postgres: generate passkey session ID: %w", err)
	}

	return base64.RawURLEncoding.EncodeToString(raw), nil
}
