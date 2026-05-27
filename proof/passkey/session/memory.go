package session

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sync"
	"time"
)

const (
	sessionIDBytes = 32
	maxIDAttempts  = 4
)

type sessionKind string

const (
	sessionKindRegistration sessionKind = "registration"
	sessionKindLogin        sessionKind = "login"
)

// MemoryStore stores passkey sessions in process memory.
type MemoryStore struct {
	mu       sync.Mutex
	clock    func() time.Time
	sessions map[string]memorySession
}

type memorySession struct {
	kind         sessionKind
	registration Registration
	login        Login
	expiresAt    time.Time
}

// NewMemoryStore constructs an empty in-memory passkey session store.
func NewMemoryStore(opts ...MemoryOption) *MemoryStore {
	cfg := defaultMemoryOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	return &MemoryStore{
		clock:    cfg.clock,
		sessions: make(map[string]memorySession),
	}
}

// PutRegistration stores registration and returns an opaque session ID.
func (s *MemoryStore) PutRegistration(ctx context.Context, registration Registration) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if registration.SessionData.Expires.IsZero() {
		return "", ErrExpired
	}

	return s.put(memorySession{
		kind:         sessionKindRegistration,
		registration: cloneRegistration(registration),
		expiresAt:    registration.SessionData.Expires,
	})
}

// TakeRegistration returns and removes the registration session identified by id.
func (s *MemoryStore) TakeRegistration(ctx context.Context, id string) (Registration, error) {
	if err := ctx.Err(); err != nil {
		return Registration{}, err
	}

	session, err := s.take(id, sessionKindRegistration)
	if err != nil {
		return Registration{}, err
	}

	return cloneRegistration(session.registration), nil
}

// PutLogin stores login and returns an opaque session ID.
func (s *MemoryStore) PutLogin(ctx context.Context, login Login) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if login.SessionData.Expires.IsZero() {
		return "", ErrExpired
	}

	return s.put(memorySession{
		kind:      sessionKindLogin,
		login:     cloneLogin(login),
		expiresAt: login.SessionData.Expires,
	})
}

// TakeLogin returns and removes the login session identified by id.
func (s *MemoryStore) TakeLogin(ctx context.Context, id string) (Login, error) {
	if err := ctx.Err(); err != nil {
		return Login{}, err
	}

	session, err := s.take(id, sessionKindLogin)
	if err != nil {
		return Login{}, err
	}

	return cloneLogin(session.login), nil
}

func (s *MemoryStore) put(session memorySession) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneExpiredLocked(s.clock())
	for range maxIDAttempts {
		id, err := newSessionID()
		if err != nil {
			return "", err
		}
		if _, exists := s.sessions[id]; exists {
			continue
		}

		s.sessions[id] = session

		return id, nil
	}

	return "", errors.New("passkey/session: generate unique session ID")
}

func (s *MemoryStore) take(id string, kind sessionKind) (memorySession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	session, exists := s.sessions[id]
	if !exists {
		return memorySession{}, ErrNotFound
	}
	delete(s.sessions, id)

	if session.kind != kind {
		return memorySession{}, ErrNotFound
	}
	if sessionExpired(session.expiresAt, s.clock()) {
		return memorySession{}, ErrExpired
	}

	return session, nil
}

func (s *MemoryStore) pruneExpiredLocked(now time.Time) {
	for id, session := range s.sessions {
		if sessionExpired(session.expiresAt, now) {
			delete(s.sessions, id)
		}
	}
}

func sessionExpired(expiresAt time.Time, now time.Time) bool {
	return expiresAt.IsZero() || !expiresAt.After(now)
}

func newSessionID() (string, error) {
	raw := make([]byte, sessionIDBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(raw), nil
}
