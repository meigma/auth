package httpui

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/exchange"
	"github.com/meigma/authkit/proof/passkey"
	passkeysession "github.com/meigma/authkit/proof/passkey/session"
	"github.com/meigma/authkit/testkit/internal/authflow"
	"github.com/meigma/authkit/testkit/internal/paste"
)

const (
	staticDir = "static"
	staticURL = "/static/"
)

// Server serves the testkit pastebin UI.
type Server struct {
	handler         http.Handler
	auth            authRuntime
	csrf            csrfProtector
	passkeySessions passkeysession.Store
	pastes          *paste.Service
	templates       *templateSet
}

type options struct {
	passkeySessions passkeysession.Store
}

// Option configures a Server.
type Option func(*options)

// WithPasskeySessionStore configures the store used for temporary passkey
// registration and login ceremony sessions. Nil leaves the default in-memory
// store in place.
func WithPasskeySessionStore(store passkeysession.Store) Option {
	return func(opts *options) {
		if store != nil {
			opts.passkeySessions = store
		}
	}
}

type authRuntime interface {
	ExchangeAPIToken(ctx context.Context, token string) (exchange.APITokenResult, error)
	ExchangeOIDCToken(ctx context.Context, plaintext string) (exchange.IdentityResult, error)
	BeginPasskeyRegistration(ctx context.Context, principal authkit.Principal) (passkey.BeginRegistrationResult, error)
	FinishPasskeyRegistration(
		ctx context.Context,
		principal authkit.Principal,
		user passkey.User,
		session webauthn.SessionData,
		response []byte,
	) (passkey.FinishRegistrationResult, error)
	BeginPasskeyLogin(ctx context.Context) (passkey.BeginLoginResult, error)
	FinishPasskeyLogin(
		ctx context.Context,
		session webauthn.SessionData,
		response []byte,
	) (exchange.IdentityResult, error)
	Authenticate(next http.Handler) http.Handler
	AuthorizeAuthenticated(
		ctx context.Context,
		authentication authkit.Authentication,
		authorizationRequest authkit.AuthorizationRequest,
	) (authkit.Authorization, error)
}

// NewServer constructs a testkit HTTP UI server.
func NewServer(pastes *paste.Service, auth *authflow.Runtime, opts ...Option) (*Server, error) {
	if auth == nil {
		return nil, errors.New("httpui: auth runtime is required")
	}

	return newServer(pastes, auth, opts...)
}

func newServer(pastes *paste.Service, auth authRuntime, opts ...Option) (*Server, error) {
	if pastes == nil {
		return nil, errors.New("httpui: paste service is required")
	}
	if auth == nil {
		return nil, errors.New("httpui: auth runtime is required")
	}

	templates, err := newTemplateSet()
	if err != nil {
		return nil, err
	}

	staticFiles, err := fs.Sub(content, staticDir)
	if err != nil {
		return nil, fmt.Errorf("httpui: prepare static assets: %w", err)
	}

	cfg := defaultOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	server := &Server{
		auth:            auth,
		csrf:            newCSRFProtector(),
		passkeySessions: cfg.passkeySessions,
		pastes:          pastes,
		templates:       templates,
	}
	mux := http.NewServeMux()
	mux.Handle("GET "+staticURL, http.StripPrefix(staticURL, http.FileServer(http.FS(staticFiles))))
	mux.HandleFunc("GET /{$}", server.handleIndex)
	mux.HandleFunc("GET /login", server.handleLogin)
	mux.HandleFunc("POST /auth/token", server.handleExchangeAPIToken)
	mux.HandleFunc("POST /auth/oidc-token", server.handleExchangeOIDCToken)
	mux.Handle("GET /passkeys", server.withAccessCookie(auth.Authenticate(http.HandlerFunc(server.handlePasskeys))))
	mux.Handle(
		"POST /auth/passkey/register/begin",
		server.withAccessCookie(auth.Authenticate(http.HandlerFunc(server.handleBeginPasskeyRegistration))),
	)
	mux.Handle(
		"POST /auth/passkey/register/finish",
		server.withAccessCookie(auth.Authenticate(http.HandlerFunc(server.handleFinishPasskeyRegistration))),
	)
	mux.HandleFunc("POST /auth/passkey/login/begin", server.handleBeginPasskeyLogin)
	mux.HandleFunc("POST /auth/passkey/login/finish", server.handleFinishPasskeyLogin)
	mux.HandleFunc("POST /logout", server.handleLogout)
	mux.Handle("GET /new", server.withAccessCookie(auth.Authenticate(http.HandlerFunc(server.handleNew))))
	mux.Handle("POST /pastes", server.withAccessCookie(auth.Authenticate(http.HandlerFunc(server.handleCreate))))
	mux.HandleFunc("GET /p/{id}", server.handlePaste)
	mux.Handle("GET /p/{id}/edit", server.withAccessCookie(auth.Authenticate(http.HandlerFunc(server.handleEdit))))
	mux.Handle("POST /p/{id}/edit", server.withAccessCookie(auth.Authenticate(http.HandlerFunc(server.handleUpdate))))
	mux.Handle("POST /p/{id}/delete", server.withAccessCookie(auth.Authenticate(http.HandlerFunc(server.handleDelete))))
	mux.HandleFunc("GET /raw/{id}", server.handleRaw)
	server.handler = mux

	return server, nil
}

func defaultOptions() options {
	return options{
		passkeySessions: passkeysession.NewMemoryStore(),
	}
}

// ServeHTTP serves an HTTP request.
func (s *Server) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	s.handler.ServeHTTP(w, req)
}
