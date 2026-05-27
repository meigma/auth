package httpui

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/proof/passkey"
	passkeysession "github.com/meigma/authkit/proof/passkey/session"
	"github.com/meigma/authkit/testkit/internal/authflow"
)

const (
	jsonContentType     = "application/json; charset=utf-8"
	passkeyJSONMaxBytes = 64 * 1024
)

type beginPasskeyResponse struct {
	CeremonyID string `json:"ceremony_id"`
	Options    any    `json:"options"`
}

type finishPasskeyRequest struct {
	CeremonyID string          `json:"ceremony_id"`
	Response   json.RawMessage `json:"response"`
}

func (s *Server) handlePasskeys(w http.ResponseWriter, req *http.Request) {
	_, ok := s.authenticationFromRequest(w, req)
	if !ok {
		return
	}

	s.renderPasskeys(w, req, http.StatusOK, "")
}

func (s *Server) handleBeginPasskeyRegistration(w http.ResponseWriter, req *http.Request) {
	req.Body = http.MaxBytesReader(w, req.Body, passkeyJSONMaxBytes)
	authentication, ok := s.authenticationFromRequest(w, req)
	if !ok {
		return
	}
	if err := s.csrf.validate(req); err != nil {
		s.renderJSONError(w, http.StatusForbidden, "Could not validate request.")

		return
	}

	result, err := s.auth.BeginPasskeyRegistration(req.Context(), authentication.Principal)
	if err != nil {
		s.renderPasskeyError(w, err)

		return
	}
	if result.Creation == nil {
		s.renderJSONError(w, http.StatusInternalServerError, "Could not start passkey registration.")

		return
	}
	ceremonyID, err := s.passkeySessions.PutRegistration(
		req.Context(),
		passkeysession.RegistrationFromBegin(result),
	)
	if err != nil {
		s.renderJSONError(w, http.StatusInternalServerError, "Could not start passkey registration.")

		return
	}

	s.renderJSON(w, http.StatusOK, beginPasskeyResponse{
		CeremonyID: ceremonyID,
		Options:    result.Creation,
	})
}

func (s *Server) handleFinishPasskeyRegistration(w http.ResponseWriter, req *http.Request) {
	authentication, ok := s.authenticationFromRequest(w, req)
	if !ok {
		return
	}
	if err := s.csrf.validate(req); err != nil {
		s.renderJSONError(w, http.StatusForbidden, "Could not validate request.")

		return
	}

	input, ok := s.decodeFinishPasskeyRequest(w, req)
	if !ok {
		return
	}
	registration, err := s.passkeySessions.TakeRegistration(req.Context(), input.CeremonyID)
	if err != nil {
		s.renderPasskeyCeremonyError(w, err)

		return
	}
	if _, err := s.auth.FinishPasskeyRegistration(
		req.Context(),
		authentication.Principal,
		registration.User,
		registration.SessionData,
		input.Response,
	); err != nil {
		s.renderPasskeyError(w, err)

		return
	}

	s.renderJSON(w, http.StatusOK, map[string]bool{"registered": true})
}

func (s *Server) handleBeginPasskeyLogin(w http.ResponseWriter, req *http.Request) {
	req.Body = http.MaxBytesReader(w, req.Body, passkeyJSONMaxBytes)
	if err := s.csrf.validate(req); err != nil {
		s.renderJSONError(w, http.StatusForbidden, "Could not validate request.")

		return
	}

	result, err := s.auth.BeginPasskeyLogin(req.Context())
	if err != nil {
		s.renderPasskeyError(w, err)

		return
	}
	if result.Assertion == nil {
		s.renderJSONError(w, http.StatusInternalServerError, "Could not start passkey login.")

		return
	}
	ceremonyID, err := s.passkeySessions.PutLogin(
		req.Context(),
		passkeysession.LoginFromBegin(result),
	)
	if err != nil {
		s.renderJSONError(w, http.StatusInternalServerError, "Could not start passkey login.")

		return
	}

	s.renderJSON(w, http.StatusOK, beginPasskeyResponse{
		CeremonyID: ceremonyID,
		Options:    result.Assertion,
	})
}

func (s *Server) handleFinishPasskeyLogin(w http.ResponseWriter, req *http.Request) {
	if err := s.csrf.validate(req); err != nil {
		s.renderJSONError(w, http.StatusForbidden, "Could not validate request.")

		return
	}

	input, ok := s.decodeFinishPasskeyRequest(w, req)
	if !ok {
		return
	}
	login, err := s.passkeySessions.TakeLogin(req.Context(), input.CeremonyID)
	if err != nil {
		s.renderPasskeyCeremonyError(w, err)

		return
	}
	result, err := s.auth.FinishPasskeyLogin(req.Context(), login.SessionData, input.Response)
	if err != nil {
		s.renderPasskeyError(w, err)

		return
	}

	authflow.SetAccessCookie(w, result.AccessToken)
	s.renderJSON(w, http.StatusOK, map[string]string{"redirect": "/new"})
}

func (s *Server) decodeFinishPasskeyRequest(
	w http.ResponseWriter,
	req *http.Request,
) (finishPasskeyRequest, bool) {
	req.Body = http.MaxBytesReader(w, req.Body, passkeyJSONMaxBytes)
	var input finishPasskeyRequest
	if err := json.NewDecoder(req.Body).Decode(&input); err != nil {
		s.renderJSONError(w, http.StatusBadRequest, "Could not read passkey response.")

		return finishPasskeyRequest{}, false
	}
	input.CeremonyID = strings.TrimSpace(input.CeremonyID)
	if input.CeremonyID == "" {
		s.renderJSONError(w, http.StatusBadRequest, "Passkey ceremony ID is required.")

		return finishPasskeyRequest{}, false
	}
	if len(input.Response) == 0 || string(input.Response) == "null" {
		s.renderJSONError(w, http.StatusBadRequest, "Passkey response is required.")

		return finishPasskeyRequest{}, false
	}
	if !json.Valid(input.Response) {
		s.renderJSONError(w, http.StatusBadRequest, "Passkey response is malformed.")

		return finishPasskeyRequest{}, false
	}

	return input, true
}

func (s *Server) renderPasskeyCeremonyError(w http.ResponseWriter, err error) {
	if errors.Is(err, passkeysession.ErrNotFound) || errors.Is(err, passkeysession.ErrExpired) {
		s.renderJSONError(w, http.StatusUnauthorized, "Passkey ceremony is invalid.")

		return
	}

	s.renderJSONError(w, http.StatusInternalServerError, "Could not load passkey ceremony.")
}

func (s *Server) renderPasskeyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, authkit.ErrUnauthenticated), errors.Is(err, authkit.ErrUnresolvedIdentity):
		s.renderJSONError(w, http.StatusUnauthorized, "Passkey verification failed.")
	case errors.Is(err, passkey.ErrCredentialExists), errors.Is(err, passkey.ErrUserExists):
		s.renderJSONError(w, http.StatusConflict, "Passkey is already registered.")
	default:
		s.renderJSONError(w, http.StatusInternalServerError, "Passkey operation failed.")
	}
}

func (s *Server) renderJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set(contentTypeHeader, jsonContentType)
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		return
	}
}

func (s *Server) renderJSONError(w http.ResponseWriter, status int, message string) {
	s.renderJSON(w, status, map[string]string{"error": message})
}

func (s *Server) renderPasskeys(w http.ResponseWriter, req *http.Request, status int, message string) {
	token, err := s.csrf.token(w, req)
	if err != nil {
		s.renderError(w, http.StatusInternalServerError, "Could not prepare page.")

		return
	}

	s.render(w, status, pagePasskeys, pageData{
		Title:     "Passkeys",
		CSRFToken: token,
		Error:     message,
	})
}
