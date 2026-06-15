package httpui

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	jwxjwt "github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/access/jwt"
	"github.com/meigma/authkit/exchange"
	"github.com/meigma/authkit/proof/oidc"
	"github.com/meigma/authkit/proof/passkey"
	passkeysession "github.com/meigma/authkit/proof/passkey/session"
	authmemory "github.com/meigma/authkit/store/memory"
	"github.com/meigma/authkit/testkit/internal/authflow"
	"github.com/meigma/authkit/testkit/internal/paste"
	testkitmemory "github.com/meigma/authkit/testkit/internal/store/memory"
)

const testPasteID = "paste-1"

func TestServerRendersPublicPages(t *testing.T) {
	server := newTestServer(t, testPasteID)

	tests := []struct {
		name       string
		path       string
		wantStatus int
		wantBody   string
	}{
		{
			name:       "index",
			path:       "/",
			wantStatus: http.StatusOK,
			wantBody:   "No pastes yet.",
		},
		{
			name:       "login form",
			path:       "/login",
			wantStatus: http.StatusOK,
			wantBody:   "Sign in",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			server.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, tt.path, nil))

			assert.Equal(t, tt.wantStatus, recorder.Code)
			assert.Contains(t, recorder.Body.String(), tt.wantBody)
			assert.Equal(t, htmlContentType, recorder.Header().Get(contentTypeHeader))
		})
	}

	loginRecorder := httptest.NewRecorder()
	server.ServeHTTP(loginRecorder, httptest.NewRequest(http.MethodGet, "/login", nil))
	assert.Contains(t, loginRecorder.Body.String(), `name="csrf_token"`)
	assert.Contains(t, loginRecorder.Body.String(), `data-passkey-login`)
	assert.NotEmpty(t, findCookie(t, loginRecorder, csrfCookieName).Value)
}

func TestServerUsesDefaultPasskeySessionStore(t *testing.T) {
	server := newFakeAuthServer(t, &fakeAuthRuntime{})

	_, ok := server.passkeySessions.(*passkeysession.MemoryStore)
	assert.True(t, ok)
}

func TestServerUsesConfiguredPasskeySessionStore(t *testing.T) {
	store := passkeysession.NewMemoryStore()
	server := newFakeAuthServer(t, &fakeAuthRuntime{}, WithPasskeySessionStore(store))

	assert.Same(t, store, server.passkeySessions)
}

func TestServerRequiresAuthenticationForPasteCreation(t *testing.T) {
	server := newTestServer(t, testPasteID)

	tests := []struct {
		name string
		req  *http.Request
	}{
		{
			name: "new paste form",
			req:  httptest.NewRequest(http.MethodGet, "/new", nil),
		},
		{
			name: "passkey registration page",
			req:  httptest.NewRequest(http.MethodGet, "/passkeys", nil),
		},
		{
			name: "create paste",
			req: newPostFormRequest(t, "/pastes", url.Values{
				"body": {"hello"},
			}),
		},
		{
			name: "edit paste",
			req:  httptest.NewRequest(http.MethodGet, "/p/"+testPasteID+"/edit", nil),
		},
		{
			name: "update paste",
			req: newPostFormRequest(t, "/p/"+testPasteID+"/edit", url.Values{
				"body": {"updated"},
			}),
		},
		{
			name: "delete paste",
			req:  newPostFormRequest(t, "/p/"+testPasteID+"/delete", nil),
		},
		{
			name: "API token is not a runtime bearer token",
			req: newAuthorizedRequest(
				httptest.NewRequest(http.MethodGet, "/new", nil),
				bearer(server.auth.SeedAPIToken),
			),
		},
		{
			name: "API token is not an edit bearer token",
			req: newAuthorizedRequest(
				httptest.NewRequest(http.MethodGet, "/p/"+testPasteID+"/edit", nil),
				bearer(server.auth.SeedAPIToken),
			),
		},
		{
			name: "API token is not an access cookie",
			req: newCookieRequest(
				httptest.NewRequest(http.MethodGet, "/new", nil),
				&http.Cookie{Name: authflow.CookieName, Value: server.auth.SeedAPIToken},
			),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			server.ServeHTTP(recorder, tt.req)

			assert.Equal(t, http.StatusSeeOther, recorder.Code)
			assert.Equal(t, authflow.LoginPath, recorder.Header().Get("Location"))
		})
	}
}

func TestServerPasskeyRegistrationBeginRequiresAuthenticationAndCSRF(t *testing.T) {
	server := newTestServer(t, testPasteID)
	csrfCookie := csrfFromLogin(t, server)

	unauthenticatedReq := newPostJSONRequest(t, "/auth/passkey/register/begin", `{}`)
	unauthenticatedReq.Header.Set(csrfHeaderName, csrfCookie.Value)
	unauthenticatedReq.AddCookie(csrfCookie)
	unauthenticatedRecorder := httptest.NewRecorder()
	server.ServeHTTP(unauthenticatedRecorder, unauthenticatedReq)
	assert.Equal(t, http.StatusSeeOther, unauthenticatedRecorder.Code)
	assert.Equal(t, authflow.LoginPath, unauthenticatedRecorder.Header().Get("Location"))

	browser := exchangeAccessCookie(t, server)
	missingCSRFReq := newPostJSONRequest(t, "/auth/passkey/register/begin", `{}`)
	missingCSRFReq.AddCookie(browser.access)
	missingCSRFRecorder := httptest.NewRecorder()
	server.ServeHTTP(missingCSRFRecorder, missingCSRFReq)
	assert.Equal(t, http.StatusForbidden, missingCSRFRecorder.Code)

	beginReq := newPostJSONRequest(t, "/auth/passkey/register/begin", `{}`)
	beginReq.Header.Set(csrfHeaderName, browser.csrf.Value)
	beginReq.AddCookie(browser.access)
	beginReq.AddCookie(browser.csrf)
	beginRecorder := httptest.NewRecorder()
	server.ServeHTTP(beginRecorder, beginReq)
	require.Equal(t, http.StatusOK, beginRecorder.Code)
	assert.True(t, strings.HasPrefix(beginRecorder.Header().Get(contentTypeHeader), "application/json"))
	assert.Contains(t, beginRecorder.Body.String(), `"ceremony_id"`)
	assert.Contains(t, beginRecorder.Body.String(), `"options"`)
}

func TestServerPasskeyLoginBeginRequiresCSRF(t *testing.T) {
	server := newTestServer(t, testPasteID)
	csrfCookie := csrfFromLogin(t, server)

	missingCSRFReq := newPostJSONRequest(t, "/auth/passkey/login/begin", `{}`)
	missingCSRFRecorder := httptest.NewRecorder()
	server.ServeHTTP(missingCSRFRecorder, missingCSRFReq)
	assert.Equal(t, http.StatusForbidden, missingCSRFRecorder.Code)

	beginReq := newPostJSONRequest(t, "/auth/passkey/login/begin", `{}`)
	beginReq.Header.Set(csrfHeaderName, csrfCookie.Value)
	beginReq.AddCookie(csrfCookie)
	beginRecorder := httptest.NewRecorder()
	server.ServeHTTP(beginRecorder, beginReq)
	require.Equal(t, http.StatusOK, beginRecorder.Code)
	assert.True(t, strings.HasPrefix(beginRecorder.Header().Get(contentTypeHeader), "application/json"))
	assert.Contains(t, beginRecorder.Body.String(), `"ceremony_id"`)
	assert.Contains(t, beginRecorder.Body.String(), `"options"`)
}

func TestServerPasskeyBeginLimitsCSRFFormBody(t *testing.T) {
	server := newTestServer(t, testPasteID)
	browser := exchangeAccessCookie(t, server)
	loginCSRF := csrfFromLogin(t, server)

	tests := []struct {
		name    string
		path    string
		cookies []*http.Cookie
	}{
		{
			name:    "registration begin",
			path:    "/auth/passkey/register/begin",
			cookies: []*http.Cookie{browser.access, browser.csrf},
		},
		{
			name:    "login begin",
			path:    "/auth/passkey/login/begin",
			cookies: []*http.Cookie{loginCSRF},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := url.Values{
				csrfFieldName: {strings.Repeat("a", passkeyJSONMaxBytes*2)},
			}.Encode()
			reader := newCountingReader(body)
			req := httptest.NewRequest(http.MethodPost, tt.path, reader)
			req.Header.Set(contentTypeHeader, "application/x-www-form-urlencoded")
			for _, cookie := range tt.cookies {
				req.AddCookie(cookie)
			}
			recorder := httptest.NewRecorder()

			server.ServeHTTP(recorder, req)

			assert.Equal(t, http.StatusForbidden, recorder.Code)
			assert.LessOrEqual(t, reader.bytesRead, passkeyJSONMaxBytes+1)
		})
	}
}

func TestServerPasskeyLoginFinishSetsAccessCookie(t *testing.T) {
	auth := &fakeAuthRuntime{
		finishPasskeyLoginResult: exchange.IdentityResult{
			Principal: authkit.Principal{ID: "principal-1"},
			AccessToken: jwt.IssuedToken{
				JWT:         "access-token",
				PrincipalID: "principal-1",
				ExpiresAt:   fixedTime().Add(time.Hour),
			},
		},
	}
	server := newFakeAuthServer(t, auth)
	csrfCookie := csrfFromLoginHandler(t, server)
	ceremonyID, err := server.passkeySessions.PutLogin(context.Background(), passkeysession.Login{
		SessionData: webauthn.SessionData{
			Challenge: "login-challenge",
			Expires:   time.Now().Add(time.Minute),
		},
	})
	require.NoError(t, err)
	req := newPostJSONRequest(
		t,
		"/auth/passkey/login/finish",
		`{"ceremony_id":"`+ceremonyID+`","response":{"id":"credential"}}`,
	)
	req.Header.Set(csrfHeaderName, csrfCookie.Value)
	req.AddCookie(csrfCookie)

	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, req)

	require.Equal(t, http.StatusOK, recorder.Code)
	assert.JSONEq(t, `{"redirect":"/new"}`, recorder.Body.String())
	assert.Equal(t, "access-token", findCookie(t, recorder, authflow.CookieName).Value)
	require.Len(t, auth.finishPasskeyLoginRequests, 1)
	assert.Equal(t, "login-challenge", auth.finishPasskeyLoginRequests[0].session.Challenge)
	assert.JSONEq(t, `{"id":"credential"}`, string(auth.finishPasskeyLoginRequests[0].response))
}

func TestServerRejectsPasskeyLoginFinishCeremonyFailures(t *testing.T) {
	tests := []struct {
		name       string
		prepare    func(*testing.T, *Server) string
		body       func(string) string
		wantStatus int
	}{
		{
			name:       "missing ceremony ID",
			body:       func(string) string { return `{"response":{"id":"credential"}}` },
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "expired ceremony",
			prepare: func(t *testing.T, server *Server) string {
				t.Helper()
				id, err := server.passkeySessions.PutLogin(context.Background(), passkeysession.Login{
					SessionData: webauthn.SessionData{
						Challenge: "expired-login",
						Expires:   time.Now().Add(-time.Minute),
					},
				})
				require.NoError(t, err)

				return id
			},
			body:       finishPasskeyBody,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "reused ceremony",
			prepare: func(t *testing.T, server *Server) string {
				t.Helper()
				id, err := server.passkeySessions.PutLogin(context.Background(), passkeysession.Login{
					SessionData: webauthn.SessionData{
						Challenge: "reused-login",
						Expires:   time.Now().Add(time.Minute),
					},
				})
				require.NoError(t, err)
				csrfCookie := csrfFromLoginHandler(t, server)
				req := newPostJSONRequest(t, "/auth/passkey/login/finish", finishPasskeyBody(id))
				req.Header.Set(csrfHeaderName, csrfCookie.Value)
				req.AddCookie(csrfCookie)
				recorder := httptest.NewRecorder()
				server.ServeHTTP(recorder, req)
				require.Equal(t, http.StatusOK, recorder.Code)

				return id
			},
			body:       finishPasskeyBody,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "malformed response",
			prepare: func(t *testing.T, server *Server) string {
				t.Helper()
				id, err := server.passkeySessions.PutLogin(context.Background(), passkeysession.Login{
					SessionData: webauthn.SessionData{
						Challenge: "malformed-login",
						Expires:   time.Now().Add(time.Minute),
					},
				})
				require.NoError(t, err)

				return id
			},
			body: func(id string) string {
				return `{"ceremony_id":"` + id + `","response":`
			},
			wantStatus: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth := &fakeAuthRuntime{
				finishPasskeyLoginResult: exchange.IdentityResult{
					AccessToken: jwt.IssuedToken{
						JWT:         "access-token",
						PrincipalID: "principal-1",
						ExpiresAt:   fixedTime().Add(time.Hour),
					},
				},
			}
			server := newFakeAuthServer(t, auth)
			csrfCookie := csrfFromLoginHandler(t, server)
			var ceremonyID string
			if tt.prepare != nil {
				ceremonyID = tt.prepare(t, server)
			}
			req := newPostJSONRequest(t, "/auth/passkey/login/finish", tt.body(ceremonyID))
			req.Header.Set(csrfHeaderName, csrfCookie.Value)
			req.AddCookie(csrfCookie)
			recorder := httptest.NewRecorder()
			server.ServeHTTP(recorder, req)

			assert.Equal(t, tt.wantStatus, recorder.Code)
		})
	}
}

func TestServerRejectsPasskeyRegistrationFinishCeremonyFailures(t *testing.T) {
	server := newTestServer(t, testPasteID)
	browser := exchangeAccessCookie(t, server)
	validSession := func(expires time.Time) string {
		id, err := server.passkeySessions.PutRegistration(context.Background(), passkeysession.Registration{
			SessionData: webauthn.SessionData{
				Challenge: "registration-challenge",
				Expires:   expires,
			},
			User: passkey.User{
				RPID:        "localhost",
				PrincipalID: server.auth.Principal.ID,
				Handle:      []byte("handle"),
				Name:        "testkit@example.test",
				DisplayName: "Testkit author",
			},
		})
		require.NoError(t, err)

		return id
	}

	tests := []struct {
		name       string
		body       string
		wantStatus int
	}{
		{
			name:       "missing ceremony ID",
			body:       `{"response":{"id":"credential"}}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "expired ceremony",
			body:       finishPasskeyBody(validSession(time.Now().Add(-time.Minute))),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "reused ceremony",
			body: func() string {
				ceremonyID := validSession(time.Now().Add(time.Minute))
				req := newPostJSONRequest(t, "/auth/passkey/register/finish", finishPasskeyBody(ceremonyID))
				req.Header.Set(csrfHeaderName, browser.csrf.Value)
				req.AddCookie(browser.access)
				req.AddCookie(browser.csrf)
				recorder := httptest.NewRecorder()
				server.ServeHTTP(recorder, req)
				require.Equal(t, http.StatusUnauthorized, recorder.Code)

				return finishPasskeyBody(ceremonyID)
			}(),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "malformed response",
			body:       `{"ceremony_id":"` + validSession(time.Now().Add(time.Minute)) + `","response":`,
			wantStatus: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := newPostJSONRequest(t, "/auth/passkey/register/finish", tt.body)
			req.Header.Set(csrfHeaderName, browser.csrf.Value)
			req.AddCookie(browser.access)
			req.AddCookie(browser.csrf)
			recorder := httptest.NewRecorder()
			server.ServeHTTP(recorder, req)

			assert.Equal(t, tt.wantStatus, recorder.Code)
		})
	}
}

func TestServerRejectsDirectOIDCTokensForPasteRoutes(t *testing.T) {
	server, token := newOIDCTestServer(t, testPasteID)
	csrfCookie := csrfFromLogin(t, server)

	tests := []struct {
		name string
		req  *http.Request
	}{
		{
			name: "new paste bearer",
			req: newAuthorizedRequest(
				httptest.NewRequest(http.MethodGet, "/new", nil),
				bearer(token),
			),
		},
		{
			name: "new paste cookie",
			req: newCookieRequest(
				httptest.NewRequest(http.MethodGet, "/new", nil),
				&http.Cookie{Name: authflow.CookieName, Value: token},
			),
		},
		{
			name: "edit paste bearer",
			req: newAuthorizedRequest(
				httptest.NewRequest(http.MethodGet, "/p/"+testPasteID+"/edit", nil),
				bearer(token),
			),
		},
		{
			name: "create paste bearer",
			req: func() *http.Request {
				req := newAuthorizedRequest(
					newPostFormRequest(t, "/pastes", url.Values{
						"body":        {"hello"},
						csrfFieldName: {csrfCookie.Value},
					}),
					bearer(token),
				)
				req.AddCookie(csrfCookie)

				return req
			}(),
		},
		{
			name: "create paste cookie",
			req: func() *http.Request {
				req := newPostFormRequest(t, "/pastes", url.Values{
					"body":        {"hello"},
					csrfFieldName: {csrfCookie.Value},
				})
				req.AddCookie(csrfCookie)
				req.AddCookie(&http.Cookie{Name: authflow.CookieName, Value: token})

				return req
			}(),
		},
		{
			name: "delete paste bearer",
			req: func() *http.Request {
				req := newAuthorizedRequest(
					newPostFormRequest(t, "/p/"+testPasteID+"/delete", url.Values{
						csrfFieldName: {csrfCookie.Value},
					}),
					bearer(token),
				)
				req.AddCookie(csrfCookie)

				return req
			}(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			server.ServeHTTP(recorder, tt.req)

			assert.Equal(t, http.StatusSeeOther, recorder.Code)
			assert.Equal(t, authflow.LoginPath, recorder.Header().Get("Location"))
		})
	}
}

func TestServerExchangesAPITokenAndCreatesPaste(t *testing.T) {
	server := newTestServer(t, testPasteID)
	browser := exchangeAccessCookie(t, server)

	newRecorder := httptest.NewRecorder()
	newReq := httptest.NewRequest(http.MethodGet, "/new", nil)
	newReq.AddCookie(browser.access)
	newReq.AddCookie(browser.csrf)
	server.ServeHTTP(newRecorder, newReq)

	require.Equal(t, http.StatusOK, newRecorder.Code)
	assert.Contains(t, newRecorder.Body.String(), "Create paste")
	assert.Contains(t, newRecorder.Body.String(), `name="csrf_token"`)

	createRecorder := httptest.NewRecorder()
	createReq := newPostFormRequest(t, "/pastes", url.Values{
		"title":       {"Example title"},
		"body":        {"hello from the paste"},
		"syntax":      {"text"},
		csrfFieldName: {browser.csrf.Value},
	})
	createReq.AddCookie(browser.access)
	createReq.AddCookie(browser.csrf)
	server.ServeHTTP(createRecorder, createReq)

	require.Equal(t, http.StatusSeeOther, createRecorder.Code)
	assert.Equal(t, "/p/"+testPasteID, createRecorder.Header().Get("Location"))

	pasteRecorder := httptest.NewRecorder()
	server.ServeHTTP(pasteRecorder, httptest.NewRequest(http.MethodGet, "/p/"+testPasteID, nil))

	assert.Equal(t, http.StatusOK, pasteRecorder.Code)
	assert.Contains(t, pasteRecorder.Body.String(), "Example title")
	assert.Contains(t, pasteRecorder.Body.String(), "hello from the paste")
	assert.Contains(t, pasteRecorder.Body.String(), "text")
	created, err := server.pastes.Read(context.Background(), testPasteID)
	require.NoError(t, err)
	assert.Equal(t, server.auth.Principal.ID, created.OwnerPrincipalID)

	rawRecorder := httptest.NewRecorder()
	server.ServeHTTP(rawRecorder, httptest.NewRequest(http.MethodGet, "/raw/"+testPasteID, nil))

	assert.Equal(t, http.StatusOK, rawRecorder.Code)
	assert.Equal(t, plainContentType, rawRecorder.Header().Get(contentTypeHeader))
	assert.Equal(t, "hello from the paste", rawRecorder.Body.String())

	indexRecorder := httptest.NewRecorder()
	server.ServeHTTP(indexRecorder, httptest.NewRequest(http.MethodGet, "/", nil))

	assert.Equal(t, http.StatusOK, indexRecorder.Code)
	assert.Contains(t, indexRecorder.Body.String(), "Example title")
	assert.Contains(t, indexRecorder.Body.String(), "/p/"+testPasteID)
}

func TestServerExchangesOIDCTokenAndCreatesPaste(t *testing.T) {
	server, token := newOIDCTestServer(t, testPasteID)
	csrfCookie := csrfFromLogin(t, server)
	req := newPostFormRequest(t, "/auth/oidc-token", url.Values{
		"oidc_token":  {token},
		csrfFieldName: {csrfCookie.Value},
	})
	req.AddCookie(csrfCookie)
	exchangeRecorder := httptest.NewRecorder()
	server.ServeHTTP(exchangeRecorder, req)

	require.Equal(t, http.StatusSeeOther, exchangeRecorder.Code)
	assert.Equal(t, "/new", exchangeRecorder.Header().Get("Location"))
	accessCookie := findCookie(t, exchangeRecorder, authflow.CookieName)
	assert.NotEmpty(t, accessCookie.Value)

	createRecorder := httptest.NewRecorder()
	createReq := newPostFormRequest(t, "/pastes", url.Values{
		"title":       {"OIDC paste"},
		"body":        {"created with OIDC exchange"},
		"syntax":      {"text"},
		csrfFieldName: {csrfCookie.Value},
	})
	createReq.AddCookie(accessCookie)
	createReq.AddCookie(csrfCookie)
	server.ServeHTTP(createRecorder, createReq)

	require.Equal(t, http.StatusSeeOther, createRecorder.Code)
	assert.Equal(t, "/p/"+testPasteID, createRecorder.Header().Get("Location"))

	pasteRecorder := httptest.NewRecorder()
	server.ServeHTTP(pasteRecorder, httptest.NewRequest(http.MethodGet, "/p/"+testPasteID, nil))

	assert.Equal(t, http.StatusOK, pasteRecorder.Code)
	assert.Contains(t, pasteRecorder.Body.String(), "OIDC paste")
	assert.Contains(t, pasteRecorder.Body.String(), "created with OIDC exchange")
	created, err := server.pastes.Read(context.Background(), testPasteID)
	require.NoError(t, err)
	assert.Equal(t, principalByDisplayName(t, server, "Ada Lovelace").ID, created.OwnerPrincipalID)
}

func TestServerOwnerEditsAndDeletesPaste(t *testing.T) {
	server := newTestServer(t, testPasteID)
	browser := exchangeAccessCookie(t, server)
	createPaste(t, server, browser, url.Values{
		"title":  {"Original"},
		"body":   {"original body"},
		"syntax": {"text"},
	})

	editRecorder := httptest.NewRecorder()
	editReq := httptest.NewRequest(http.MethodGet, "/p/"+testPasteID+"/edit", nil)
	editReq.AddCookie(browser.access)
	server.ServeHTTP(editRecorder, editReq)

	require.Equal(t, http.StatusOK, editRecorder.Code)
	assert.Contains(t, editRecorder.Body.String(), "Edit paste")
	assert.Contains(t, editRecorder.Body.String(), "original body")
	assert.Contains(t, editRecorder.Body.String(), `name="csrf_token"`)

	updateRecorder := httptest.NewRecorder()
	updateReq := newPostFormRequest(t, "/p/"+testPasteID+"/edit", url.Values{
		"title":       {"Updated"},
		"body":        {"updated body"},
		"syntax":      {"markdown"},
		csrfFieldName: {browser.csrf.Value},
	})
	updateReq.AddCookie(browser.access)
	updateReq.AddCookie(browser.csrf)
	server.ServeHTTP(updateRecorder, updateReq)

	require.Equal(t, http.StatusSeeOther, updateRecorder.Code)
	assert.Equal(t, "/p/"+testPasteID, updateRecorder.Header().Get("Location"))
	updated, err := server.pastes.Read(context.Background(), testPasteID)
	require.NoError(t, err)
	assert.Equal(t, "Updated", updated.Title)
	assert.Equal(t, "updated body", updated.Body)
	assert.Equal(t, "markdown", updated.Syntax)
	assert.Equal(t, server.auth.Principal.ID, updated.OwnerPrincipalID)

	deleteRecorder := httptest.NewRecorder()
	deleteReq := newPostFormRequest(t, "/p/"+testPasteID+"/delete", url.Values{
		csrfFieldName: {browser.csrf.Value},
	})
	deleteReq.AddCookie(browser.access)
	deleteReq.AddCookie(browser.csrf)
	server.ServeHTTP(deleteRecorder, deleteReq)

	require.Equal(t, http.StatusSeeOther, deleteRecorder.Code)
	assert.Equal(t, "/", deleteRecorder.Header().Get("Location"))
	_, err = server.pastes.Read(context.Background(), testPasteID)
	require.ErrorIs(t, err, paste.ErrPasteNotFound)
}

func TestServerRejectsNonOwnerEditAndDelete(t *testing.T) {
	server, oidcToken := newOIDCTestServer(t, testPasteID)
	ownerBrowser := exchangeAccessCookie(t, server)
	createPaste(t, server, ownerBrowser, url.Values{
		"title": {"Owner paste"},
		"body":  {"owned body"},
	})
	nonOwnerBrowser := exchangeOIDCAccessCookie(t, server, oidcToken)

	tests := []struct {
		name string
		req  *http.Request
	}{
		{
			name: "edit page",
			req: func() *http.Request {
				req := httptest.NewRequest(http.MethodGet, "/p/"+testPasteID+"/edit", nil)
				req.AddCookie(nonOwnerBrowser.access)

				return req
			}(),
		},
		{
			name: "update",
			req: func() *http.Request {
				req := newPostFormRequest(t, "/p/"+testPasteID+"/edit", url.Values{
					"title":       {"Stolen"},
					"body":        {"changed"},
					csrfFieldName: {nonOwnerBrowser.csrf.Value},
				})
				req.AddCookie(nonOwnerBrowser.access)
				req.AddCookie(nonOwnerBrowser.csrf)

				return req
			}(),
		},
		{
			name: "delete",
			req: func() *http.Request {
				req := newPostFormRequest(t, "/p/"+testPasteID+"/delete", url.Values{
					csrfFieldName: {nonOwnerBrowser.csrf.Value},
				})
				req.AddCookie(nonOwnerBrowser.access)
				req.AddCookie(nonOwnerBrowser.csrf)

				return req
			}(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			server.ServeHTTP(recorder, tt.req)

			assert.Equal(t, http.StatusForbidden, recorder.Code)
		})
	}

	found, err := server.pastes.Read(context.Background(), testPasteID)
	require.NoError(t, err)
	assert.Equal(t, "Owner paste", found.Title)
	assert.Equal(t, "owned body", found.Body)
	assert.Equal(t, server.auth.Principal.ID, found.OwnerPrincipalID)
}

func TestServerRejectsInvalidAPITokenExchange(t *testing.T) {
	server := newTestServer(t, testPasteID)
	csrfCookie := csrfFromLogin(t, server)

	recorder := httptest.NewRecorder()
	req := newPostFormRequest(t, "/auth/token", url.Values{
		"api_token":   {"invalid"},
		csrfFieldName: {csrfCookie.Value},
	})
	req.AddCookie(csrfCookie)
	server.ServeHTTP(recorder, req)

	assert.Equal(t, http.StatusUnauthorized, recorder.Code)
	assert.Contains(t, recorder.Body.String(), "API token is invalid.")
	assert.NotContains(t, recorder.Body.String(), `value="invalid"`)
}

func TestServerRejectsEmptyPasteBody(t *testing.T) {
	server := newTestServer(t, testPasteID)
	browser := exchangeAccessCookie(t, server)

	req := newPostFormRequest(t, "/pastes", url.Values{
		"title":       {"Empty paste"},
		"body":        {" \n\t "},
		csrfFieldName: {browser.csrf.Value},
	})
	req.AddCookie(browser.access)
	req.AddCookie(browser.csrf)
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, req)

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Contains(t, recorder.Body.String(), "Paste body is required.")
	assert.Contains(t, recorder.Body.String(), "Empty paste")
}

func TestServerLogoutClearsAccessCookie(t *testing.T) {
	server := newTestServer(t, testPasteID)
	browser := exchangeAccessCookie(t, server)

	req := newPostFormRequest(t, "/logout", url.Values{
		csrfFieldName: {browser.csrf.Value},
	})
	req.AddCookie(browser.access)
	req.AddCookie(browser.csrf)
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, req)

	require.Equal(t, http.StatusSeeOther, recorder.Code)
	assert.Equal(t, "/", recorder.Header().Get("Location"))
	cleared := findCookie(t, recorder, authflow.CookieName)
	assert.Equal(t, -1, cleared.MaxAge)
	assert.Empty(t, cleared.Value)
}

func TestServerReturnsNotFoundForMissingPaste(t *testing.T) {
	server := newTestServer(t, testPasteID)

	tests := []struct {
		name string
		path string
	}{
		{name: "paste page", path: "/p/missing"},
		{name: "raw paste", path: "/raw/missing"},
		{name: "unknown route", path: "/missing"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			server.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, tt.path, nil))

			assert.Equal(t, http.StatusNotFound, recorder.Code)
		})
	}
}

func TestServerReturnsNotFoundForMissingProtectedPasteActions(t *testing.T) {
	server := newTestServer(t, testPasteID)
	browser := exchangeAccessCookie(t, server)

	tests := []struct {
		name string
		req  *http.Request
	}{
		{
			name: "edit",
			req: func() *http.Request {
				req := httptest.NewRequest(http.MethodGet, "/p/missing/edit", nil)
				req.AddCookie(browser.access)

				return req
			}(),
		},
		{
			name: "update",
			req: func() *http.Request {
				req := newPostFormRequest(t, "/p/missing/edit", url.Values{
					"body":        {"updated"},
					csrfFieldName: {browser.csrf.Value},
				})
				req.AddCookie(browser.access)
				req.AddCookie(browser.csrf)

				return req
			}(),
		},
		{
			name: "delete",
			req: func() *http.Request {
				req := newPostFormRequest(t, "/p/missing/delete", url.Values{
					csrfFieldName: {browser.csrf.Value},
				})
				req.AddCookie(browser.access)
				req.AddCookie(browser.csrf)

				return req
			}(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			server.ServeHTTP(recorder, tt.req)

			assert.Equal(t, http.StatusNotFound, recorder.Code)
		})
	}
}

func TestServerRejectsMissingCSRFToken(t *testing.T) {
	server := newTestServer(t, testPasteID)
	browser := exchangeAccessCookie(t, server)
	createPaste(t, server, browser, url.Values{
		"body": {"hello"},
	})

	tests := []struct {
		name string
		req  *http.Request
	}{
		{
			name: "API-token exchange",
			req: newPostFormRequest(t, "/auth/token", url.Values{
				"api_token": {server.auth.SeedAPIToken},
			}),
		},
		{
			name: "OIDC-token exchange",
			req: newPostFormRequest(t, "/auth/oidc-token", url.Values{
				"oidc_token": {"not-a-token"},
			}),
		},
		{
			name: "paste create",
			req: func() *http.Request {
				req := newPostFormRequest(t, "/pastes", url.Values{
					"body": {"hello"},
				})
				req.AddCookie(browser.access)

				return req
			}(),
		},
		{
			name: "paste update",
			req: func() *http.Request {
				req := newPostFormRequest(t, "/p/"+testPasteID+"/edit", url.Values{
					"body": {"updated"},
				})
				req.AddCookie(browser.access)

				return req
			}(),
		},
		{
			name: "paste delete",
			req: func() *http.Request {
				req := newPostFormRequest(t, "/p/"+testPasteID+"/delete", nil)
				req.AddCookie(browser.access)

				return req
			}(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			server.ServeHTTP(recorder, tt.req)

			assert.Equal(t, http.StatusForbidden, recorder.Code)
			assert.Contains(t, recorder.Body.String(), "Could not validate form.")
		})
	}
}

type testServer struct {
	*Server

	auth      *authflow.Runtime
	authStore *authmemory.Store
}

func newTestServer(t *testing.T, ids ...string) *testServer {
	t.Helper()

	return newTestServerWithAuth(t, ids, nil)
}

func newTestServerWithAuth(
	t *testing.T,
	ids []string,
	setupAuthStore func(*testing.T, *authmemory.Store),
	authOptions ...authflow.Option,
) *testServer {
	t.Helper()

	sequence := sequentialIDs(ids...)
	service, err := paste.NewService(
		testkitmemory.NewStore(),
		paste.WithIDGenerator(sequence.next),
		paste.WithClock(fixedTime),
	)
	require.NoError(t, err)

	authStore := authmemory.NewStore()
	if setupAuthStore != nil {
		setupAuthStore(t, authStore)
	}
	runtimeOptions := []authflow.Option{
		authflow.WithClock(fixedTime),
	}
	runtimeOptions = append(runtimeOptions, authOptions...)
	authRuntime, err := authflow.NewRuntime(
		context.Background(),
		authStore,
		runtimeOptions...,
	)
	require.NoError(t, err)
	server, err := NewServer(service, authRuntime)
	require.NoError(t, err)

	return &testServer{
		Server:    server,
		auth:      authRuntime,
		authStore: authStore,
	}
}

func newFakeAuthServer(t *testing.T, auth *fakeAuthRuntime, opts ...Option) *Server {
	t.Helper()

	sequence := sequentialIDs(testPasteID)
	service, err := paste.NewService(
		testkitmemory.NewStore(),
		paste.WithIDGenerator(sequence.next),
		paste.WithClock(fixedTime),
	)
	require.NoError(t, err)
	server, err := newServer(service, auth, opts...)
	require.NoError(t, err)

	return server
}

func newOIDCTestServer(t *testing.T, ids ...string) (*testServer, string) {
	t.Helper()

	issuer := newTestIssuer(t)
	provider := issuer.provider()
	provider.ForwardedClaims = []authkit.ClaimPath{{"email"}, {"name"}}
	server := newTestServerWithAuth(
		t,
		ids,
		func(t *testing.T, store *authmemory.Store) {
			t.Helper()

			_, err := store.TrustProvider(context.Background(), provider)
			require.NoError(t, err)
		},
		authflow.WithOIDCOptions(oidc.WithHTTPClient(issuer.server.Client())),
	)
	token := issuer.sign(t, oidcTokenRequest{
		subject:   "user-123",
		audiences: []string{testAudience},
		expiresAt: fixedTime().Add(time.Hour),
		claims: map[string]any{
			"email": "ada@example.test",
			"name":  "Ada Lovelace",
		},
	})

	return server, token
}

type browserCookies struct {
	access *http.Cookie
	csrf   *http.Cookie
}

func exchangeAccessCookie(t *testing.T, server *testServer) browserCookies {
	t.Helper()

	csrfCookie := csrfFromLogin(t, server)
	req := newPostFormRequest(t, "/auth/token", url.Values{
		"api_token":   {server.auth.SeedAPIToken},
		csrfFieldName: {csrfCookie.Value},
	})
	req.AddCookie(csrfCookie)
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, req)

	require.Equal(t, http.StatusSeeOther, recorder.Code)
	assert.Equal(t, "/new", recorder.Header().Get("Location"))

	return browserCookies{
		access: findCookie(t, recorder, authflow.CookieName),
		csrf:   csrfCookie,
	}
}

func exchangeOIDCAccessCookie(t *testing.T, server *testServer, token string) browserCookies {
	t.Helper()

	csrfCookie := csrfFromLogin(t, server)
	req := newPostFormRequest(t, "/auth/oidc-token", url.Values{
		"oidc_token":  {token},
		csrfFieldName: {csrfCookie.Value},
	})
	req.AddCookie(csrfCookie)
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, req)

	require.Equal(t, http.StatusSeeOther, recorder.Code)
	assert.Equal(t, "/new", recorder.Header().Get("Location"))

	return browserCookies{
		access: findCookie(t, recorder, authflow.CookieName),
		csrf:   csrfCookie,
	}
}

func createPaste(t *testing.T, server *testServer, browser browserCookies, values url.Values) {
	t.Helper()

	form := maps.Clone(values)
	if form == nil {
		form = url.Values{}
	}
	form[csrfFieldName] = []string{browser.csrf.Value}
	req := newPostFormRequest(t, "/pastes", form)
	req.AddCookie(browser.access)
	req.AddCookie(browser.csrf)
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, req)

	require.Equal(t, http.StatusSeeOther, recorder.Code)
	assert.Equal(t, "/p/"+testPasteID, recorder.Header().Get("Location"))
}

func principalByDisplayName(t *testing.T, server *testServer, displayName string) authkit.Principal {
	t.Helper()

	principals, err := server.authStore.ListPrincipals(context.Background())
	require.NoError(t, err)
	for _, principal := range principals {
		if principal.DisplayName == displayName {
			return principal
		}
	}
	require.Failf(t, "missing principal", "principal %q was not found", displayName)

	return authkit.Principal{}
}

func csrfFromLogin(t *testing.T, server *testServer) *http.Cookie {
	t.Helper()

	return csrfFromLoginHandler(t, server)
}

func csrfFromLoginHandler(t *testing.T, server http.Handler) *http.Cookie {
	t.Helper()

	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/login", nil))
	require.Equal(t, http.StatusOK, recorder.Code)

	return findCookie(t, recorder, csrfCookieName)
}

func findCookie(t *testing.T, recorder *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()

	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	require.Failf(t, "missing cookie", "cookie %q was not set", name)

	return nil
}

func newPostFormRequest(t *testing.T, path string, values url.Values) *http.Request {
	t.Helper()

	body := ""
	if values != nil {
		body = values.Encode()
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set(contentTypeHeader, "application/x-www-form-urlencoded")

	return req
}

func newPostJSONRequest(t *testing.T, path string, body string) *http.Request {
	t.Helper()

	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set(contentTypeHeader, jsonContentType)

	return req
}

type countingReader struct {
	source    *strings.Reader
	bytesRead int
}

func newCountingReader(value string) *countingReader {
	return &countingReader{source: strings.NewReader(value)}
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.source.Read(p)
	r.bytesRead += n

	return n, err
}

func finishPasskeyBody(ceremonyID string) string {
	return `{"ceremony_id":"` + ceremonyID + `","response":{"id":"credential"}}`
}

func newAuthorizedRequest(req *http.Request, authorization string) *http.Request {
	req.Header.Set("Authorization", authorization)

	return req
}

func newCookieRequest(req *http.Request, cookie *http.Cookie) *http.Request {
	req.AddCookie(cookie)

	return req
}

func bearer(token string) string {
	return "Bearer " + token
}

type fakeAuthRuntime struct {
	beginPasskeyRegistrationResult    passkey.BeginRegistrationResult
	beginPasskeyRegistrationRequests  []authkit.Principal
	finishPasskeyRegistrationResult   passkey.FinishRegistrationResult
	finishPasskeyRegistrationRequests []finishPasskeyRegistrationCall
	beginPasskeyLoginResult           passkey.BeginLoginResult
	beginPasskeyLoginRequests         int
	finishPasskeyLoginResult          exchange.IdentityResult
	finishPasskeyLoginRequests        []finishPasskeyLoginCall
}

type finishPasskeyRegistrationCall struct {
	principal authkit.Principal
	user      passkey.User
	session   webauthn.SessionData
	response  []byte
}

type finishPasskeyLoginCall struct {
	session  webauthn.SessionData
	response []byte
}

func (f *fakeAuthRuntime) ExchangeAPIToken(
	context.Context,
	string,
) (exchange.APITokenResult, error) {
	return exchange.APITokenResult{}, nil
}

func (f *fakeAuthRuntime) ExchangeOIDCToken(
	context.Context,
	string,
) (exchange.IdentityResult, error) {
	return exchange.IdentityResult{}, nil
}

func (f *fakeAuthRuntime) BeginPasskeyRegistration(
	_ context.Context,
	principal authkit.Principal,
) (passkey.BeginRegistrationResult, error) {
	f.beginPasskeyRegistrationRequests = append(f.beginPasskeyRegistrationRequests, principal)
	if f.beginPasskeyRegistrationResult.Creation == nil {
		f.beginPasskeyRegistrationResult.Creation = &protocol.CredentialCreation{}
	}

	return f.beginPasskeyRegistrationResult, nil
}

func (f *fakeAuthRuntime) FinishPasskeyRegistration(
	_ context.Context,
	principal authkit.Principal,
	user passkey.User,
	session webauthn.SessionData,
	response []byte,
) (passkey.FinishRegistrationResult, error) {
	f.finishPasskeyRegistrationRequests = append(f.finishPasskeyRegistrationRequests, finishPasskeyRegistrationCall{
		principal: principal,
		user:      user,
		session:   session,
		response:  append([]byte(nil), response...),
	})

	return f.finishPasskeyRegistrationResult, nil
}

func (f *fakeAuthRuntime) BeginPasskeyLogin(context.Context) (passkey.BeginLoginResult, error) {
	f.beginPasskeyLoginRequests++
	if f.beginPasskeyLoginResult.Assertion == nil {
		f.beginPasskeyLoginResult.Assertion = &protocol.CredentialAssertion{}
	}

	return f.beginPasskeyLoginResult, nil
}

func (f *fakeAuthRuntime) FinishPasskeyLogin(
	_ context.Context,
	session webauthn.SessionData,
	response []byte,
) (exchange.IdentityResult, error) {
	f.finishPasskeyLoginRequests = append(f.finishPasskeyLoginRequests, finishPasskeyLoginCall{
		session:  session,
		response: append([]byte(nil), response...),
	})

	return f.finishPasskeyLoginResult, nil
}

func (f *fakeAuthRuntime) Authenticate(next http.Handler) http.Handler {
	return next
}

func (f *fakeAuthRuntime) AuthorizeAuthenticated(
	context.Context,
	authkit.Authentication,
	authkit.AuthorizationRequest,
) (authkit.Authorization, error) {
	return authkit.Authorization{}, nil
}

type idSequence struct {
	values []string
	nextID int
}

func sequentialIDs(ids ...string) *idSequence {
	return &idSequence{values: ids}
}

func (s *idSequence) next() (string, error) {
	if s.nextID >= len(s.values) {
		return "", errors.New("test: no more IDs")
	}

	id := s.values[s.nextID]
	s.nextID++

	return id, nil
}

func fixedTime() time.Time {
	return time.Date(2026, time.May, 14, 10, 0, 0, 0, time.UTC)
}

const testAudience = "testkit"

type testIssuer struct {
	server     *httptest.Server
	issuer     string
	jwksURL    string
	signingKey jwk.Key
	publicSet  jwk.Set
}

type oidcTokenRequest struct {
	subject   string
	audiences []string
	expiresAt time.Time
	claims    map[string]any
}

func newTestIssuer(t *testing.T) *testIssuer {
	t.Helper()

	rawKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	signingKey, err := jwk.Import(rawKey)
	require.NoError(t, err)
	require.NoError(t, signingKey.Set(jwk.KeyIDKey, "test-key"))
	require.NoError(t, signingKey.Set(jwk.AlgorithmKey, jwa.RS256()))

	privateSet := jwk.NewSet()
	require.NoError(t, privateSet.AddKey(signingKey))
	publicSet, err := jwk.PublicSetOf(privateSet)
	require.NoError(t, err)

	issuer := &testIssuer{
		signingKey: signingKey,
		publicSet:  publicSet,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(contentTypeHeader, "application/json")
		if err := json.NewEncoder(w).Encode(issuer.publicSet); err != nil {
			t.Errorf("encode JWKS: %v", err)
		}
	})
	issuer.server = httptest.NewTLSServer(mux)
	t.Cleanup(issuer.server.Close)
	issuer.issuer = issuer.server.URL
	issuer.jwksURL = issuer.server.URL + "/jwks"

	return issuer
}

func (i *testIssuer) provider() oidc.Provider {
	return oidc.Provider{
		Issuer:    i.issuer,
		Audiences: []string{testAudience},
		JWKSURL:   i.jwksURL,
	}
}

func (i *testIssuer) sign(t *testing.T, req oidcTokenRequest) string {
	t.Helper()

	builder := jwxjwt.NewBuilder().
		Issuer(i.issuer).
		Subject(req.subject).
		Audience(req.audiences).
		IssuedAt(fixedTime().Add(-time.Minute)).
		Expiration(req.expiresAt)
	for name, value := range req.claims {
		builder.Claim(name, value)
	}

	token, err := builder.Build()
	require.NoError(t, err)
	signed, err := jwxjwt.Sign(token, jwxjwt.WithKey(jwa.RS256(), i.signingKey))
	require.NoError(t, err)

	return string(signed)
}
