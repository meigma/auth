package auth_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/http/auth"
	authkitmocks "github.com/meigma/authkit/mocks/authkit"
)

func TestNewMiddlewareValidatesPipeline(t *testing.T) {
	middleware, err := auth.NewMiddleware(nil)

	require.Error(t, err)
	assert.Nil(t, middleware)
}

func TestContextHelpersReturnFalseWhenMissing(t *testing.T) {
	authentication, ok := auth.AuthenticationFromContext(context.Background())
	assert.False(t, ok)
	assert.Empty(t, authentication)

	principal, ok := auth.PrincipalFromContext(context.Background())
	assert.False(t, ok)
	assert.Empty(t, principal)
}

func TestMiddlewareAuthenticatePopulatesContext(t *testing.T) {
	pipeline := newTestPipelineWithPrincipalAuthenticator(
		t,
		newAllowPrincipalAuthenticator(t),
		authkitmocks.NewAuthorizer(t),
	)
	middleware := newMiddleware(t, pipeline)
	handlerCalled := false
	handler := middleware.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		handlerCalled = true

		assertAuthenticationContext(req.Context(), t)
		w.WriteHeader(http.StatusNoContent)
	}))

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))

	assert.True(t, handlerCalled)
	assert.Equal(t, http.StatusNoContent, recorder.Code)
}

func TestMiddlewareAuthenticateRendersUnauthenticated(t *testing.T) {
	authenticator := newDenyPrincipalAuthenticator(t)
	pipeline := newTestPipelineWithPrincipalAuthenticator(t, authenticator, authkitmocks.NewAuthorizer(t))
	middleware := newMiddleware(t, pipeline)
	handler := middleware.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))

	assert.Equal(t, http.StatusUnauthorized, recorder.Code)
	assert.Equal(t, "Unauthorized\n", recorder.Body.String())
}

func TestMiddlewareRequireAllowsRequest(t *testing.T) {
	authorizer := authkitmocks.NewAuthorizer(t)
	authorizer.EXPECT().
		Can(mock.Anything, mock.MatchedBy(func(check authkit.AuthorizationCheck) bool {
			return assert.Equal(t, testPrincipal(), check.Principal) &&
				assert.Equal(t, "note:update", check.Action) &&
				assert.Equal(t, testResource("note-1"), check.Resource) &&
				assert.Empty(t, check.Facts)
		})).
		Return(authkit.Decision{Allowed: true}, nil)
	pipeline := newTestPipelineWithAuthorizer(t, authorizer)
	middleware := newMiddleware(t, pipeline)
	handlerCalled := false
	handler := middleware.Require("note:update", testResource("note-1"))(
		http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			handlerCalled = true

			assertAuthenticationContext(req.Context(), t)
			w.WriteHeader(http.StatusAccepted)
		}),
	)

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/notes/note-1", nil))

	assert.True(t, handlerCalled)
	assert.Equal(t, http.StatusAccepted, recorder.Code)
}

func TestMiddlewareRequireRendersDeniedDecision(t *testing.T) {
	authorizer := authkitmocks.NewAuthorizer(t)
	authorizer.EXPECT().
		Can(mock.Anything, mock.Anything).
		Return(authkit.Decision{Allowed: false, Reason: "policy denied"}, nil)
	pipeline := newTestPipelineWithAuthorizer(t, authorizer)
	middleware := newMiddleware(t, pipeline)
	handler := middleware.Require("note:update", testResource("note-1"))(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}),
	)

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/notes/note-1", nil))

	assert.Equal(t, http.StatusForbidden, recorder.Code)
	assert.Equal(t, "Forbidden\n", recorder.Body.String())
}

func TestMiddlewareRequireFuncExtractsResource(t *testing.T) {
	authorizer := authkitmocks.NewAuthorizer(t)
	authorizer.EXPECT().
		Can(mock.Anything, mock.MatchedBy(func(check authkit.AuthorizationCheck) bool {
			return assert.Equal(t, "note:read", check.Action) &&
				assert.Equal(t, testResource("42"), check.Resource) &&
				assert.Empty(t, check.Facts)
		})).
		Return(authkit.Decision{Allowed: true}, nil)
	pipeline := newTestPipelineWithAuthorizer(t, authorizer)
	middleware := newMiddleware(t, pipeline)
	handler := middleware.RequireFunc("note:read", func(req *http.Request) (authkit.Resource, error) {
		return testResource(req.PathValue("noteID")), nil
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	mux := http.NewServeMux()
	mux.Handle("GET /notes/{noteID}", handler)

	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/notes/42", nil))

	assert.Equal(t, http.StatusOK, recorder.Code)
}

func TestMiddlewareRequireAuthorizationExtractsFacts(t *testing.T) {
	authorizer := authkitmocks.NewAuthorizer(t)
	authorizer.EXPECT().
		Can(mock.Anything, mock.MatchedBy(func(check authkit.AuthorizationCheck) bool {
			return assert.Equal(t, "note:read", check.Action) &&
				assert.Equal(t, testResource("42"), check.Resource) &&
				assert.Equal(t, authkit.Facts{
					"request_method": "GET",
					"tenant_id":      "tenant-1",
				}, check.Facts)
		})).
		Return(authkit.Decision{Allowed: true}, nil)
	pipeline := newTestPipelineWithPrincipalAuthenticator(t, newAllowPrincipalAuthenticator(t), authorizer)
	middleware := newMiddleware(t, pipeline)
	handler := middleware.RequireAuthorization(func(req *http.Request) (authkit.AuthorizationRequest, error) {
		assertAuthenticationContext(req.Context(), t)

		return authkit.AuthorizationRequest{
			Action:   "note:read",
			Resource: testResource(req.PathValue("noteID")),
			Facts: authkit.Facts{
				"request_method": req.Method,
				"tenant_id":      req.Header.Get("X-Tenant-Id"),
			},
		}, nil
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	mux := http.NewServeMux()
	mux.Handle("GET /notes/{noteID}", handler)
	req := httptest.NewRequest(http.MethodGet, "/notes/42", nil)
	req.Header.Set("X-Tenant-Id", "tenant-1")

	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, req)

	assert.Equal(t, http.StatusOK, recorder.Code)
}

func TestMiddlewareRequireAuthorizationDoesNotExtractWhenUnauthenticated(t *testing.T) {
	extractorCalls := 0
	pipeline := newTestPipelineWithPrincipalAuthenticator(
		t,
		newDenyPrincipalAuthenticator(t),
		authkitmocks.NewAuthorizer(t),
	)
	middleware := newMiddleware(t, pipeline)
	handler := middleware.RequireAuthorization(func(*http.Request) (authkit.AuthorizationRequest, error) {
		extractorCalls++

		return authkit.AuthorizationRequest{
			Action:   "note:read",
			Resource: testResource("42"),
		}, nil
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/notes/42", nil))

	assert.Equal(t, http.StatusUnauthorized, recorder.Code)
	assert.Equal(t, 0, extractorCalls)
}

func TestMiddlewareRequireFuncRendersExtractorFailureAsInternal(t *testing.T) {
	extractErr := errors.New("missing resource")
	pipeline := newTestPipelineWithPrincipalAuthenticator(
		t,
		newAllowPrincipalAuthenticator(t),
		authkitmocks.NewAuthorizer(t),
	)
	middleware := newMiddleware(t, pipeline)
	handler := middleware.RequireFunc("note:read", func(*http.Request) (authkit.Resource, error) {
		return authkit.Resource{}, extractErr
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))

	assert.Equal(t, http.StatusInternalServerError, recorder.Code)
	assert.Equal(t, "Internal Server Error\n", recorder.Body.String())
}

func TestMiddlewareRendersInternalFailures(t *testing.T) {
	authenticator := newFailingPrincipalAuthenticator(t, errors.New("provider failed"))
	pipeline := newTestPipelineWithPrincipalAuthenticator(t, authenticator, authkitmocks.NewAuthorizer(t))
	middleware := newMiddleware(t, pipeline)
	handler := middleware.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))

	assert.Equal(t, http.StatusInternalServerError, recorder.Code)
	assert.Equal(t, "Internal Server Error\n", recorder.Body.String())
}

func TestMiddlewareUsesCustomRenderer(t *testing.T) {
	var renderedErr error
	pipeline := newTestPipelineWithPrincipalAuthenticator(
		t,
		newDenyPrincipalAuthenticator(t),
		authkitmocks.NewAuthorizer(t),
	)
	middleware, err := auth.NewMiddleware(
		pipeline,
		auth.WithErrorRenderer(func(w http.ResponseWriter, _ *http.Request, err error) {
			renderedErr = err
			http.Error(w, "custom", http.StatusTeapot)
		}),
	)
	require.NoError(t, err)
	handler := middleware.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))

	require.ErrorIs(t, renderedErr, authkit.ErrUnauthenticated)
	assert.Equal(t, http.StatusTeapot, recorder.Code)
	assert.Equal(t, "custom\n", recorder.Body.String())
}
