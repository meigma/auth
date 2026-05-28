package oidc_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/require"

	authkitoidc "github.com/meigma/authkit/proof/oidc"
)

const (
	testAudience = "authkit-api"
	testSubject  = "user-123"
)

type failingProviderSource struct {
	err error
}

func (s failingProviderSource) FindProvider(context.Context, string) (authkitoidc.Provider, error) {
	return authkitoidc.Provider{}, s.err
}

type testIssuer struct {
	server     *httptest.Server
	issuer     string
	jwksURL    string
	signingKey jwk.Key
	publicSet  jwk.Set
}

type tokenRequest struct {
	issuer    string
	subject   string
	audiences []string
	expiresAt time.Time
	notBefore *time.Time
	jwtID     string
	claims    map[string]any
}

func newTestIssuer(t *testing.T) *testIssuer {
	t.Helper()

	return newTestIssuerWithPublicKey(t, nil)
}

func newTestIssuerWithPublicKey(t *testing.T, configure func(*testing.T, jwk.Key)) *testIssuer {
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
	if configure != nil {
		publicKey, ok := publicSet.Key(0)
		require.True(t, ok)
		configure(t, publicKey)
	}

	issuer := &testIssuer{
		signingKey: signingKey,
		publicSet:  publicSet,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(issuer.publicSet); err != nil {
			t.Errorf("encode JWKS: %v", err)
		}
	})
	mux.HandleFunc("/unavailable", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
	})
	issuer.server = httptest.NewTLSServer(mux)
	t.Cleanup(issuer.server.Close)
	issuer.issuer = issuer.server.URL
	issuer.jwksURL = issuer.server.URL + "/jwks"

	return issuer
}

func (i *testIssuer) provider() authkitoidc.Provider {
	return authkitoidc.Provider{
		Issuer:    i.issuer,
		Audiences: []string{testAudience},
		JWKSURL:   i.jwksURL,
	}
}

func (i *testIssuer) verifier(t *testing.T, opts ...authkitoidc.Option) *authkitoidc.Verifier {
	t.Helper()

	opts = append([]authkitoidc.Option{authkitoidc.WithHTTPClient(i.server.Client())}, opts...)

	return newVerifier(t, i.provider(), opts...)
}

func (i *testIssuer) sign(t *testing.T, req tokenRequest) string {
	t.Helper()

	issuer := req.issuer
	if issuer == "" {
		issuer = i.issuer
	}
	builder := jwt.NewBuilder().
		Issuer(issuer).
		Audience(req.audiences).
		IssuedAt(fixedTime().Add(-time.Minute))
	if req.subject != "" {
		builder.Subject(req.subject)
	}
	if !req.expiresAt.IsZero() {
		builder.Expiration(req.expiresAt)
	}
	if req.notBefore != nil {
		builder.NotBefore(*req.notBefore)
	}
	if req.jwtID != "" {
		builder.JwtID(req.jwtID)
	}
	for name, value := range req.claims {
		builder.Claim(name, value)
	}

	token, err := builder.Build()
	require.NoError(t, err)
	signed, err := jwt.Sign(token, jwt.WithKey(jwa.RS256(), i.signingKey))
	require.NoError(t, err)

	return string(signed)
}

func newVerifier(
	t *testing.T,
	provider authkitoidc.Provider,
	opts ...authkitoidc.Option,
) *authkitoidc.Verifier {
	t.Helper()

	source, err := authkitoidc.NewStaticProviderSource(provider)
	require.NoError(t, err)
	verifier, err := authkitoidc.NewVerifier(source, opts...)
	require.NoError(t, err)

	return verifier
}

func fixedTime() time.Time {
	return time.Date(2026, 5, 8, 12, 0, 0, 0, time.UTC)
}
