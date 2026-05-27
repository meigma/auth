package exchange_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/access/jwt"
	"github.com/meigma/authkit/exchange"
	authkitmocks "github.com/meigma/authkit/mocks/authkit"
)

func TestNewIdentityExchangerValidatesDependencies(t *testing.T) {
	resolver := authkitmocks.NewPrincipalResolver(t)
	accessTokens := fakeAccessTokenIssuer{}

	tests := []struct {
		name string
		opts exchange.IdentityOptions
	}{
		{
			name: "missing resolver",
			opts: exchange.IdentityOptions{
				AccessTokens: accessTokens,
			},
		},
		{
			name: "missing access token issuer",
			opts: exchange.IdentityOptions{
				Resolver: resolver,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exchanger, err := exchange.NewIdentityExchanger(tt.opts)

			require.Error(t, err)
			assert.Nil(t, exchanger)
		})
	}
}

func TestIdentityExchangerExchangesResolvedIdentityForAccessJWT(t *testing.T) {
	identity := testExchangeIdentity()
	principal := testExchangePrincipal()
	accessToken := jwt.IssuedToken{
		ID:          testTokenID,
		PrincipalID: principal.ID,
		JWT:         "access.jwt",
		ExpiresAt:   fixedTime().Add(time.Hour),
	}
	resolver := authkitmocks.NewPrincipalResolver(t)
	resolver.EXPECT().ResolveIdentity(mock.Anything, identity).Return(&principal, nil)
	exchanger := newIdentityExchanger(t, exchange.IdentityOptions{
		Resolver: resolver,
		AccessTokens: fakeAccessTokenIssuer{
			token: accessToken,
		},
	})

	result, err := exchanger.Exchange(context.Background(), exchange.IdentityRequest{
		Identity: identity,
	})

	require.NoError(t, err)
	assert.Equal(t, identity, result.Identity)
	assert.Equal(t, principal, result.Principal)
	assert.Equal(t, accessToken, result.AccessToken)
}

func TestIdentityExchangerPassesThroughUnresolvedIdentity(t *testing.T) {
	resolver := authkitmocks.NewPrincipalResolver(t)
	resolver.EXPECT().
		ResolveIdentity(mock.Anything, mock.Anything).
		Return(nil, authkit.ErrUnresolvedIdentity)
	exchanger := newIdentityExchanger(t, exchange.IdentityOptions{
		Resolver:     resolver,
		AccessTokens: fakeAccessTokenIssuer{},
	})

	result, err := exchanger.Exchange(context.Background(), exchange.IdentityRequest{
		Identity: testExchangeIdentity(),
	})

	require.ErrorIs(t, err, authkit.ErrUnresolvedIdentity)
	require.NotErrorIs(t, err, authkit.ErrInternal)
	assert.Empty(t, result)
}

func TestIdentityExchangerWrapsInternalFailures(t *testing.T) {
	resolverErr := errors.New("resolver failed")
	issuerErr := errors.New("issuer failed")
	principal := testExchangePrincipal()

	tests := []struct {
		name      string
		setupOpts func(t *testing.T) exchange.IdentityOptions
		want      error
	}{
		{
			name: "resolver failure",
			setupOpts: func(t *testing.T) exchange.IdentityOptions {
				t.Helper()
				resolver := authkitmocks.NewPrincipalResolver(t)
				resolver.EXPECT().
					ResolveIdentity(mock.Anything, mock.Anything).
					Return(nil, resolverErr)
				return exchange.IdentityOptions{
					Resolver:     resolver,
					AccessTokens: fakeAccessTokenIssuer{},
				}
			},
			want: resolverErr,
		},
		{
			name: "issuer failure",
			setupOpts: func(t *testing.T) exchange.IdentityOptions {
				t.Helper()
				resolver := authkitmocks.NewPrincipalResolver(t)
				resolver.EXPECT().
					ResolveIdentity(mock.Anything, mock.Anything).
					Return(&principal, nil)
				return exchange.IdentityOptions{
					Resolver:     resolver,
					AccessTokens: fakeAccessTokenIssuer{err: issuerErr},
				}
			},
			want: issuerErr,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exchanger := newIdentityExchanger(t, tt.setupOpts(t))

			result, err := exchanger.Exchange(context.Background(), exchange.IdentityRequest{
				Identity: testExchangeIdentity(),
			})

			require.ErrorIs(t, err, authkit.ErrInternal)
			require.ErrorIs(t, err, tt.want)
			assert.Empty(t, result)
		})
	}
}

func TestIdentityExchangerPassesThroughContextErrors(t *testing.T) {
	exchanger := newIdentityExchanger(t, exchange.IdentityOptions{
		Resolver:     authkitmocks.NewPrincipalResolver(t),
		AccessTokens: fakeAccessTokenIssuer{},
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	result, err := exchanger.Exchange(ctx, exchange.IdentityRequest{
		Identity: testExchangeIdentity(),
	})

	require.ErrorIs(t, err, context.Canceled)
	require.NotErrorIs(t, err, authkit.ErrInternal)
	assert.Empty(t, result)
}
