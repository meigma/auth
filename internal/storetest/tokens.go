package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/proof/apikey"
)

// runTokenSuite exercises API token storage including create, find, last-used
// timestamps, revocation, metadata listing, missing-token errors, and the
// apikey service integration over the same store.
//
//nolint:funlen // Domain sub-suite groups related t.Run blocks so the full token contract reads top-to-bottom in one file.
func runTokenSuite(t *testing.T, newStore func(t *testing.T) Store) {
	t.Helper()

	t.Run("token storage", func(t *testing.T) {
		store := newStore(t)
		principal := createPrincipal(t, store)
		now := fixedStoreTime()
		usedAt := now.Add(time.Hour)
		wantUsedAt := usedAt
		token := tokenFixture(now, principal.ID)
		token.LastUsedAt = &usedAt

		require.NoError(t, store.CreateToken(context.Background(), token))
		*token.LastUsedAt = now.Add(time.Minute)

		found, err := store.FindToken(context.Background(), token.ID)
		require.NoError(t, err)
		require.NotNil(t, found.LastUsedAt)
		assert.Equal(t, wantUsedAt, *found.LastUsedAt)
		assert.Equal(t, token.SecretHash, found.SecretHash)

		*found.LastUsedAt = now.Add(time.Minute)
		foundAgain, err := store.FindToken(context.Background(), token.ID)
		require.NoError(t, err)
		require.NotNil(t, foundAgain.LastUsedAt)
		assert.Equal(t, wantUsedAt, *foundAgain.LastUsedAt)
	})

	t.Run("token last used and revocation", func(t *testing.T) {
		store := newStore(t)
		principal := createPrincipal(t, store)
		now := fixedStoreTime()
		token := createToken(t, store, now, principal.ID)
		usedAt := now.Add(time.Hour)
		revokedAt := now.Add(time.Hour + time.Minute)

		require.NoError(t, store.UpdateTokenLastUsed(context.Background(), token.ID, usedAt))
		require.NoError(t, store.RevokeToken(context.Background(), token.ID, revokedAt))

		found, err := store.FindToken(context.Background(), token.ID)
		require.NoError(t, err)
		require.NotNil(t, found.LastUsedAt)
		require.NotNil(t, found.RevokedAt)
		assert.Equal(t, usedAt, *found.LastUsedAt)
		assert.Equal(t, revokedAt, *found.RevokedAt)

		*found.LastUsedAt = now
		*found.RevokedAt = now
		foundAgain, err := store.FindToken(context.Background(), token.ID)
		require.NoError(t, err)
		require.NotNil(t, foundAgain.LastUsedAt)
		require.NotNil(t, foundAgain.RevokedAt)
		assert.Equal(t, usedAt, *foundAgain.LastUsedAt)
		assert.Equal(t, revokedAt, *foundAgain.RevokedAt)
	})

	t.Run("list principal token metadata", func(t *testing.T) {
		store := newStore(t)
		first := createPrincipal(t, store)
		second := createPrincipal(t, store)
		now := fixedStoreTime()
		firstToken := createToken(t, store, now, first.ID)
		secondToken := tokenFixture(now, first.ID)
		secondToken.ID = "token_2"
		secondToken.Name = "second token"
		require.NoError(t, store.CreateToken(context.Background(), secondToken))
		otherToken := tokenFixture(now, second.ID)
		otherToken.ID = "token_3"
		require.NoError(t, store.CreateToken(context.Background(), otherToken))
		usedAt := now.Add(time.Hour)
		revokedAt := now.Add(secondTokenRevokeOffset)
		require.NoError(t, store.UpdateTokenLastUsed(context.Background(), secondToken.ID, usedAt))
		require.NoError(t, store.RevokeToken(context.Background(), secondToken.ID, revokedAt))

		tokens, err := store.ListPrincipalTokenMetadata(context.Background(), first.ID)
		require.NoError(t, err)
		require.Len(t, tokens, listedTokenMetadataCount)
		assert.Equal(t, apikey.TokenMetadata{
			ID:          firstToken.ID,
			PrincipalID: first.ID,
			Name:        firstToken.Name,
			ExpiresAt:   firstToken.ExpiresAt,
		}, tokens[0])
		assert.Equal(t, secondToken.ID, tokens[1].ID)
		assert.Equal(t, first.ID, tokens[1].PrincipalID)
		assert.Equal(t, secondToken.Name, tokens[1].Name)
		assert.Equal(t, secondToken.ExpiresAt, tokens[1].ExpiresAt)
		require.NotNil(t, tokens[1].LastUsedAt)
		require.NotNil(t, tokens[1].RevokedAt)
		assert.Equal(t, usedAt, *tokens[1].LastUsedAt)
		assert.Equal(t, revokedAt, *tokens[1].RevokedAt)

		*tokens[1].LastUsedAt = now
		*tokens[1].RevokedAt = now
		listedAgain, err := store.ListPrincipalTokenMetadata(context.Background(), first.ID)
		require.NoError(t, err)
		require.Len(t, listedAgain, listedTokenMetadataCount)
		require.NotNil(t, listedAgain[1].LastUsedAt)
		require.NotNil(t, listedAgain[1].RevokedAt)
		assert.Equal(t, usedAt, *listedAgain[1].LastUsedAt)
		assert.Equal(t, revokedAt, *listedAgain[1].RevokedAt)
	})

	t.Run("token missing behavior", func(t *testing.T) {
		store := newStore(t)
		now := fixedStoreTime()
		token := tokenFixture(now, "missing")

		found, err := store.FindToken(context.Background(), "missing")
		require.ErrorIs(t, err, apikey.ErrTokenNotFound)
		assert.Empty(t, found)
		require.ErrorIs(t, store.CreateToken(context.Background(), token), authkit.ErrPrincipalNotFound)

		require.ErrorIs(
			t,
			store.UpdateTokenLastUsed(context.Background(), "missing", now),
			apikey.ErrTokenNotFound,
		)
		require.ErrorIs(t, store.RevokeToken(context.Background(), "missing", now), apikey.ErrTokenNotFound)

		tokens, err := store.ListPrincipalTokenMetadata(context.Background(), "missing")
		require.ErrorIs(t, err, authkit.ErrPrincipalNotFound)
		assert.Nil(t, tokens)
	})

	t.Run("api token service integration", func(t *testing.T) {
		now := fixedStoreTime()
		store := newStore(t)
		service, err := apikey.NewService(store, apikey.WithClock(func() time.Time {
			return now
		}))
		require.NoError(t, err)
		principal, err := store.CreatePrincipal(context.Background(), authkit.CreatePrincipalRequest{
			Kind:        authkit.PrincipalKindService,
			DisplayName: "deploy service",
		})
		require.NoError(t, err)
		issued, err := service.IssueToken(context.Background(), apikey.IssueRequest{
			PrincipalID: principal.ID,
			Name:        "deploy token",
			ExpiresAt:   now.Add(time.Hour),
		})
		require.NoError(t, err)

		verified, err := service.VerifyAPIToken(context.Background(), issued.Plaintext)
		require.NoError(t, err)
		assert.Equal(t, apikey.VerifiedToken{
			ID:          issued.ID,
			PrincipalID: principal.ID,
			ExpiresAt:   issued.ExpiresAt,
		}, verified)
	})
}
