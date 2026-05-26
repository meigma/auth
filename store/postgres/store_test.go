package postgres

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewStoreValidatesPool(t *testing.T) {
	store, err := NewStore(nil)

	require.Error(t, err)
	assert.Nil(t, store)
}

func TestMigrateValidatesPool(t *testing.T) {
	err := Migrate(context.Background(), nil)

	require.Error(t, err)
}
