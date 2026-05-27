package memory

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit/proof/passkey"
)

func TestStoreSatisfiesPasskeyContracts(t *testing.T) {
	var _ passkey.Store = (*Store)(nil)

	require.NotNil(t, NewStore())
}
