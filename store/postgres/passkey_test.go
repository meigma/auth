package postgres

import (
	"testing"

	"github.com/meigma/authkit/proof/passkey"
)

func TestStoreSatisfiesPasskeyContracts(_ *testing.T) {
	var _ passkey.Store = (*Store)(nil)
}
