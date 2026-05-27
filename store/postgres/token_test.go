package postgres

import (
	"testing"

	"github.com/meigma/authkit/proof/apikey"
)

func TestStoreSatisfiesTokenContracts(_ *testing.T) {
	var _ apikey.TokenStore = (*Store)(nil)
	var _ apikey.TokenMetadataLister = (*Store)(nil)
}
