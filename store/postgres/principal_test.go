package postgres

import (
	"testing"

	"github.com/meigma/authkit"
)

func TestStoreSatisfiesPrincipalContracts(_ *testing.T) {
	var _ authkit.PrincipalCreator = (*Store)(nil)
	var _ authkit.PrincipalFinder = (*Store)(nil)
	var _ authkit.PrincipalLister = (*Store)(nil)
}
