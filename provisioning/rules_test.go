package provisioning_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/provisioning"
)

func TestMatchRules(t *testing.T) {
	identity := authkit.Identity{
		Provider:     "https://token.actions.githubusercontent.com",
		Subject:      "repo:meigma/imgsrv:ref:refs/heads/main",
		CredentialID: "jwt:abc123",
		Claims: map[string]any{
			"repository_id": "123456789",
			"workflow_ref":  "meigma/imgsrv/.github/workflows/publish.yml@refs/heads/main",
			"scope":         "openid content.write",
			"groups":        []any{"publishers", "operators"},
		},
	}
	rules := []authkit.ProvisioningRule{
		{
			ID:            "disabled",
			Provider:      identity.Provider,
			Condition:     "true",
			AssignRoleIDs: []string{"disabled"},
		},
		{
			ID:            "provider-mismatch",
			Provider:      "https://other.example",
			Condition:     "true",
			AssignRoleIDs: []string{"other"},
			Enabled:       true,
		},
		{
			ID:            "missing-claim",
			Provider:      identity.Provider,
			Condition:     `claims.department == "engineering"`,
			AssignRoleIDs: []string{"department"},
			Enabled:       true,
		},
		{
			ID:            "eval-error",
			Provider:      identity.Provider,
			Condition:     `claims.missing.startsWith("repo:")`,
			AssignRoleIDs: []string{"eval-error"},
			Enabled:       true,
		},
		{
			ID:       "github-main-publisher",
			Provider: identity.Provider,
			Condition: `identity.subject == "repo:meigma/imgsrv:ref:refs/heads/main" &&
				claims.repository_id == "123456789" &&
				claims.workflow_ref == "meigma/imgsrv/.github/workflows/publish.yml@refs/heads/main"`,
			AssignRoleIDs: []string{"content-writer"},
			Enabled:       true,
		},
		{
			ID:            "scope-match",
			Provider:      identity.Provider,
			Condition:     `hasToken(claims.scope, "content.write")`,
			AssignRoleIDs: []string{"scope-writer", "content-writer"},
			Enabled:       true,
		},
		{
			ID:            "group-match",
			Provider:      identity.Provider,
			Condition:     `hasAny(claims.groups, ["publishers"])`,
			AssignRoleIDs: []string{"group-writer"},
			Enabled:       true,
		},
	}

	roleIDs := provisioning.MatchRules(identity, rules)

	assert.Equal(t, []string{"content-writer", "scope-writer", "group-writer"}, roleIDs)
}

func TestValidateConditionRejectsInvalidExpressions(t *testing.T) {
	tests := []struct {
		name      string
		condition string
	}{
		{name: "syntax error", condition: "claims.scope =="},
		{name: "type error", condition: "identity.subject"},
		{name: "empty", condition: ""},
		{name: "too large", condition: strings.Repeat("a", provisioning.MaxConditionBytes+1)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Error(t, provisioning.ValidateCondition(tt.condition))
		})
	}
}
