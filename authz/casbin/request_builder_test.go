package casbin

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/meigma/authkit"
)

func TestDefaultRequestBuilderProjectsClassicCasbinRequest(t *testing.T) {
	tests := []struct {
		name     string
		resource authkit.Resource
		want     []any
	}{
		{
			name:     "type and ID",
			resource: testResource("note", "note-1"),
			want:     []any{"principal_1", "note:note-1", "note:update"},
		},
		{
			name:     "type only",
			resource: testResource("system", ""),
			want:     []any{"principal_1", "system", "note:update"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DefaultRequestBuilder(testCheck("note:update", tt.resource))

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDefaultRequestBuilderValidatesRequiredInputs(t *testing.T) {
	tests := []struct {
		name      string
		principal authkit.Principal
		action    string
		resource  authkit.Resource
		want      string
	}{
		{
			name:      "missing principal ID",
			principal: authkit.Principal{},
			action:    "note:update",
			resource:  testResource("note", "note-1"),
			want:      "principal ID is required",
		},
		{
			name:      "missing action",
			principal: testPrincipal(),
			action:    "",
			resource:  testResource("note", "note-1"),
			want:      "action is required",
		},
		{
			name:      "missing resource type",
			principal: testPrincipal(),
			action:    "note:update",
			resource:  authkit.Resource{},
			want:      "resource type is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DefaultRequestBuilder(authkit.AuthorizationCheck{
				Principal: tt.principal,
				Action:    tt.action,
				Resource:  tt.resource,
			})

			require.ErrorContains(t, err, tt.want)
			assert.Nil(t, got)
		})
	}
}
