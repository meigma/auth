package postgres

import (
	"encoding/json"
	"fmt"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/meigma/authkit"
)

// encodeAttributes returns the JSON encoding of attrs for storage as a JSONB
// column. An empty or nil map encodes to the empty string so call sites can
// pass the result through nullif(... , empty string) and cast to jsonb to
// normalize NULL.
func encodeAttributes(attrs map[string]any) (string, error) {
	if len(attrs) == 0 {
		return "", nil
	}

	encoded, err := json.Marshal(attrs)
	if err != nil {
		return "", fmt.Errorf("postgres: encode principal attributes: %w", err)
	}

	return string(encoded), nil
}

// decodeAttributes parses a principal-attributes JSONB column into a map.
// Empty, "null", or `{}` payloads return nil so principals with no
// attributes carry no allocated map.
func decodeAttributes(encoded string) (map[string]any, error) {
	if encoded == "" || encoded == "null" {
		//nolint:nilnil // Nil attributes are the normalized zero value for principals.
		return nil, nil
	}

	var attrs map[string]any
	if err := json.Unmarshal([]byte(encoded), &attrs); err != nil {
		return nil, fmt.Errorf("postgres: decode principal attributes: %w", err)
	}
	if len(attrs) == 0 {
		//nolint:nilnil // Nil attributes are the normalized zero value for principals.
		return nil, nil
	}

	return attrs, nil
}

// encodeClaimPaths returns the JSON encoding of paths for storage as a JSONB
// column. A nil or empty input encodes to the literal "[]" so the column is
// never NULL.
func encodeClaimPaths(paths []authkit.ClaimPath) (string, error) {
	if len(paths) == 0 {
		return "[]", nil
	}

	encoded, err := json.Marshal(paths)
	if err != nil {
		return "", fmt.Errorf("postgres: encode claim paths: %w", err)
	}

	return string(encoded), nil
}

// decodeClaimPaths parses a JSONB-encoded slice of claim paths. Empty or
// "null" payloads return nil. The returned slice is independent of any
// internal buffer.
func decodeClaimPaths(encoded string) ([]authkit.ClaimPath, error) {
	if encoded == "" || encoded == "null" {
		return nil, nil
	}

	var paths []authkit.ClaimPath
	if err := json.Unmarshal([]byte(encoded), &paths); err != nil {
		return nil, fmt.Errorf("postgres: decode claim paths: %w", err)
	}
	if len(paths) == 0 {
		return nil, nil
	}

	return cloneClaimPaths(paths), nil
}

// encodeWebAuthnCredential returns the JSON encoding of credential for
// storage as a JSONB column. The full upstream record is preserved.
func encodeWebAuthnCredential(credential webauthn.Credential) (string, error) {
	encoded, err := json.Marshal(credential)
	if err != nil {
		return "", fmt.Errorf("postgres: encode passkey credential: %w", err)
	}

	return string(encoded), nil
}
