package jwt

import (
	"fmt"
	"strings"
)

// validateRequiredString rejects empty values and values padded with surrounding whitespace.
func validateRequiredString(name string, value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("jwt: %s is required", name)
	}
	if strings.TrimSpace(value) != value {
		return fmt.Errorf("jwt: %s must not contain surrounding whitespace", name)
	}

	return nil
}
