package postgres

import "fmt"

// validateNonEmptyStrings returns an error when any value in values is empty.
// The error names name and the offending index for easier diagnosis.
func validateNonEmptyStrings(name string, values []string) error {
	for i, value := range values {
		if value == "" {
			return fmt.Errorf("%s %d is required", name, i)
		}
	}

	return nil
}

// validateRequiredStrings returns an error when values is empty or any
// element is empty. Use this when at least one non-empty entry must be
// supplied.
func validateRequiredStrings(name string, values []string) error {
	if len(values) == 0 {
		return fmt.Errorf("%s is required", name)
	}

	return validateNonEmptyStrings(name, values)
}

// uniqueStrings returns values with duplicates removed, preserving the order
// of first occurrence. A nil or empty input returns nil.
func uniqueStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}

	unique := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}

		seen[value] = struct{}{}
		unique = append(unique, value)
	}

	return unique
}
