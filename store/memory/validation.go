package memory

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
