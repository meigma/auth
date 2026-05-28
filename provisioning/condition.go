package provisioning

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/google/cel-go/cel"

	"github.com/meigma/authkit"
)

const (
	// MaxConditionBytes is the maximum UTF-8 byte length accepted for a CEL condition.
	MaxConditionBytes = 4096
)

//nolint:gochecknoglobals // Compiled CEL programs are reusable and safe to share across rule evaluations.
var conditionProgramCache struct {
	mu       sync.RWMutex
	programs map[string]cel.Program
}

// NormalizeCondition returns condition trimmed of leading and trailing whitespace.
func NormalizeCondition(condition string) string {
	return strings.TrimSpace(condition)
}

// ValidateCondition compiles and type-checks condition as a CEL bool expression.
func ValidateCondition(condition string) error {
	_, err := compileCondition(condition)

	return err
}

func conditionMatches(ctx context.Context, identity authkit.Identity, condition string) bool {
	prg, err := compileCondition(condition)
	if err != nil {
		return false
	}
	claims := identity.Claims
	if claims == nil {
		claims = map[string]any{}
	}

	out, _, err := prg.ContextEval(ctx, map[string]any{
		"identity": map[string]string{
			"provider":      identity.Provider,
			"subject":       identity.Subject,
			"credential_id": identity.CredentialID,
		},
		"claims": claims,
	})
	if err != nil {
		return false
	}

	result, ok := out.Value().(bool)

	return ok && result
}

func compileCondition(condition string) (cel.Program, error) {
	condition = NormalizeCondition(condition)
	if condition == "" {
		return nil, errors.New("provisioning: condition is required")
	}
	if len(condition) > MaxConditionBytes {
		return nil, fmt.Errorf("provisioning: condition exceeds %d bytes", MaxConditionBytes)
	}
	if prg, ok := cachedConditionProgram(condition); ok {
		return prg, nil
	}

	env, err := getConditionEnv()
	if err != nil {
		return nil, err
	}

	ast, issues := env.Compile(condition)
	if issues.Err() != nil {
		return nil, fmt.Errorf("provisioning: compile condition: %w", issues.Err())
	}
	if !ast.OutputType().IsExactType(cel.BoolType) {
		return nil, fmt.Errorf("provisioning: condition must produce bool, got %s", ast.OutputType())
	}

	prg, err := env.Program(
		ast,
		cel.CostLimit(conditionCostLimit),
		cel.EvalOptions(cel.OptOptimize),
		cel.InterruptCheckFrequency(conditionInterruptCheckFrequency),
	)
	if err != nil {
		return nil, fmt.Errorf("provisioning: build condition program: %w", err)
	}

	return cacheConditionProgram(condition, prg), nil
}

func cachedConditionProgram(condition string) (cel.Program, bool) {
	conditionProgramCache.mu.RLock()
	defer conditionProgramCache.mu.RUnlock()

	if conditionProgramCache.programs == nil {
		return nil, false
	}

	prg, ok := conditionProgramCache.programs[condition]

	return prg, ok
}

func cacheConditionProgram(condition string, prg cel.Program) cel.Program {
	conditionProgramCache.mu.Lock()
	defer conditionProgramCache.mu.Unlock()

	if conditionProgramCache.programs == nil {
		conditionProgramCache.programs = map[string]cel.Program{}
	}
	if existing, ok := conditionProgramCache.programs[condition]; ok {
		return existing
	}

	conditionProgramCache.programs[condition] = prg

	return prg
}
