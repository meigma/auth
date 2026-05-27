package compose

import (
	"errors"
	"fmt"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/http/auth"
)

// HTTPOptions configures HTTP auth composition.
type HTTPOptions struct {
	// PrincipalAuthenticators are built and tried in order.
	PrincipalAuthenticators []PrincipalAuthenticatorSpec

	// Authorizer decides whether resolved principals may act on resources.
	Authorizer authkit.Authorizer

	// MiddlewareOptions configure the generated httpauth middleware.
	MiddlewareOptions []auth.Option
}

// HTTP is a composed authkit HTTP setup.
type HTTP struct {
	// Pipeline authenticates requests, resolves principals, and authorizes actions.
	Pipeline *authkit.Pipeline

	// Middleware adapts Pipeline to net/http handlers.
	Middleware *auth.Middleware
}

// NewHTTP composes authenticators, a pipeline, and net/http middleware.
func NewHTTP(opts HTTPOptions) (*HTTP, error) {
	principalAuthenticators, err := buildPrincipalAuthenticators(opts.PrincipalAuthenticators)
	if err != nil {
		return nil, err
	}
	if len(principalAuthenticators) == 0 {
		return nil, errors.New("compose: at least one principal authenticator is required")
	}

	pipeline, err := authkit.NewPipeline(authkit.PipelineOptions{
		PrincipalAuthenticators: principalAuthenticators,
		Authorizer:              opts.Authorizer,
	})
	if err != nil {
		return nil, fmt.Errorf("compose: create pipeline: %w", err)
	}

	middleware, err := auth.NewMiddleware(pipeline, opts.MiddlewareOptions...)
	if err != nil {
		return nil, fmt.Errorf("compose: create HTTP middleware: %w", err)
	}

	return &HTTP{
		Pipeline:   pipeline,
		Middleware: middleware,
	}, nil
}

// buildPrincipalAuthenticators invokes each spec in order and returns the materialised
// authenticators. A nil spec or a spec that builds a nil authenticator is treated as a caller
// contract violation and aborts composition with an error identifying the offending index.
func buildPrincipalAuthenticators(
	specs []PrincipalAuthenticatorSpec,
) ([]authkit.PrincipalAuthenticator, error) {
	authenticators := make([]authkit.PrincipalAuthenticator, 0, len(specs))
	for i, spec := range specs {
		// Caller contract violation: HTTPOptions.PrincipalAuthenticators must not contain a nil
		// spec, otherwise the composition order would be silently corrupted.
		if spec == nil {
			return nil, fmt.Errorf("compose: principal authenticator spec %d is required", i)
		}

		authenticator, err := spec()
		if err != nil {
			return nil, fmt.Errorf("compose: build principal authenticator %d: %w", i, err)
		}
		// A nil authenticator from a non-erroring spec is a builder bug, not a runtime decision;
		// fail composition rather than letting a nil entry slip into the pipeline.
		if authenticator == nil {
			return nil, fmt.Errorf("compose: principal authenticator %d built nil authenticator", i)
		}

		authenticators = append(authenticators, authenticator)
	}

	return authenticators, nil
}
