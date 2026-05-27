package auth

// options holds the resolved configuration applied to a Middleware at construction time.
type options struct {
	renderer ErrorRenderer
}

// Option configures Middleware.
type Option func(*options)

// defaultOptions returns the baseline configuration applied before user options are evaluated.
func defaultOptions() options {
	return options{
		renderer: defaultErrorRenderer,
	}
}

// WithErrorRenderer configures the renderer used for auth failures.
func WithErrorRenderer(renderer ErrorRenderer) Option {
	return func(opts *options) {
		opts.renderer = renderer
	}
}
