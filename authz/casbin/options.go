package casbin

// Option configures an Authorizer at construction time.
type Option func(*options)

// options holds the resolved configuration applied by NewAuthorizer.
type options struct {
	requestBuilder RequestBuilder
}

// defaultOptions returns the baseline configuration used before any Option is applied.
func defaultOptions() options {
	return options{
		requestBuilder: DefaultRequestBuilder,
	}
}

// WithRequestBuilder configures how authkit authorization inputs become Casbin request values.
// Pass a nil builder to leave the default in place.
func WithRequestBuilder(builder RequestBuilder) Option {
	return func(opts *options) {
		if builder != nil {
			opts.requestBuilder = builder
		}
	}
}
