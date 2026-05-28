package apikey

import "time"

// Option configures a Service.
type Option func(*options)

// options is the resolved configuration consumed by a Service.
type options struct {
	clock func() time.Time
}

// defaultOptions returns the baseline options applied before any caller-supplied Option.
func defaultOptions() options {
	return options{
		clock: time.Now,
	}
}

// WithClock configures the clock used for token timestamps.
func WithClock(clock func() time.Time) Option {
	return func(opts *options) {
		if clock != nil {
			opts.clock = clock
		}
	}
}
