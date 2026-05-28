package session

import "time"

// MemoryOption configures a MemoryStore.
type MemoryOption func(*memoryOptions)

// memoryOptions is the resolved configuration consumed by a MemoryStore.
type memoryOptions struct {
	clock func() time.Time
}

// defaultMemoryOptions returns the baseline options applied before any
// caller-supplied MemoryOption.
func defaultMemoryOptions() memoryOptions {
	return memoryOptions{
		clock: time.Now,
	}
}

// WithClock configures the clock used for session expiration checks.
func WithClock(clock func() time.Time) MemoryOption {
	return func(opts *memoryOptions) {
		if clock != nil {
			opts.clock = clock
		}
	}
}
