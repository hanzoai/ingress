package ratelimiter

import (
	"context"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/time/rate"
	"hanzo.ai/ttl"
)

type inMemoryRateLimiter struct {
	rate  rate.Limit // reqs/s
	burst int64
	// maxDelay is the maximum duration we're willing to wait for a bucket reservation to become effective, in nanoseconds.
	// For now it is somewhat arbitrarily set to 1/(2*rate).
	maxDelay time.Duration
	// Each rate limiter for a given source is stored in the bounded buckets cache.
	// Entries expire after ttl seconds of inactivity and are LRU-evicted beyond maxSources.
	ttl     time.Duration
	buckets *ttl.Cache[string, *rate.Limiter]

	logger *zerolog.Logger
}

func newInMemoryRateLimiter(limit rate.Limit, burst int64, maxDelay time.Duration, ttlSec int, logger *zerolog.Logger) (*inMemoryRateLimiter, error) {
	d := time.Duration(ttlSec) * time.Second
	if d <= 0 {
		d = time.Second
	}
	buckets := ttl.New[string, *rate.Limiter](maxSources, d)

	return &inMemoryRateLimiter{
		rate:     limit,
		burst:    burst,
		maxDelay: maxDelay,
		ttl:      d,
		logger:   logger,
		buckets:  buckets,
	}, nil
}

func (i *inMemoryRateLimiter) Allow(_ context.Context, source string) (*time.Duration, error) {
	// Get bucket which contains limiter information.
	bucket, exists := i.buckets.Get(source)
	if !exists {
		bucket = rate.NewLimiter(i.rate, int(i.burst))
	}

	// Refresh expiry on every access so TTL reflects inactivity.
	i.buckets.SetWithTTL(source, bucket, i.ttl)

	res := bucket.Reserve()
	if !res.OK() {
		return nil, nil
	}

	delay := res.Delay()
	if delay > i.maxDelay {
		res.Cancel()
	}

	return &delay, nil
}
