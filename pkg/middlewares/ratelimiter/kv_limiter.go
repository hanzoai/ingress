package ratelimiter

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	ptypes "github.com/hanzoai/ingress-parser/types"
	"github.com/hanzokv/go/v9"
	"github.com/rs/zerolog"
	"golang.org/x/time/rate"
	"hanzo.ai/ingress/pkg/config/dynamic"
)

const kvPrefix = "rate:"

type kvLimiter struct {
	rate               rate.Limit // reqs/s
	burst              int64
	maxDelay           time.Duration
	period             ptypes.Duration
	logger             *zerolog.Logger
	ttl                int
	client             KVClient
	useNativeRateLimit bool
}

func isZAPEndpoint(endpoint string) bool {
	u := strings.ToLower(strings.TrimSpace(endpoint))
	return strings.HasPrefix(u, "zap+pq://") ||
		strings.HasPrefix(u, "zap+purepq://") ||
		strings.HasPrefix(u, "zap://")
}

func applyRedisConfigToKVOptions(ctx context.Context, opts *kv.Options, cfg *dynamic.Redis) error {
	if cfg.Username != "" {
		opts.Username = cfg.Username
	}
	if cfg.Password != "" {
		opts.Password = cfg.Password
	}
	if cfg.DB != 0 {
		opts.DB = cfg.DB
	}
	if cfg.PoolSize != 0 {
		opts.PoolSize = cfg.PoolSize
	}
	if cfg.MinIdleConns != 0 {
		opts.MinIdleConns = cfg.MinIdleConns
	}
	if cfg.MaxActiveConns != 0 {
		opts.MaxActiveConns = cfg.MaxActiveConns
	}
	if cfg.DialTimeout != nil && *cfg.DialTimeout > 0 {
		opts.DialTimeout = time.Duration(*cfg.DialTimeout)
	}
	if cfg.ReadTimeout != nil {
		if *cfg.ReadTimeout > 0 {
			opts.ReadTimeout = time.Duration(*cfg.ReadTimeout)
		} else {
			opts.ReadTimeout = -1
		}
	}
	if cfg.WriteTimeout != nil {
		if *cfg.WriteTimeout > 0 {
			opts.WriteTimeout = time.Duration(*cfg.WriteTimeout)
		} else {
			opts.WriteTimeout = -1
		}
	}
	if cfg.TLS != nil {
		tlsCfg, err := cfg.TLS.CreateTLSConfig(ctx)
		if err != nil {
			return fmt.Errorf("creating TLS config: %w", err)
		}
		opts.TLSConfig = tlsCfg
	}
	return nil
}

func newKVLimiter(ctx context.Context, rate rate.Limit, burst int64, maxDelay time.Duration, ttl int, config dynamic.RateLimit, logger *zerolog.Logger) (limiter, error) {
	if len(config.Redis.Endpoints) == 1 && isZAPEndpoint(config.Redis.Endpoints[0]) {
		opts, err := kv.ParseURL(strings.TrimSpace(config.Redis.Endpoints[0]))
		if err != nil {
			return nil, fmt.Errorf("parsing ZAP KV URL: %w", err)
		}
		if err := applyRedisConfigToKVOptions(ctx, opts, config.Redis); err != nil {
			return nil, err
		}
		return &kvLimiter{
			rate:               rate,
			burst:              burst,
			period:             config.Period,
			maxDelay:           maxDelay,
			logger:             logger,
			ttl:                ttl,
			client:             kv.NewClient(opts),
			useNativeRateLimit: true,
		}, nil
	}

	options := &kv.UniversalOptions{
		Addrs:          config.Redis.Endpoints,
		Username:       config.Redis.Username,
		Password:       config.Redis.Password,
		DB:             config.Redis.DB,
		PoolSize:       config.Redis.PoolSize,
		MinIdleConns:   config.Redis.MinIdleConns,
		MaxActiveConns: config.Redis.MaxActiveConns,
	}

	if config.Redis.DialTimeout != nil && *config.Redis.DialTimeout > 0 {
		options.DialTimeout = time.Duration(*config.Redis.DialTimeout)
	}

	if config.Redis.ReadTimeout != nil {
		if *config.Redis.ReadTimeout > 0 {
			options.ReadTimeout = time.Duration(*config.Redis.ReadTimeout)
		} else {
			options.ReadTimeout = -1
		}
	}

	if config.Redis.WriteTimeout != nil {
		if *config.Redis.WriteTimeout > 0 {
			options.WriteTimeout = time.Duration(*config.Redis.WriteTimeout)
		} else {
			options.WriteTimeout = -1
		}
	}

	if config.Redis.TLS != nil {
		var err error
		options.TLSConfig, err = config.Redis.TLS.CreateTLSConfig(ctx)
		if err != nil {
			return nil, fmt.Errorf("creating TLS config: %w", err)
		}
	}

	return &kvLimiter{
		rate:     rate,
		burst:    burst,
		period:   config.Period,
		maxDelay: maxDelay,
		logger:   logger,
		ttl:      ttl,
		client:   kv.NewUniversalClient(options),
	}, nil
}

func (r *kvLimiter) Allow(ctx context.Context, source string) (time.Duration, bool, error) {
	ok, delay, err := r.evaluateScript(ctx, source)
	if err != nil {
		return 0, false, fmt.Errorf("evaluating script: %w", err)
	}
	if !ok {
		return 0, false, nil
	}
	return delay, true, nil
}

func (r *kvLimiter) evaluateScript(ctx context.Context, key string) (bool, time.Duration, error) {
	if r.rate == rate.Inf {
		return true, 0, nil
	}

	params := []any{
		float64(r.rate / 1000000),
		r.burst,
		r.ttl,
		time.Now().UnixMicro(),
		r.maxDelay.Microseconds(),
	}
	var (
		v   any
		err error
	)
	if r.useNativeRateLimit {
		args := make([]any, 0, 2+len(params))
		args = append(args, "RATELIMIT", kvPrefix+key)
		args = append(args, params...)
		v, err = r.client.Do(ctx, args...).Result()
		if err != nil {
			return false, 0, fmt.Errorf("running native RATELIMIT: %w", err)
		}
	} else {
		v, err = AllowTokenBucketScript.Run(ctx, r.client, []string{kvPrefix + key}, params...).Result()
		if err != nil {
			return false, 0, fmt.Errorf("running script: %w", err)
		}
	}

	values, isSlice := v.([]any)
	if !isSlice || len(values) < 2 {
		return false, 0, fmt.Errorf("unexpected kv rate limit response: %T", v)
	}
	ok, err := parseRateLimitBool(values[0])
	if err != nil {
		return false, 0, fmt.Errorf("parsing ok value from kv rate limit: %w", err)
	}
	delay, err := parseRateLimitFloat(values[1])
	if err != nil {
		return false, 0, fmt.Errorf("parsing delay value from kv rate limit: %w", err)
	}

	microDelay := time.Duration(delay * float64(time.Microsecond))
	return ok, microDelay, nil
}

func parseRateLimitBool(v any) (bool, error) {
	switch x := v.(type) {
	case bool:
		return x, nil
	case string:
		return strconv.ParseBool(x)
	case int64:
		return x != 0, nil
	case int:
		return x != 0, nil
	default:
		return false, fmt.Errorf("unsupported bool type %T", v)
	}
}

func parseRateLimitFloat(v any) (float64, error) {
	switch x := v.(type) {
	case float64:
		return x, nil
	case int64:
		return float64(x), nil
	case int:
		return float64(x), nil
	case string:
		return strconv.ParseFloat(x, 64)
	default:
		return 0, fmt.Errorf("unsupported float type %T", v)
	}
}
