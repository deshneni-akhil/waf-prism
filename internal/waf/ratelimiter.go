package waf

import (
	"net/http"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/time/rate"
)

type RateLimitRule struct {
	RuleID      string
	RuleName    string
	KeyType     string // "ip", "path", "ip_path"
	Requests    int
	Window      time.Duration
	BurstSize   int
	PathPattern string
	Methods     []string
}

type RateLimiter struct {
	mu       sync.RWMutex
	limiters sync.Map // key → *limiterEntry
	rules    []RateLimitRule
}

type limiterEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

func NewRateLimiter() *RateLimiter {
	rl := &RateLimiter{}
	go rl.cleanup()
	return rl
}

func (rl *RateLimiter) SetRules(rules []RateLimitRule) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.rules = rules
}

func (rl *RateLimiter) GetRules() []RateLimitRule {
	rl.mu.RLock()
	defer rl.mu.RUnlock()
	return rl.rules
}

func (rl *RateLimiter) Allow(key string, ratePerSec int, burst int) bool {
	now := time.Now()

	if v, ok := rl.limiters.Load(key); ok {
		entry := v.(*limiterEntry)
		entry.lastSeen = now
		return entry.limiter.Allow()
	}

	limiter := rate.NewLimiter(rate.Limit(ratePerSec), burst)
	entry := &limiterEntry{limiter: limiter, lastSeen: now}
	rl.limiters.Store(key, entry)
	return limiter.Allow()
}

func (rl *RateLimiter) Check(reqCtx *RequestContext) *Decision {
	rules := rl.GetRules()
	for _, rule := range rules {
		key := rl.buildKey(rule, reqCtx)
		if key == "" {
			continue
		}

		burst := rule.BurstSize
		if burst == 0 {
			burst = rule.Requests
		}

		if !rl.Allow(key, rule.Requests, burst) {
			return &Decision{
				Action:     ActionRateLimit,
				RuleID:     rule.RuleID,
				RuleName:   rule.RuleName,
				Reason:     "rate limit exceeded",
				StatusCode: http.StatusTooManyRequests,
			}
		}
	}
	return nil
}

func (rl *RateLimiter) buildKey(rule RateLimitRule, reqCtx *RequestContext) string {
	switch rule.KeyType {
	case "ip":
		return "rl:" + reqCtx.SourceIP.String()
	case "path":
		return "rl:" + reqCtx.Path
	case "ip_path":
		return "rl:" + reqCtx.SourceIP.String() + ":" + reqCtx.Path
	default:
		return "rl:" + reqCtx.SourceIP.String()
	}
}

func (rl *RateLimiter) cleanup() {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		cutoff := time.Now().Add(-10 * time.Minute)
		rl.limiters.Range(func(key, value any) bool {
			entry := value.(*limiterEntry)
			if entry.lastSeen.Before(cutoff) {
				rl.limiters.Delete(key)
			}
			return true
		})
	}
}

func WithRateLimiting(rl *RateLimiter) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqCtx := NewRequestContext(r)
			decision := rl.Check(reqCtx)
			if decision != nil && decision.Action == ActionRateLimit {
				log.Info().Str("ip", reqCtx.SourceIP.String()).Msg("rate limited")
				http.Error(w, `{"error":"too many requests"}`, http.StatusTooManyRequests)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
