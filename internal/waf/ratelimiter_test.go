package waf

import (
	"net/netip"
	"testing"
	"time"
)

func TestRateLimiter_Allow(t *testing.T) {
	rl := NewRateLimiter()

	// Allow 5 requests per second with burst of 5
	for i := 0; i < 5; i++ {
		if !rl.Allow("test-key", 5, 5) {
			t.Errorf("request %d should be allowed", i)
		}
	}

	// 6th request should be denied
	if rl.Allow("test-key", 5, 5) {
		t.Error("6th request should be denied")
	}
}

func TestRateLimiter_Check(t *testing.T) {
	rl := NewRateLimiter()
	rl.SetRules([]RateLimitRule{
		{
			RuleID:   "test-rule",
			RuleName: "test-rate-limit",
			KeyType:  "ip",
			Requests: 2,
			Window:   time.Second,
		},
	})

	reqCtx := &RequestContext{
		SourceIP: netip.MustParseAddr("192.168.1.1"),
		Path:     "/api/test",
		Method:   "GET",
	}

	// First 2 should pass
	for i := 0; i < 2; i++ {
		if d := rl.Check(reqCtx); d != nil {
			t.Errorf("request %d should be allowed", i)
		}
	}

	// Third should be rate limited
	d := rl.Check(reqCtx)
	if d == nil || d.Action != ActionRateLimit {
		t.Error("3rd request should be rate limited")
	}
}
