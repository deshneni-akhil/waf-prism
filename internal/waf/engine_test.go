package waf

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func makeReqCtx(ip, path, method string, headers map[string]string, query map[string][]string) *RequestContext {
	r := httptest.NewRequest(method, path, nil)
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	q := r.URL.Query()
	for k, vs := range query {
		for _, v := range vs {
			q.Add(k, v)
		}
	}
	r.URL.RawQuery = q.Encode()

	return &RequestContext{
		Request:     r,
		SourceIP:    netip.MustParseAddr(ip),
		Path:        path,
		Method:      method,
		Headers:     r.Header,
		QueryParams: r.URL.Query(),
		Timestamp:   time.Now(),
	}
}

func TestEngine_SQLiBlock(t *testing.T) {
	ipf := NewIPFilter()
	rl := NewRateLimiter()
	engine := NewEngine(ipf, rl)

	cond := &ConditionNode{
		Operator: "AND",
		Conditions: []ConditionNode{
			{
				Field: "request.query.*",
				Op:    "matches",
				Value: json.RawMessage(`"(SELECT|UNION|DROP|INSERT|UPDATE|DELETE)"`),
			},
		},
	}

	engine.SetRules([]CompiledRule{
		{ID: "r1", Name: "block-sqli", Action: ActionBlock, Conditions: cond, Priority: 1},
	})

	// Should block
	reqCtx := makeReqCtx("1.2.3.4", "/api/users", "GET", nil,
		map[string][]string{"id": {"1; DROP TABLE users"}})
	decision := engine.Evaluate(reqCtx)
	if decision == nil || decision.Action != ActionBlock {
		t.Error("SQLi query should be blocked")
	}

	// Should allow
	reqCtx2 := makeReqCtx("1.2.3.4", "/api/users", "GET", nil,
		map[string][]string{"id": {"1"}})
	decision2 := engine.Evaluate(reqCtx2)
	if decision2 != nil {
		t.Error("normal query should be allowed")
	}
}

func TestEngine_AllowedIPBypassesRules(t *testing.T) {
	ipf := NewIPFilter()
	ipf.SetAllowlist([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})

	rl := NewRateLimiter()
	engine := NewEngine(ipf, rl)
	engine.SetRules([]CompiledRule{
		{
			ID: "r1", Name: "block-all", Action: ActionBlock,
			Conditions: &ConditionNode{Field: "request.path", Op: "eq", Value: json.RawMessage(`"/api/users"`)},
		},
	})

	reqCtx := makeReqCtx("10.0.0.5", "/api/users", "GET", nil, nil)
	decision := engine.Evaluate(reqCtx)
	if decision == nil || decision.Action != ActionAllow {
		t.Error("allowed IP should bypass rules")
	}
}

func TestEngine_AnomalyScoring(t *testing.T) {
	ipf := NewIPFilter()
	rl := NewRateLimiter()
	engine := NewEngine(ipf, rl)
	engine.SetThreshold(10)

	engine.SetRules([]CompiledRule{
		{
			ID: "r1", Name: "low-score-1", Action: ActionBlock, Score: 3,
			Conditions: &ConditionNode{Field: "request.headers.user-agent", Op: "contains", Value: json.RawMessage(`"bot"`)},
		},
		{
			ID: "r2", Name: "low-score-2", Action: ActionBlock, Score: 4,
			Conditions: &ConditionNode{Field: "request.path", Op: "contains", Value: json.RawMessage(`"/api"`)},
		},
		{
			ID: "r3", Name: "low-score-3", Action: ActionBlock, Score: 5,
			Conditions: &ConditionNode{Field: "request.method", Op: "eq", Value: json.RawMessage(`"GET"`)},
		},
	})

	// Score = 3 + 4 + 5 = 12 >= 10 → blocked
	reqCtx := makeReqCtx("1.2.3.4", "/api/test", "GET",
		map[string]string{"User-Agent": "bad-bot"}, nil)
	decision := engine.Evaluate(reqCtx)
	if decision == nil || decision.Action != ActionBlock {
		t.Error("accumulated anomaly score should trigger block")
	}

	// Score = 4 + 5 = 9 < 10 → allowed
	reqCtx2 := makeReqCtx("1.2.3.4", "/api/test", "GET",
		map[string]string{"User-Agent": "Chrome"}, nil)
	decision2 := engine.Evaluate(reqCtx2)
	if decision2 != nil {
		t.Error("below-threshold score should allow")
	}
}

func TestEngine_TimeBasedRules(t *testing.T) {
	ipf := NewIPFilter()
	rl := NewRateLimiter()
	engine := NewEngine(ipf, rl)

	past := time.Now().Add(-1 * time.Hour)
	future := time.Now().Add(1 * time.Hour)
	farFuture := time.Now().Add(24 * time.Hour)

	engine.SetRules([]CompiledRule{
		{
			ID: "r1", Name: "active-rule", Action: ActionBlock,
			ActiveFrom: &past, ActiveUntil: &farFuture,
			Conditions: &ConditionNode{Field: "request.path", Op: "eq", Value: json.RawMessage(`"/blocked"`)},
		},
		{
			ID: "r2", Name: "future-rule", Action: ActionBlock,
			ActiveFrom: &future,
			Conditions: &ConditionNode{Field: "request.path", Op: "eq", Value: json.RawMessage(`"/future"`)},
		},
	})

	// Active rule should block
	reqCtx := makeReqCtx("1.2.3.4", "/blocked", "GET", nil, nil)
	if d := engine.Evaluate(reqCtx); d == nil || d.Action != ActionBlock {
		t.Error("active rule should block")
	}

	// Future rule should not block yet
	reqCtx2 := makeReqCtx("1.2.3.4", "/future", "GET", nil, nil)
	if d := engine.Evaluate(reqCtx2); d != nil {
		t.Error("future rule should not be active yet")
	}
}
