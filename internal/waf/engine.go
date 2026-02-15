package waf

import (
	"net/http"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/deshneni-akhil/waf-prism/internal/analytics"
)

type CompiledRule struct {
	ID         string
	Name       string
	RuleType   string
	Action     RuleAction
	Conditions *ConditionNode
	Priority   int
	Score      int
	ActiveFrom *time.Time
	ActiveUntil *time.Time
}

type Engine struct {
	ipFilter    *IPFilter
	rateLimiter *RateLimiter
	rules       []CompiledRule
	threshold   int // anomaly score threshold
}

func NewEngine(ipFilter *IPFilter, rateLimiter *RateLimiter) *Engine {
	return &Engine{
		ipFilter:    ipFilter,
		rateLimiter: rateLimiter,
		threshold:   10, // default anomaly threshold
	}
}

func (e *Engine) SetRules(rules []CompiledRule) {
	e.rules = rules
}

func (e *Engine) SetThreshold(t int) {
	e.threshold = t
}

func (e *Engine) Evaluate(reqCtx *RequestContext) *Decision {
	// 1. IP allowlist check
	if e.ipFilter.IsAllowed(reqCtx.SourceIP) {
		return &Decision{Action: ActionAllow, Reason: "IP in allowlist"}
	}

	// 2. IP blocklist check
	if e.ipFilter.IsBlocked(reqCtx.SourceIP) {
		return &Decision{
			Action:     ActionBlock,
			Reason:     "IP in blocklist",
			StatusCode: http.StatusForbidden,
		}
	}

	// 3. Rate limit check
	if decision := e.rateLimiter.Check(reqCtx); decision != nil {
		return decision
	}

	// 4. Condition-based rules with anomaly scoring
	totalScore := 0
	var lastMatch *Decision

	for _, rule := range e.rules {
		// Check time-based activation
		now := time.Now()
		if rule.ActiveFrom != nil && now.Before(*rule.ActiveFrom) {
			continue
		}
		if rule.ActiveUntil != nil && now.After(*rule.ActiveUntil) {
			continue
		}

		if rule.Conditions != nil && Evaluate(rule.Conditions, reqCtx) {
			if rule.Action == ActionBlock {
				if rule.Score > 0 {
					// Anomaly scoring mode
					totalScore += rule.Score
					lastMatch = &Decision{
						Action:     ActionBlock,
						RuleID:     rule.ID,
						RuleName:   rule.Name,
						Reason:     "anomaly score threshold exceeded",
						StatusCode: http.StatusForbidden,
						Score:      totalScore,
					}
				} else {
					// Immediate block
					return &Decision{
						Action:     ActionBlock,
						RuleID:     rule.ID,
						RuleName:   rule.Name,
						Reason:     "rule match: " + rule.Name,
						StatusCode: http.StatusForbidden,
					}
				}
			} else if rule.Action == ActionLog {
				log.Info().
					Str("rule", rule.Name).
					Str("ip", reqCtx.SourceIP.String()).
					Str("path", reqCtx.Path).
					Msg("rule matched (log only)")
			}
		}
	}

	// Check anomaly threshold
	if totalScore >= e.threshold && lastMatch != nil {
		return lastMatch
	}

	return nil // allow
}

func WithEngine(engine *Engine, collector *analytics.EventCollector) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqCtx := NewRequestContext(r)
			start := time.Now()

			decision := engine.Evaluate(reqCtx)

			event := analytics.SecurityEvent{
				Timestamp:  time.Now().UnixMilli(),
				SourceIP:   reqCtx.SourceIP.String(),
				TargetPath: reqCtx.Path,
				Method:     reqCtx.Method,
				JA4:        reqCtx.JA4,
				Latency:    time.Since(start).Milliseconds(),
			}

			if decision != nil && (decision.Action == ActionBlock || decision.Action == ActionRateLimit) {
				event.Action = string(decision.Action)
				event.RuleID = decision.RuleID
				event.RuleName = decision.RuleName
				collector.Emit(event)

				statusCode := decision.StatusCode
				if statusCode == 0 {
					statusCode = http.StatusForbidden
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(statusCode)
				w.Write([]byte(`{"error":"blocked","rule":"` + decision.RuleName + `","reason":"` + decision.Reason + `"}`))
				return
			}

			event.Action = "allow"
			collector.Emit(event)
			next.ServeHTTP(w, r)
		})
	}
}
