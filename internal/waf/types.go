package waf

import (
	"net/http"
	"net/netip"
	"time"
)

type RuleAction string

const (
	ActionBlock     RuleAction = "block"
	ActionAllow     RuleAction = "allow"
	ActionLog       RuleAction = "log"
	ActionRateLimit RuleAction = "rate_limit"
)

type Decision struct {
	Action     RuleAction
	RuleID     string
	RuleName   string
	Reason     string
	StatusCode int
	Score      int
}

type RequestContext struct {
	Request       *http.Request
	SourceIP      netip.Addr
	Path          string
	Method        string
	Headers       http.Header
	QueryParams   map[string][]string
	JA4           string
	Timestamp     time.Time
	BodySnippet   string
}

func NewRequestContext(r *http.Request) *RequestContext {
	ip, _ := netip.ParseAddr(extractIP(r))
	return &RequestContext{
		Request:     r,
		SourceIP:    ip,
		Path:        r.URL.Path,
		Method:      r.Method,
		Headers:     r.Header,
		QueryParams: r.URL.Query(),
		JA4:         r.Header.Get("X-JA4-Fingerprint"),
		Timestamp:   time.Now(),
	}
}

func extractIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return xff
	}
	if xri := r.Header.Get("X-Real-IP"); xri != "" {
		return xri
	}
	host := r.RemoteAddr
	// Strip port
	for i := len(host) - 1; i >= 0; i-- {
		if host[i] == ':' {
			return host[:i]
		}
		if host[i] == ']' {
			break
		}
	}
	return host
}
