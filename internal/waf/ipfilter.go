package waf

import (
	"net/http"
	"net/netip"
	"sync"

	"github.com/rs/zerolog/log"
)

type IPFilter struct {
	mu        sync.RWMutex
	blocklist []netip.Prefix
	allowlist []netip.Prefix
}

func NewIPFilter() *IPFilter {
	return &IPFilter{}
}

func (f *IPFilter) SetBlocklist(prefixes []netip.Prefix) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.blocklist = prefixes
}

func (f *IPFilter) SetAllowlist(prefixes []netip.Prefix) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.allowlist = prefixes
}

func (f *IPFilter) IsAllowed(ip netip.Addr) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	for _, prefix := range f.allowlist {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func (f *IPFilter) IsBlocked(ip netip.Addr) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	for _, prefix := range f.blocklist {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func (f *IPFilter) Check(ip netip.Addr) *Decision {
	if f.IsAllowed(ip) {
		return &Decision{Action: ActionAllow, Reason: "IP in allowlist"}
	}
	if f.IsBlocked(ip) {
		return &Decision{
			Action:     ActionBlock,
			Reason:     "IP in blocklist",
			StatusCode: http.StatusForbidden,
		}
	}
	return nil
}

type IPFilterMiddleware struct {
	filter    *IPFilter
	ruleCache RuleProvider
}

type RuleProvider interface {
	GetBlocklist() []netip.Prefix
	GetAllowlist() []netip.Prefix
}

func NewIPFilterMiddleware(filter *IPFilter, ruleCache RuleProvider) *IPFilterMiddleware {
	return &IPFilterMiddleware{filter: filter, ruleCache: ruleCache}
}

func (m *IPFilterMiddleware) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ipStr := extractIP(r)
		ip, err := netip.ParseAddr(ipStr)
		if err != nil {
			log.Warn().Str("ip", ipStr).Err(err).Msg("failed to parse IP")
			next.ServeHTTP(w, r)
			return
		}

		// Update from rule cache if available
		if m.ruleCache != nil {
			m.filter.SetBlocklist(m.ruleCache.GetBlocklist())
			m.filter.SetAllowlist(m.ruleCache.GetAllowlist())
		}

		decision := m.filter.Check(ip)
		if decision != nil && decision.Action == ActionBlock {
			log.Info().Str("ip", ipStr).Str("reason", decision.Reason).Msg("request blocked by IP filter")
			http.Error(w, `{"error":"forbidden","reason":"IP blocked"}`, http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r)
	})
}
