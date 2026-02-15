package rules

import (
	"encoding/json"
	"net/netip"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/deshneni-akhil/waf-prism/internal/waf"
)

type CompiledRuleset struct {
	IPBlocklist      []netip.Prefix
	IPAllowlist      []netip.Prefix
	RateLimitRules   []waf.RateLimitRule
	FingerprintMap   map[string]string // ja4 hash → rule action
	Rules            []waf.CompiledRule
	Version          int64
	LoadedAt         time.Time
	AnomalyThreshold int
}

func CompileRuleset(data *FullRuleData) *CompiledRuleset {
	rs := &CompiledRuleset{
		FingerprintMap:   make(map[string]string),
		LoadedAt:         time.Now(),
		AnomalyThreshold: 10,
	}

	if len(data.Policies) > 0 {
		rs.AnomalyThreshold = data.Policies[0].AnomalyThreshold
	}

	// Compile IP lists
	for _, entry := range data.IPLists {
		network := entry.IPNetwork
		// Normalize: if it doesn't have a slash, add /32 or /128
		if !strings.Contains(network, "/") {
			network = network + "/32"
		}
		prefix, err := netip.ParsePrefix(network)
		if err != nil {
			log.Warn().Str("network", entry.IPNetwork).Err(err).Msg("failed to parse IP network")
			continue
		}
		switch entry.ListType {
		case "block":
			rs.IPBlocklist = append(rs.IPBlocklist, prefix)
		case "allow":
			rs.IPAllowlist = append(rs.IPAllowlist, prefix)
		}
	}

	// Compile rate limits
	for _, rl := range data.RateLimits {
		// Find the parent rule name
		ruleName := ""
		ruleID := ""
		for _, r := range data.Rules {
			if r.ID == rl.RuleID {
				ruleName = r.Name
				ruleID = r.ID
				break
			}
		}
		rs.RateLimitRules = append(rs.RateLimitRules, waf.RateLimitRule{
			RuleID:      ruleID,
			RuleName:    ruleName,
			KeyType:     rl.KeyType,
			Requests:    rl.Requests,
			BurstSize:   rl.BurstSize,
			PathPattern: rl.PathPattern,
			Methods:     rl.Methods,
		})
	}

	// Compile fingerprint rules
	for _, fr := range data.FingerprintRules {
		action := "block"
		for _, r := range data.Rules {
			if r.ID == fr.RuleID {
				action = r.Action
				break
			}
		}
		rs.FingerprintMap[fr.FingerprintValue] = action
	}

	// Compile condition-based rules
	for _, r := range data.Rules {
		// Skip IP/rate-limit specific rules (handled above)
		if r.RuleType == "ip_blocklist" || r.RuleType == "ip_allowlist" || r.RuleType == "rate_limit" {
			continue
		}

		compiled := waf.CompiledRule{
			ID:       r.ID,
			Name:     r.Name,
			RuleType: r.RuleType,
			Action:   waf.RuleAction(r.Action),
			Priority: r.Priority,
			Score:    r.Score,
			ActiveFrom:  r.ActiveFrom,
			ActiveUntil: r.ActiveUntil,
		}

		if r.Conditions != nil && len(r.Conditions) > 0 {
			var cond waf.ConditionNode
			if err := json.Unmarshal(r.Conditions, &cond); err != nil {
				log.Warn().Str("rule", r.Name).Err(err).Msg("failed to parse conditions")
				continue
			}
			compiled.Conditions = &cond
		}

		rs.Rules = append(rs.Rules, compiled)
	}

	return rs
}
