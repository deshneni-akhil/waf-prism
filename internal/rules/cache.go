package rules

import (
	"net/netip"
	"sync/atomic"
)

type RuleCache struct {
	v atomic.Value // stores *CompiledRuleset
}

func NewRuleCache() *RuleCache {
	c := &RuleCache{}
	c.v.Store(&CompiledRuleset{
		FingerprintMap: make(map[string]string),
	})
	return c
}

func (c *RuleCache) Get() *CompiledRuleset {
	return c.v.Load().(*CompiledRuleset)
}

func (c *RuleCache) Swap(rs *CompiledRuleset) {
	c.v.Store(rs)
}

func (c *RuleCache) GetVersion() int64 {
	return c.Get().Version
}

// RuleProvider interface implementation
func (c *RuleCache) GetBlocklist() []netip.Prefix {
	return c.Get().IPBlocklist
}

func (c *RuleCache) GetAllowlist() []netip.Prefix {
	return c.Get().IPAllowlist
}
