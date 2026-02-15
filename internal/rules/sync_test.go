package rules

import (
	"testing"
	"time"
)

func TestCompiledRuleset(t *testing.T) {
	data := &FullRuleData{
		Policies: []DBPolicy{
			{ID: "p1", Name: "default", Enabled: true, Priority: 0, AnomalyThreshold: 10},
		},
		Rules: []DBRule{
			{ID: "r1", PolicyID: "p1", Name: "test-rule", RuleType: "header_inspection", Action: "block", Enabled: true},
		},
		IPLists: []DBIPEntry{
			{ID: "ip1", RuleID: "r1", ListType: "block", IPNetwork: "192.168.1.0/24", Reason: "test"},
		},
	}

	rs := CompileRuleset(data)

	if len(rs.IPBlocklist) != 1 {
		t.Errorf("expected 1 blocklist entry, got %d", len(rs.IPBlocklist))
	}

	if rs.AnomalyThreshold != 10 {
		t.Errorf("expected threshold 10, got %d", rs.AnomalyThreshold)
	}
}

func TestRuleCache_AtomicSwap(t *testing.T) {
	cache := NewRuleCache()

	rs1 := cache.Get()
	if rs1 == nil {
		t.Fatal("initial ruleset should not be nil")
	}

	rs2 := &CompiledRuleset{
		Version:        1,
		LoadedAt:       time.Now(),
		FingerprintMap: make(map[string]string),
	}
	cache.Swap(rs2)

	got := cache.Get()
	if got.Version != 1 {
		t.Errorf("expected version 1, got %d", got.Version)
	}
}
