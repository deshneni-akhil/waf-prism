package waf

import (
	"net/netip"
	"testing"
)

func TestIPFilter_Block(t *testing.T) {
	f := NewIPFilter()
	f.SetBlocklist([]netip.Prefix{
		netip.MustParsePrefix("192.168.1.0/24"),
		netip.MustParsePrefix("10.0.0.1/32"),
	})

	tests := []struct {
		ip      string
		blocked bool
	}{
		{"192.168.1.100", true},
		{"192.168.1.1", true},
		{"192.168.2.1", false},
		{"10.0.0.1", true},
		{"10.0.0.2", false},
	}

	for _, tt := range tests {
		ip := netip.MustParseAddr(tt.ip)
		if got := f.IsBlocked(ip); got != tt.blocked {
			t.Errorf("IsBlocked(%s) = %v, want %v", tt.ip, got, tt.blocked)
		}
	}
}

func TestIPFilter_Allow(t *testing.T) {
	f := NewIPFilter()
	f.SetAllowlist([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
	})
	f.SetBlocklist([]netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
	})

	ip := netip.MustParseAddr("10.0.0.5")
	decision := f.Check(ip)
	if decision == nil || decision.Action != ActionAllow {
		t.Error("allowlist should take precedence over blocklist")
	}
}

func TestIPFilter_NoMatch(t *testing.T) {
	f := NewIPFilter()
	ip := netip.MustParseAddr("1.2.3.4")
	decision := f.Check(ip)
	if decision != nil {
		t.Error("expected nil decision for unmatched IP")
	}
}
