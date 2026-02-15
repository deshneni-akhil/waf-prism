CREATE TABLE waf_rate_limits (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id UUID NOT NULL REFERENCES waf_rules(id) ON DELETE CASCADE,
    key_type TEXT NOT NULL DEFAULT 'ip' CHECK (key_type IN ('ip', 'path', 'ip_path')),
    requests INTEGER NOT NULL DEFAULT 100,
    window_seconds INTEGER NOT NULL DEFAULT 60,
    burst_size INTEGER NOT NULL DEFAULT 0,
    path_pattern TEXT,
    methods TEXT[] DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_waf_rate_limits_rule ON waf_rate_limits(rule_id);
