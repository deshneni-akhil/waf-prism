CREATE TABLE waf_ip_lists (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id UUID NOT NULL REFERENCES waf_rules(id) ON DELETE CASCADE,
    list_type TEXT NOT NULL CHECK (list_type IN ('block', 'allow')),
    ip_network INET NOT NULL,
    reason TEXT,
    expires_at TIMESTAMPTZ,
    source TEXT DEFAULT 'manual',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_waf_ip_lists_rule ON waf_ip_lists(rule_id);
CREATE INDEX idx_waf_ip_lists_network ON waf_ip_lists USING gist (ip_network inet_ops);
