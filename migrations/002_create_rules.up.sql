CREATE TYPE rule_type AS ENUM (
    'ip_blocklist', 'ip_allowlist', 'rate_limit',
    'header_inspection', 'path_inspection', 'query_inspection',
    'body_inspection', 'fingerprint', 'composite'
);

CREATE TYPE rule_action AS ENUM ('block', 'allow', 'log', 'rate_limit');

CREATE TABLE waf_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    policy_id UUID NOT NULL REFERENCES waf_policies(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    rule_type rule_type NOT NULL,
    action rule_action NOT NULL DEFAULT 'block',
    conditions JSONB,
    action_params JSONB,
    priority INTEGER NOT NULL DEFAULT 0,
    score INTEGER NOT NULL DEFAULT 0,
    enabled BOOLEAN NOT NULL DEFAULT true,
    active_from TIMESTAMPTZ,
    active_until TIMESTAMPTZ,
    tags TEXT[] DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_waf_rules_policy ON waf_rules(policy_id);
CREATE INDEX idx_waf_rules_enabled ON waf_rules(enabled) WHERE enabled = true;
CREATE INDEX idx_waf_rules_priority ON waf_rules(priority);
