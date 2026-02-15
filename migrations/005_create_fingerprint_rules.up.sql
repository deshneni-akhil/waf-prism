CREATE TABLE waf_fingerprint_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id UUID NOT NULL REFERENCES waf_rules(id) ON DELETE CASCADE,
    fingerprint_type TEXT NOT NULL DEFAULT 'ja4' CHECK (fingerprint_type IN ('ja4', 'ja3')),
    fingerprint_value TEXT NOT NULL,
    match_type TEXT NOT NULL DEFAULT 'exact' CHECK (match_type IN ('exact', 'prefix')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_waf_fingerprint_rules_rule ON waf_fingerprint_rules(rule_id);
CREATE INDEX idx_waf_fingerprint_rules_value ON waf_fingerprint_rules(fingerprint_value);
