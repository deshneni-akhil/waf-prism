CREATE TABLE waf_rule_changelog (
    id BIGSERIAL PRIMARY KEY,
    entity_type TEXT NOT NULL,
    entity_id UUID NOT NULL,
    operation TEXT NOT NULL CHECK (operation IN ('INSERT', 'UPDATE', 'DELETE')),
    old_data JSONB,
    new_data JSONB,
    changed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_waf_changelog_changed_at ON waf_rule_changelog(changed_at);

-- Notify function
CREATE OR REPLACE FUNCTION notify_rule_change() RETURNS trigger AS $$
BEGIN
    INSERT INTO waf_rule_changelog (entity_type, entity_id, operation, old_data, new_data)
    VALUES (
        TG_TABLE_NAME,
        COALESCE(NEW.id, OLD.id),
        TG_OP,
        CASE WHEN TG_OP IN ('UPDATE', 'DELETE') THEN row_to_json(OLD)::jsonb END,
        CASE WHEN TG_OP IN ('INSERT', 'UPDATE') THEN row_to_json(NEW)::jsonb END
    );
    PERFORM pg_notify('waf_rule_changes', json_build_object(
        'table', TG_TABLE_NAME,
        'op', TG_OP,
        'id', COALESCE(NEW.id, OLD.id)
    )::text);
    RETURN COALESCE(NEW, OLD);
END;
$$ LANGUAGE plpgsql;

-- Triggers
CREATE TRIGGER trg_waf_rules_change
    AFTER INSERT OR UPDATE OR DELETE ON waf_rules
    FOR EACH ROW EXECUTE FUNCTION notify_rule_change();

CREATE TRIGGER trg_waf_ip_lists_change
    AFTER INSERT OR UPDATE OR DELETE ON waf_ip_lists
    FOR EACH ROW EXECUTE FUNCTION notify_rule_change();

CREATE TRIGGER trg_waf_policies_change
    AFTER INSERT OR UPDATE OR DELETE ON waf_policies
    FOR EACH ROW EXECUTE FUNCTION notify_rule_change();
