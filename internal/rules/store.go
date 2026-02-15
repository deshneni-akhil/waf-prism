package rules

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
)

type RuleStore struct {
	pool *pgxpool.Pool
}

type DBRule struct {
	ID           string          `json:"id"`
	PolicyID     string          `json:"policy_id"`
	PolicyName   string          `json:"policy_name"`
	Name         string          `json:"name"`
	RuleType     string          `json:"rule_type"`
	Action       string          `json:"action"`
	Conditions   json.RawMessage `json:"conditions"`
	ActionParams json.RawMessage `json:"action_params"`
	Priority     int             `json:"priority"`
	Score        int             `json:"score"`
	Enabled      bool            `json:"enabled"`
	ActiveFrom   *time.Time      `json:"active_from"`
	ActiveUntil  *time.Time      `json:"active_until"`
	Tags         []string        `json:"tags"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
}

type DBIPEntry struct {
	ID        string     `json:"id"`
	RuleID    string     `json:"rule_id"`
	ListType  string     `json:"list_type"`
	IPNetwork string     `json:"ip_network"`
	Reason    string     `json:"reason"`
	ExpiresAt *time.Time `json:"expires_at"`
	Source    string     `json:"source"`
}

type DBRateLimit struct {
	ID            string   `json:"id"`
	RuleID        string   `json:"rule_id"`
	KeyType       string   `json:"key_type"`
	Requests      int      `json:"requests"`
	WindowSeconds int      `json:"window_seconds"`
	BurstSize     int      `json:"burst_size"`
	PathPattern   string   `json:"path_pattern"`
	Methods       []string `json:"methods"`
}

type DBFingerprintRule struct {
	ID               string `json:"id"`
	RuleID           string `json:"rule_id"`
	FingerprintType  string `json:"fingerprint_type"`
	FingerprintValue string `json:"fingerprint_value"`
	MatchType        string `json:"match_type"`
}

type DBPolicy struct {
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	Enabled          bool      `json:"enabled"`
	Priority         int       `json:"priority"`
	Version          int       `json:"version"`
	AnomalyThreshold int      `json:"anomaly_threshold"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type FullRuleData struct {
	Rules            []DBRule
	IPLists          []DBIPEntry
	RateLimits       []DBRateLimit
	FingerprintRules []DBFingerprintRule
	Policies         []DBPolicy
}

func NewRuleStore(ctx context.Context, databaseURL string) (*RuleStore, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return &RuleStore{pool: pool}, nil
}

func (s *RuleStore) Pool() *pgxpool.Pool {
	return s.pool
}

func RunMigrations(databaseURL string) error {
	m, err := migrate.New("file://migrations", databaseURL)
	if err != nil {
		// Try alternate path for Docker
		m, err = migrate.New("file:///migrations", databaseURL)
		if err != nil {
			return err
		}
	}
	if err := m.Up(); err != nil && err != migrate.ErrNoChange {
		return err
	}
	return nil
}

func (s *RuleStore) LoadAllActiveData(ctx context.Context) (*FullRuleData, error) {
	data := &FullRuleData{}

	// Load policies
	rows, err := s.pool.Query(ctx, `
		SELECT id, name, enabled, priority, version, anomaly_threshold, created_at, updated_at
		FROM waf_policies WHERE enabled = true ORDER BY priority`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p DBPolicy
		if err := rows.Scan(&p.ID, &p.Name, &p.Enabled, &p.Priority, &p.Version, &p.AnomalyThreshold, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		data.Policies = append(data.Policies, p)
	}

	// Load rules
	rows, err = s.pool.Query(ctx, `
		SELECT r.id, r.policy_id, p.name, r.name, r.rule_type, r.action,
		       r.conditions, r.action_params, r.priority, r.score, r.enabled,
		       r.active_from, r.active_until, r.tags, r.created_at, r.updated_at
		FROM waf_rules r
		JOIN waf_policies p ON r.policy_id = p.id
		WHERE r.enabled = true AND p.enabled = true
		ORDER BY p.priority, r.priority`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r DBRule
		if err := rows.Scan(&r.ID, &r.PolicyID, &r.PolicyName, &r.Name, &r.RuleType, &r.Action,
			&r.Conditions, &r.ActionParams, &r.Priority, &r.Score, &r.Enabled,
			&r.ActiveFrom, &r.ActiveUntil, &r.Tags, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		data.Rules = append(data.Rules, r)
	}

	// Load IP lists
	rows, err = s.pool.Query(ctx, `
		SELECT il.id, il.rule_id, il.list_type, il.ip_network::text, il.reason, il.expires_at, il.source
		FROM waf_ip_lists il
		JOIN waf_rules r ON il.rule_id = r.id
		WHERE r.enabled = true
		  AND (il.expires_at IS NULL OR il.expires_at > now())`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var e DBIPEntry
		if err := rows.Scan(&e.ID, &e.RuleID, &e.ListType, &e.IPNetwork, &e.Reason, &e.ExpiresAt, &e.Source); err != nil {
			return nil, err
		}
		data.IPLists = append(data.IPLists, e)
	}

	// Load rate limits
	rows, err = s.pool.Query(ctx, `
		SELECT rl.id, rl.rule_id, rl.key_type, rl.requests, rl.window_seconds, rl.burst_size, rl.path_pattern, rl.methods
		FROM waf_rate_limits rl
		JOIN waf_rules r ON rl.rule_id = r.id
		WHERE r.enabled = true`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var rl DBRateLimit
		if err := rows.Scan(&rl.ID, &rl.RuleID, &rl.KeyType, &rl.Requests, &rl.WindowSeconds, &rl.BurstSize, &rl.PathPattern, &rl.Methods); err != nil {
			return nil, err
		}
		data.RateLimits = append(data.RateLimits, rl)
	}

	// Load fingerprint rules
	rows, err = s.pool.Query(ctx, `
		SELECT fr.id, fr.rule_id, fr.fingerprint_type, fr.fingerprint_value, fr.match_type
		FROM waf_fingerprint_rules fr
		JOIN waf_rules r ON fr.rule_id = r.id
		WHERE r.enabled = true`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var fr DBFingerprintRule
		if err := rows.Scan(&fr.ID, &fr.RuleID, &fr.FingerprintType, &fr.FingerprintValue, &fr.MatchType); err != nil {
			return nil, err
		}
		data.FingerprintRules = append(data.FingerprintRules, fr)
	}

	return data, nil
}

func (s *RuleStore) CreatePolicy(ctx context.Context, name string, priority int) (*DBPolicy, error) {
	var p DBPolicy
	err := s.pool.QueryRow(ctx, `
		INSERT INTO waf_policies (name, priority) VALUES ($1, $2)
		RETURNING id, name, enabled, priority, version, anomaly_threshold, created_at, updated_at`,
		name, priority).Scan(&p.ID, &p.Name, &p.Enabled, &p.Priority, &p.Version, &p.AnomalyThreshold, &p.CreatedAt, &p.UpdatedAt)
	return &p, err
}

func (s *RuleStore) ListPolicies(ctx context.Context) ([]DBPolicy, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, enabled, priority, version, anomaly_threshold, created_at, updated_at FROM waf_policies ORDER BY priority`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var policies []DBPolicy
	for rows.Next() {
		var p DBPolicy
		if err := rows.Scan(&p.ID, &p.Name, &p.Enabled, &p.Priority, &p.Version, &p.AnomalyThreshold, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		policies = append(policies, p)
	}
	return policies, nil
}

func (s *RuleStore) CreateRule(ctx context.Context, r *DBRule) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO waf_rules (policy_id, name, rule_type, action, conditions, action_params, priority, score, enabled, active_from, active_until, tags)
		VALUES ($1::uuid, $2, $3::rule_type, $4::rule_action, $5, $6, $7, $8, $9, $10, $11, $12)`,
		r.PolicyID, r.Name, r.RuleType, r.Action, r.Conditions, r.ActionParams, r.Priority, r.Score, r.Enabled, r.ActiveFrom, r.ActiveUntil, r.Tags)
	return err
}

func (s *RuleStore) ListRules(ctx context.Context) ([]DBRule, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT r.id, r.policy_id, p.name, r.name, r.rule_type, r.action,
		       r.conditions, r.action_params, r.priority, r.score, r.enabled,
		       r.active_from, r.active_until, r.tags, r.created_at, r.updated_at
		FROM waf_rules r
		JOIN waf_policies p ON r.policy_id = p.id
		ORDER BY r.priority`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rules []DBRule
	for rows.Next() {
		var r DBRule
		if err := rows.Scan(&r.ID, &r.PolicyID, &r.PolicyName, &r.Name, &r.RuleType, &r.Action,
			&r.Conditions, &r.ActionParams, &r.Priority, &r.Score, &r.Enabled,
			&r.ActiveFrom, &r.ActiveUntil, &r.Tags, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		rules = append(rules, r)
	}
	return rules, nil
}

func (s *RuleStore) UpdateRule(ctx context.Context, id string, updates map[string]any) error {
	// Build dynamic update query
	query := "UPDATE waf_rules SET updated_at = now()"
	args := []any{}
	i := 1

	for k, v := range updates {
		switch k {
		case "name", "action", "enabled", "priority", "score", "conditions", "action_params":
			query += ", " + k + " = $" + pgxArgNum(i)
			args = append(args, v)
			i++
		}
	}
	query += " WHERE id = $" + pgxArgNum(i)
	args = append(args, id)

	_, err := s.pool.Exec(ctx, query, args...)
	return err
}

func (s *RuleStore) DeleteRule(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, "DELETE FROM waf_rules WHERE id = $1", id)
	return err
}

func (s *RuleStore) AddIPToList(ctx context.Context, entry *DBIPEntry) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO waf_ip_lists (rule_id, list_type, ip_network, reason, expires_at, source)
		VALUES ($1::uuid, $2, $3::inet, $4, $5, $6)`,
		entry.RuleID, entry.ListType, entry.IPNetwork, entry.Reason, entry.ExpiresAt, entry.Source)
	return err
}

func (s *RuleStore) ListIPEntries(ctx context.Context) ([]DBIPEntry, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, rule_id, list_type, ip_network::text, reason, expires_at, source
		FROM waf_ip_lists
		WHERE expires_at IS NULL OR expires_at > now()
		ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []DBIPEntry
	for rows.Next() {
		var e DBIPEntry
		if err := rows.Scan(&e.ID, &e.RuleID, &e.ListType, &e.IPNetwork, &e.Reason, &e.ExpiresAt, &e.Source); err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	return entries, nil
}

func (s *RuleStore) RemoveIPFromList(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, "DELETE FROM waf_ip_lists WHERE id = $1", id)
	return err
}

func (s *RuleStore) Listen(ctx context.Context, channel string) (*pgxpool.Conn, error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	_, err = conn.Exec(ctx, "LISTEN "+channel)
	if err != nil {
		conn.Release()
		return nil, err
	}
	return conn, nil
}

func (s *RuleStore) GetLatestChangelogID(ctx context.Context) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx, "SELECT COALESCE(MAX(id), 0) FROM waf_rule_changelog").Scan(&id)
	return id, err
}

func (s *RuleStore) HasChangesSince(ctx context.Context, sinceID int64) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM waf_rule_changelog WHERE id > $1)", sinceID).Scan(&exists)
	return exists, err
}

func pgxArgNum(n int) string {
	return strconv.Itoa(n)
}
