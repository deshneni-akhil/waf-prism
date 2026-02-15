package rules

import (
	"context"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/deshneni-akhil/waf-prism/internal/waf"
)

type RuleSyncManager struct {
	store       *RuleStore
	cache       *RuleCache
	ipFilter    *waf.IPFilter
	rateLimiter *waf.RateLimiter
	engine      *waf.Engine

	reloadCh    chan struct{}
	stopCh      chan struct{}
	lastLogID   int64
	mu          sync.Mutex
}

func NewRuleSyncManager(store *RuleStore, cache *RuleCache, ipFilter *waf.IPFilter, rateLimiter *waf.RateLimiter, engine *waf.Engine) *RuleSyncManager {
	return &RuleSyncManager{
		store:       store,
		cache:       cache,
		ipFilter:    ipFilter,
		rateLimiter: rateLimiter,
		engine:      engine,
		reloadCh:    make(chan struct{}, 1),
		stopCh:      make(chan struct{}),
	}
}

func (m *RuleSyncManager) Start(ctx context.Context) error {
	// Initial load
	if err := m.reload(ctx); err != nil {
		log.Error().Err(err).Msg("initial rule load failed")
	}

	// Track the latest changelog ID
	id, err := m.store.GetLatestChangelogID(ctx)
	if err == nil {
		m.lastLogID = id
	}

	// Start goroutines
	go m.listenLoop(ctx)
	go m.pollLoop(ctx, 5*time.Second)
	go m.reloadLoop(ctx)

	return nil
}

func (m *RuleSyncManager) Stop() {
	close(m.stopCh)
}

func (m *RuleSyncManager) triggerReload() {
	select {
	case m.reloadCh <- struct{}{}:
	default:
		// Already pending
	}
}

func (m *RuleSyncManager) listenLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.stopCh:
			return
		default:
		}

		conn, err := m.store.Listen(ctx, "waf_rule_changes")
		if err != nil {
			log.Error().Err(err).Msg("failed to LISTEN, retrying in 5s")
			time.Sleep(5 * time.Second)
			continue
		}

		for {
			_, err := conn.Conn().WaitForNotification(ctx)
			if err != nil {
				log.Warn().Err(err).Msg("LISTEN connection lost")
				conn.Release()
				break
			}
			log.Debug().Msg("received pg_notify for rule changes")
			m.triggerReload()
		}
	}
}

func (m *RuleSyncManager) pollLoop(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.mu.Lock()
			lastID := m.lastLogID
			m.mu.Unlock()

			hasChanges, err := m.store.HasChangesSince(ctx, lastID)
			if err != nil {
				log.Warn().Err(err).Msg("poll check failed")
				continue
			}
			if hasChanges {
				log.Debug().Msg("poll detected changes")
				m.triggerReload()
			}
		}
	}
}

func (m *RuleSyncManager) reloadLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.stopCh:
			return
		case <-m.reloadCh:
			// Debounce: wait 50ms for more signals
			time.Sleep(50 * time.Millisecond)
			// Drain any accumulated signals
			for len(m.reloadCh) > 0 {
				<-m.reloadCh
			}

			if err := m.reload(ctx); err != nil {
				log.Error().Err(err).Msg("rule reload failed")
			}
		}
	}
}

func (m *RuleSyncManager) reload(ctx context.Context) error {
	data, err := m.store.LoadAllActiveData(ctx)
	if err != nil {
		return err
	}

	rs := CompileRuleset(data)

	// Update all components
	m.ipFilter.SetBlocklist(rs.IPBlocklist)
	m.ipFilter.SetAllowlist(rs.IPAllowlist)
	m.rateLimiter.SetRules(rs.RateLimitRules)
	m.engine.SetRules(rs.Rules)
	m.engine.SetThreshold(rs.AnomalyThreshold)
	m.cache.Swap(rs)

	// Update changelog position
	newID, err := m.store.GetLatestChangelogID(ctx)
	if err == nil {
		m.mu.Lock()
		m.lastLogID = newID
		m.mu.Unlock()
	}

	log.Info().
		Int("rules", len(rs.Rules)).
		Int("ip_blocklist", len(rs.IPBlocklist)).
		Int("ip_allowlist", len(rs.IPAllowlist)).
		Int("rate_limits", len(rs.RateLimitRules)).
		Int("fingerprints", len(rs.FingerprintMap)).
		Msg("rules reloaded")

	return nil
}
