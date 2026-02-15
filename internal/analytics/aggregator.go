package analytics

import (
	"context"
	"sync"
	"time"
)

type MetricsSnapshot struct {
	Timestamp       int64            `json:"timestamp"`
	RequestsPerSec  float64          `json:"requests_per_second"`
	BlockedPerSec   float64          `json:"blocked_per_second"`
	AvgLatencyMs    float64          `json:"avg_latency_ms"`
	TopRules        map[string]int64 `json:"top_rules"`
	TopSourceIPs    map[string]int64 `json:"top_source_ips"`
	TotalRequests   int64            `json:"total_requests"`
	TotalBlocked    int64            `json:"total_blocked"`
}

type Aggregator struct {
	collector   *EventCollector
	subscribers sync.Map // chan MetricsSnapshot
	eventSubs   sync.Map // chan SecurityEvent

	mu           sync.Mutex
	reqCount     int64
	blockCount   int64
	latencySum   int64
	ruleHits     map[string]int64
	ipHits       map[string]int64
	recentEvents []SecurityEvent

	// Cumulative counters (never reset)
	totalRequests int64
	totalBlocked  int64
}

func NewAggregator(collector *EventCollector) *Aggregator {
	return &Aggregator{
		collector: collector,
		ruleHits:  make(map[string]int64),
		ipHits:    make(map[string]int64),
	}
}

func (a *Aggregator) Run(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case event := <-a.collector.Events():
			a.processEvent(event)
			// Drain any pending events before next select
			a.drainEvents()
		case <-ticker.C:
			// Drain any pending events, then flush
			a.drainEvents()
			a.flush()
		}
	}
}

func (a *Aggregator) drainEvents() {
	for {
		select {
		case event := <-a.collector.Events():
			a.processEvent(event)
		default:
			return
		}
	}
}

func (a *Aggregator) processEvent(event SecurityEvent) {
	a.mu.Lock()
	a.reqCount++
	a.totalRequests++
	a.latencySum += event.Latency
	if event.Action == "block" || event.Action == "rate_limit" {
		a.blockCount++
		a.totalBlocked++
	}
	if event.RuleName != "" {
		a.ruleHits[event.RuleName]++
	}
	a.ipHits[event.SourceIP]++

	// Keep last 100 events for sampling
	a.recentEvents = append(a.recentEvents, event)
	if len(a.recentEvents) > 100 {
		a.recentEvents = a.recentEvents[len(a.recentEvents)-100:]
	}
	a.mu.Unlock()

	// Forward to event subscribers
	a.eventSubs.Range(func(key, value any) bool {
		ch := key.(chan SecurityEvent)
		select {
		case ch <- event:
		default:
		}
		return true
	})
}

func (a *Aggregator) flush() {
	a.mu.Lock()
	snapshot := MetricsSnapshot{
		Timestamp:      time.Now().UnixMilli(),
		RequestsPerSec: float64(a.reqCount),
		BlockedPerSec:  float64(a.blockCount),
		TopRules:       copyMap(a.ruleHits),
		TopSourceIPs:   copyMap(a.ipHits),
		TotalRequests:  a.totalRequests,
		TotalBlocked:   a.totalBlocked,
	}
	if a.reqCount > 0 {
		snapshot.AvgLatencyMs = float64(a.latencySum) / float64(a.reqCount)
	}

	// Reset counters
	a.reqCount = 0
	a.blockCount = 0
	a.latencySum = 0
	a.ruleHits = make(map[string]int64)
	a.ipHits = make(map[string]int64)
	a.mu.Unlock()

	// Send to subscribers
	a.subscribers.Range(func(key, value any) bool {
		ch := key.(chan MetricsSnapshot)
		select {
		case ch <- snapshot:
		default:
		}
		return true
	})
}

func (a *Aggregator) SubscribeMetrics() chan MetricsSnapshot {
	ch := make(chan MetricsSnapshot, 10)
	a.subscribers.Store(ch, struct{}{})
	return ch
}

func (a *Aggregator) UnsubscribeMetrics(ch chan MetricsSnapshot) {
	a.subscribers.Delete(ch)
	close(ch)
}

func (a *Aggregator) SubscribeEvents() chan SecurityEvent {
	ch := make(chan SecurityEvent, 100)
	a.eventSubs.Store(ch, struct{}{})
	return ch
}

func (a *Aggregator) UnsubscribeEvents(ch chan SecurityEvent) {
	a.eventSubs.Delete(ch)
	close(ch)
}

func copyMap(m map[string]int64) map[string]int64 {
	c := make(map[string]int64, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}
