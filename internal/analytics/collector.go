package analytics

import (
	"sync/atomic"
	"time"
)

type SecurityEvent struct {
	EventID    string            `json:"event_id"`
	Timestamp  int64             `json:"timestamp"`
	SourceIP   string            `json:"source_ip"`
	TargetPath string            `json:"target_path"`
	Method     string            `json:"method"`
	RuleID     string            `json:"rule_id"`
	RuleName   string            `json:"rule_name"`
	Action     string            `json:"action"`
	JA4        string            `json:"ja4_fingerprint"`
	Latency    int64             `json:"latency_ms"`
	StatusCode int               `json:"status_code"`
	Metadata   map[string]string `json:"metadata,omitempty"`
}

type EventCollector struct {
	events chan SecurityEvent
	count  atomic.Int64
}

func NewEventCollector(bufferSize int) *EventCollector {
	return &EventCollector{
		events: make(chan SecurityEvent, bufferSize),
	}
}

func (c *EventCollector) Emit(event SecurityEvent) {
	if event.EventID == "" {
		event.EventID = generateEventID()
	}
	if event.Timestamp == 0 {
		event.Timestamp = time.Now().UnixMilli()
	}
	c.count.Add(1)

	select {
	case c.events <- event:
	default:
		// Buffer full, drop event
	}
}

func (c *EventCollector) Events() <-chan SecurityEvent {
	return c.events
}

func (c *EventCollector) Count() int64 {
	return c.count.Load()
}

var eventCounter atomic.Int64

func generateEventID() string {
	n := eventCounter.Add(1)
	return time.Now().Format("20060102150405") + "-" + itoa(n)
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	pos := len(buf)
	for n > 0 {
		pos--
		buf[pos] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[pos:])
}
