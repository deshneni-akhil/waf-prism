// Manually written protobuf message types (equivalent to generated code).
// In production, generate with: protoc --go_out=. --go-grpc_out=. proto/analytics/analytics.proto

package proto

type EventStreamRequest struct {
	FilterAction string `json:"filter_action,omitempty"`
	FilterIp     string `json:"filter_ip,omitempty"`
}

func (x *EventStreamRequest) Reset()         {}
func (x *EventStreamRequest) String() string { return "" }
func (x *EventStreamRequest) ProtoMessage()  {}

func (x *EventStreamRequest) GetFilterAction() string {
	if x != nil {
		return x.FilterAction
	}
	return ""
}
func (x *EventStreamRequest) GetFilterIp() string {
	if x != nil {
		return x.FilterIp
	}
	return ""
}

type MetricsStreamRequest struct {
	IntervalSeconds int32 `json:"interval_seconds,omitempty"`
}

func (x *MetricsStreamRequest) Reset()         {}
func (x *MetricsStreamRequest) String() string { return "" }
func (x *MetricsStreamRequest) ProtoMessage()  {}

func (x *MetricsStreamRequest) GetIntervalSeconds() int32 {
	if x != nil {
		return x.IntervalSeconds
	}
	return 0
}

type SecurityEvent struct {
	EventId        string            `json:"event_id,omitempty"`
	Timestamp      int64             `json:"timestamp,omitempty"`
	SourceIp       string            `json:"source_ip,omitempty"`
	TargetPath     string            `json:"target_path,omitempty"`
	Method         string            `json:"method,omitempty"`
	RuleId         string            `json:"rule_id,omitempty"`
	RuleName       string            `json:"rule_name,omitempty"`
	Action         string            `json:"action,omitempty"`
	Ja4Fingerprint string            `json:"ja4_fingerprint,omitempty"`
	LatencyMs      int64             `json:"latency_ms,omitempty"`
	StatusCode     int32             `json:"status_code,omitempty"`
	Metadata       map[string]string `json:"metadata,omitempty"`
}

func (x *SecurityEvent) Reset()         {}
func (x *SecurityEvent) String() string { return "" }
func (x *SecurityEvent) ProtoMessage()  {}

func (x *SecurityEvent) GetEventId() string            { if x != nil { return x.EventId }; return "" }
func (x *SecurityEvent) GetTimestamp() int64            { if x != nil { return x.Timestamp }; return 0 }
func (x *SecurityEvent) GetSourceIp() string            { if x != nil { return x.SourceIp }; return "" }
func (x *SecurityEvent) GetTargetPath() string          { if x != nil { return x.TargetPath }; return "" }
func (x *SecurityEvent) GetMethod() string              { if x != nil { return x.Method }; return "" }
func (x *SecurityEvent) GetRuleId() string              { if x != nil { return x.RuleId }; return "" }
func (x *SecurityEvent) GetRuleName() string            { if x != nil { return x.RuleName }; return "" }
func (x *SecurityEvent) GetAction() string              { if x != nil { return x.Action }; return "" }
func (x *SecurityEvent) GetJa4Fingerprint() string      { if x != nil { return x.Ja4Fingerprint }; return "" }
func (x *SecurityEvent) GetLatencyMs() int64            { if x != nil { return x.LatencyMs }; return 0 }
func (x *SecurityEvent) GetStatusCode() int32           { if x != nil { return x.StatusCode }; return 0 }
func (x *SecurityEvent) GetMetadata() map[string]string { if x != nil { return x.Metadata }; return nil }

type MetricsSnapshot struct {
	Timestamp         int64            `json:"timestamp,omitempty"`
	RequestsPerSecond float64          `json:"requests_per_second,omitempty"`
	BlockedPerSecond  float64          `json:"blocked_per_second,omitempty"`
	AvgLatencyMs      float64          `json:"avg_latency_ms,omitempty"`
	TopRules          map[string]int64 `json:"top_rules,omitempty"`
	TopSourceIps      map[string]int64 `json:"top_source_ips,omitempty"`
	TotalRequests     int64            `json:"total_requests,omitempty"`
	TotalBlocked      int64            `json:"total_blocked,omitempty"`
}

func (x *MetricsSnapshot) Reset()         {}
func (x *MetricsSnapshot) String() string { return "" }
func (x *MetricsSnapshot) ProtoMessage()  {}

func (x *MetricsSnapshot) GetTimestamp() int64              { if x != nil { return x.Timestamp }; return 0 }
func (x *MetricsSnapshot) GetRequestsPerSecond() float64    { if x != nil { return x.RequestsPerSecond }; return 0 }
func (x *MetricsSnapshot) GetBlockedPerSecond() float64     { if x != nil { return x.BlockedPerSecond }; return 0 }
func (x *MetricsSnapshot) GetAvgLatencyMs() float64         { if x != nil { return x.AvgLatencyMs }; return 0 }
func (x *MetricsSnapshot) GetTopRules() map[string]int64    { if x != nil { return x.TopRules }; return nil }
func (x *MetricsSnapshot) GetTopSourceIps() map[string]int64 { if x != nil { return x.TopSourceIps }; return nil }
func (x *MetricsSnapshot) GetTotalRequests() int64           { if x != nil { return x.TotalRequests }; return 0 }
func (x *MetricsSnapshot) GetTotalBlocked() int64            { if x != nil { return x.TotalBlocked }; return 0 }
