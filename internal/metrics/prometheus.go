package metrics

import (
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	RequestsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "waf_requests_total",
			Help: "Total number of requests processed by the WAF",
		},
		[]string{"method", "status", "action"},
	)

	RequestDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "waf_request_duration_seconds",
			Help:    "Duration of request processing",
			Buckets: prometheus.DefBuckets,
		},
		[]string{"method", "status"},
	)

	ActiveConnections = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "waf_active_connections",
			Help: "Number of active connections",
		},
	)

	BlockedRequests = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "waf_blocked_requests_total",
			Help: "Total number of blocked requests",
		},
		[]string{"rule_name", "reason"},
	)

	RateLimitedRequests = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "waf_rate_limited_total",
			Help: "Total number of rate-limited requests",
		},
	)
)

func Handler() http.Handler {
	return promhttp.Handler()
}

type ResponseRecorder struct {
	http.ResponseWriter
	StatusCode int
}

func NewResponseRecorder(w http.ResponseWriter) *ResponseRecorder {
	return &ResponseRecorder{ResponseWriter: w, StatusCode: http.StatusOK}
}

func (r *ResponseRecorder) WriteHeader(code int) {
	r.StatusCode = code
	r.ResponseWriter.WriteHeader(code)
}

func WithMetrics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ActiveConnections.Inc()
		defer ActiveConnections.Dec()

		start := time.Now()
		rec := NewResponseRecorder(w)
		next.ServeHTTP(rec, r)
		duration := time.Since(start).Seconds()

		status := strconv.Itoa(rec.StatusCode)
		action := "allow"
		if rec.StatusCode == http.StatusForbidden {
			action = "block"
		} else if rec.StatusCode == http.StatusTooManyRequests {
			action = "rate_limit"
		}

		RequestsTotal.WithLabelValues(r.Method, status, action).Inc()
		RequestDuration.WithLabelValues(r.Method, status).Observe(duration)
	})
}
