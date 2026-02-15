package main

import (
	"context"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/deshneni-akhil/waf-prism/internal/analytics"
	"github.com/deshneni-akhil/waf-prism/internal/config"
	"github.com/deshneni-akhil/waf-prism/internal/metrics"
	"github.com/deshneni-akhil/waf-prism/internal/proxy"
	"github.com/deshneni-akhil/waf-prism/internal/rules"
	"github.com/deshneni-akhil/waf-prism/internal/waf"
)

func main() {
	log.Logger = zerolog.New(zerolog.ConsoleWriter{Out: os.Stderr}).With().Timestamp().Logger()

	cfg := config.Load()

	// Build reverse proxy
	rp, err := proxy.NewReverseProxy(cfg.BackendURL)
	if err != nil {
		log.Fatal().Err(err).Msg("failed to create reverse proxy")
	}

	// Initialize components
	ipFilter := waf.NewIPFilter()
	rateLimiter := waf.NewRateLimiter()
	collector := analytics.NewEventCollector(10000)
	aggregator := analytics.NewAggregator(collector)
	go aggregator.Run(context.Background())

	// Initialize rule engine
	engine := waf.NewEngine(ipFilter, rateLimiter)

	// Try to connect to PostgreSQL for rule sync
	var syncManager *rules.RuleSyncManager
	ctx := context.Background()

	store, err := rules.NewRuleStore(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Warn().Err(err).Msg("failed to connect to database, running without dynamic rules")
	} else {
		// Run migrations
		if err := rules.RunMigrations(cfg.DatabaseURL); err != nil {
			log.Warn().Err(err).Msg("failed to run migrations")
		}

		ruleCache := rules.NewRuleCache()
		syncManager = rules.NewRuleSyncManager(store, ruleCache, ipFilter, rateLimiter, engine)
		go func() {
			if err := syncManager.Start(ctx); err != nil {
				log.Error().Err(err).Msg("rule sync manager failed")
			}
		}()
	}

	// Build middleware chain
	var handler http.Handler = rp
	handler = proxy.Chain(handler,
		metrics.WithMetrics,
		waf.WithEngine(engine, collector),
		proxy.WithAccessLogging,
		proxy.WithRequestID,
	)

	// Metrics endpoint
	metricsMux := http.NewServeMux()
	metricsMux.Handle("/metrics", metrics.Handler())
	metricsMux.Handle("/", handler)

	// Start gRPC analytics server
	go func() {
		grpcServer := analytics.NewGRPCServer(aggregator, collector)
		if err := grpcServer.Start(":" + cfg.GRPCPort); err != nil {
			log.Error().Err(err).Msg("gRPC server failed")
		}
	}()

	// Start HTTP server
	srv := proxy.NewServer(":"+cfg.HTTPPort, metricsMux)

	// Graceful shutdown
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		log.Info().Msg("shutting down...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if syncManager != nil {
			syncManager.Stop()
		}
		srv.Shutdown(shutdownCtx)
	}()

	log.Info().Str("http", cfg.HTTPPort).Str("backend", cfg.BackendURL).Msg("WAF proxy starting")
	if err := srv.Start(); err != nil && err != http.ErrServerClosed {
		log.Fatal().Err(err).Msg("proxy server failed")
	}
}
