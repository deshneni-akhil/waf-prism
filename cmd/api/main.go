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

	"github.com/deshneni-akhil/waf-prism/internal/api"
	"github.com/deshneni-akhil/waf-prism/internal/config"
	"github.com/deshneni-akhil/waf-prism/internal/rules"
)

func main() {
	log.Logger = zerolog.New(zerolog.ConsoleWriter{Out: os.Stderr}).With().Timestamp().Logger()

	cfg := config.Load()

	ctx := context.Background()
	store, err := rules.NewRuleStore(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatal().Err(err).Msg("failed to connect to database")
	}

	// Run migrations
	if err := rules.RunMigrations(cfg.DatabaseURL); err != nil {
		log.Warn().Err(err).Msg("migrations failed (may already be applied)")
	}

	grpcAddr := os.Getenv("GRPC_ANALYTICS_ADDR")
	if grpcAddr == "" {
		grpcAddr = "localhost:50051"
	}

	wsHandler := api.NewWSHandler(grpcAddr)
	router := api.NewRouter(store, wsHandler)

	port := cfg.HTTPPort
	srv := &http.Server{
		Addr:        ":" + port,
		Handler:     router,
		ReadTimeout: 30 * time.Second,
		// No WriteTimeout — WebSocket connections are long-lived
	}

	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		log.Info().Msg("shutting down API server...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(shutdownCtx)
	}()

	log.Info().Str("port", port).Msg("API server starting")
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal().Err(err).Msg("API server failed")
	}
}
