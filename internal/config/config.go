package config

import (
	"os"
	"strconv"
)

type Config struct {
	HTTPPort       string
	HTTPSPort      string
	BackendURL     string
	TLSCertFile    string
	TLSKeyFile     string
	DatabaseURL    string
	PrometheusAddr string
	GRPCPort       string
}

func Load() *Config {
	return &Config{
		HTTPPort:       envOrDefault("HTTP_PORT", "8090"),
		HTTPSPort:      envOrDefault("HTTPS_PORT", "8443"),
		BackendURL:     envOrDefault("BACKEND_URL", "http://localhost:8081"),
		TLSCertFile:    envOrDefault("TLS_CERT", "certs/cert.pem"),
		TLSKeyFile:     envOrDefault("TLS_KEY", "certs/key.pem"),
		DatabaseURL:    envOrDefault("DATABASE_URL", "postgres://prism:prism@localhost:5432/prism?sslmode=disable"),
		PrometheusAddr: envOrDefault("PROMETHEUS_ADDR", ":9091"),
		GRPCPort:       envOrDefault("GRPC_PORT", "50051"),
	}
}

func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func EnvInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}
