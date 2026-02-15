package api

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"

	"github.com/deshneni-akhil/waf-prism/internal/rules"
)

func NewRouter(store *rules.RuleStore, wsHandler *WSHandler) *chi.Mux {
	r := chi.NewRouter()

	r.Use(chimw.Logger)
	r.Use(chimw.Recoverer)
	r.Use(chimw.RealIP)
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   []string{"*"},
		AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type"},
		ExposedHeaders:   []string{"Link"},
		AllowCredentials: true,
		MaxAge:           300,
	}))

	ruleHandler := NewRuleHandler(store)
	policyHandler := NewPolicyHandler(store)
	ipListHandler := NewIPListHandler(store)

	r.Route("/api/v1", func(r chi.Router) {
		// Policies
		r.Post("/policies", policyHandler.Create)
		r.Get("/policies", policyHandler.List)

		// Rules
		r.Post("/rules", ruleHandler.Create)
		r.Get("/rules", ruleHandler.List)
		r.Put("/rules/{id}", ruleHandler.Update)
		r.Delete("/rules/{id}", ruleHandler.Delete)

		// IP Lists
		r.Post("/ip-lists", ipListHandler.Add)
		r.Get("/ip-lists", ipListHandler.List)
		r.Delete("/ip-lists/{id}", ipListHandler.Remove)
	})

	// WebSocket endpoints
	if wsHandler != nil {
		r.Get("/ws/events", wsHandler.HandleEvents)
		r.Get("/ws/metrics", wsHandler.HandleMetrics)
	}

	// Health check
	r.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})

	return r
}
