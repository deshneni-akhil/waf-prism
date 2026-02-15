package api

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog/log"

	"github.com/deshneni-akhil/waf-prism/internal/rules"
)

type RuleHandler struct {
	store *rules.RuleStore
}

func NewRuleHandler(store *rules.RuleStore) *RuleHandler {
	return &RuleHandler{store: store}
}

type CreateRuleRequest struct {
	PolicyID    string          `json:"policy_id"`
	Name        string          `json:"name"`
	RuleType    string          `json:"rule_type"`
	Action      string          `json:"action"`
	Conditions  json.RawMessage `json:"conditions"`
	Priority    int             `json:"priority"`
	Score       int             `json:"score"`
	Enabled     *bool           `json:"enabled"`
	Tags        []string        `json:"tags"`
}

func (h *RuleHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req CreateRuleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Name == "" || req.PolicyID == "" || req.RuleType == "" {
		writeError(w, http.StatusBadRequest, "name, policy_id, and rule_type are required")
		return
	}

	if req.Action == "" {
		req.Action = "block"
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	if req.Tags == nil {
		req.Tags = []string{}
	}

	rule := &rules.DBRule{
		PolicyID:   req.PolicyID,
		Name:       req.Name,
		RuleType:   req.RuleType,
		Action:     req.Action,
		Conditions: req.Conditions,
		Priority:   req.Priority,
		Score:      req.Score,
		Enabled:    enabled,
		Tags:       req.Tags,
	}

	if err := h.store.CreateRule(r.Context(), rule); err != nil {
		log.Error().Err(err).Msg("failed to create rule")
		writeError(w, http.StatusInternalServerError, "failed to create rule: "+err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, map[string]string{"status": "created"})
}

func (h *RuleHandler) List(w http.ResponseWriter, r *http.Request) {
	ruleList, err := h.store.ListRules(r.Context())
	if err != nil {
		log.Error().Err(err).Msg("failed to list rules")
		writeError(w, http.StatusInternalServerError, "failed to list rules")
		return
	}

	if ruleList == nil {
		ruleList = []rules.DBRule{}
	}

	writeJSON(w, http.StatusOK, ruleList)
}

func (h *RuleHandler) Update(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "rule ID is required")
		return
	}

	var updates map[string]any
	if err := json.NewDecoder(r.Body).Decode(&updates); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if err := h.store.UpdateRule(r.Context(), id, updates); err != nil {
		log.Error().Err(err).Str("id", id).Msg("failed to update rule")
		writeError(w, http.StatusInternalServerError, "failed to update rule")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (h *RuleHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "rule ID is required")
		return
	}

	if err := h.store.DeleteRule(r.Context(), id); err != nil {
		log.Error().Err(err).Str("id", id).Msg("failed to delete rule")
		writeError(w, http.StatusInternalServerError, "failed to delete rule")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
