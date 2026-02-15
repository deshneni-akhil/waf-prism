package api

import (
	"encoding/json"
	"net/http"

	"github.com/rs/zerolog/log"

	"github.com/deshneni-akhil/waf-prism/internal/rules"
)

type PolicyHandler struct {
	store *rules.RuleStore
}

func NewPolicyHandler(store *rules.RuleStore) *PolicyHandler {
	return &PolicyHandler{store: store}
}

type CreatePolicyRequest struct {
	Name     string `json:"name"`
	Priority int    `json:"priority"`
}

func (h *PolicyHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req CreatePolicyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}

	policy, err := h.store.CreatePolicy(r.Context(), req.Name, req.Priority)
	if err != nil {
		log.Error().Err(err).Msg("failed to create policy")
		writeError(w, http.StatusInternalServerError, "failed to create policy: "+err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, policy)
}

func (h *PolicyHandler) List(w http.ResponseWriter, r *http.Request) {
	policies, err := h.store.ListPolicies(r.Context())
	if err != nil {
		log.Error().Err(err).Msg("failed to list policies")
		writeError(w, http.StatusInternalServerError, "failed to list policies")
		return
	}

	if policies == nil {
		policies = []rules.DBPolicy{}
	}

	writeJSON(w, http.StatusOK, policies)
}
