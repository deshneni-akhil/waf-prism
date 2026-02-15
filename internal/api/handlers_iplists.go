package api

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog/log"

	"github.com/deshneni-akhil/waf-prism/internal/rules"
)

type IPListHandler struct {
	store *rules.RuleStore
}

func NewIPListHandler(store *rules.RuleStore) *IPListHandler {
	return &IPListHandler{store: store}
}

type AddIPRequest struct {
	RuleID    string `json:"rule_id"`
	ListType  string `json:"list_type"`
	IPNetwork string `json:"ip_network"`
	Reason    string `json:"reason"`
	Source    string `json:"source"`
}

func (h *IPListHandler) Add(w http.ResponseWriter, r *http.Request) {
	var req AddIPRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.RuleID == "" || req.IPNetwork == "" || req.ListType == "" {
		writeError(w, http.StatusBadRequest, "rule_id, ip_network, and list_type are required")
		return
	}

	if req.Source == "" {
		req.Source = "api"
	}

	entry := &rules.DBIPEntry{
		RuleID:    req.RuleID,
		ListType:  req.ListType,
		IPNetwork: req.IPNetwork,
		Reason:    req.Reason,
		Source:    req.Source,
	}

	if err := h.store.AddIPToList(r.Context(), entry); err != nil {
		log.Error().Err(err).Msg("failed to add IP to list")
		writeError(w, http.StatusInternalServerError, "failed to add IP: "+err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, map[string]string{"status": "added"})
}

func (h *IPListHandler) List(w http.ResponseWriter, r *http.Request) {
	entries, err := h.store.ListIPEntries(r.Context())
	if err != nil {
		log.Error().Err(err).Msg("failed to list IP entries")
		writeError(w, http.StatusInternalServerError, "failed to list IPs")
		return
	}

	if entries == nil {
		entries = []rules.DBIPEntry{}
	}

	writeJSON(w, http.StatusOK, entries)
}

func (h *IPListHandler) Remove(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "IP entry ID is required")
		return
	}

	if err := h.store.RemoveIPFromList(r.Context(), id); err != nil {
		log.Error().Err(err).Str("id", id).Msg("failed to remove IP from list")
		writeError(w, http.StatusInternalServerError, "failed to remove IP")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}
