package generic

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"github.com/EthStaker/deposit-backend/beacon"
	"github.com/EthStaker/deposit-backend/service/handlers"
	"github.com/EthStaker/deposit-backend/service/middleware"
	"github.com/attestantio/go-eth2-client/api"
)

const ForkPattern = "GET /api/v1/fork/{state_id}"

// Valid state ids per the beacon API: a named state, a decimal slot, or a 0x-prefixed state root.
var stateIDRegexp = regexp.MustCompile(`^(head|genesis|finalized|justified|[0-9]+|0x[0-9a-fA-F]{64})$`)

var _ handlers.Handler = (*ForkHandler)(nil)

type ForkHandler struct {
	logger *slog.Logger
	beacon beacon.BeaconProvider
}

func NewForkHandler(logger *slog.Logger, b beacon.BeaconProvider) handlers.Handler {
	return &ForkHandler{
		logger: logger.With("component", "fork-handler"),
		beacon: b,
	}
}

func (h *ForkHandler) Pattern() string {
	return ForkPattern
}

func (h *ForkHandler) Middleware() []middleware.Middleware {
	return []middleware.Middleware{}
}

func (h *ForkHandler) Error(w http.ResponseWriter, status int, message string) {
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(map[string]string{"error": message}); err != nil {
		h.logger.Debug("failed to encode error response", "error", err)
	}
}

func (h *ForkHandler) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	stateID := r.PathValue("state_id")
	if !stateIDRegexp.MatchString(stateID) {
		h.Error(w, http.StatusBadRequest, "Invalid state ID")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	fork, err := h.beacon.Fork(ctx, stateID)
	if err != nil {
		var apiErr *api.Error
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
			h.Error(w, http.StatusNotFound, "State not found")
			return
		}
		h.logger.Error("failed to get fork", "state_id", stateID, "error", err)
		h.Error(w, http.StatusInternalServerError, "Failed to get fork")
		return
	}

	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(fork); err != nil {
		h.logger.Debug("failed to encode fork", "error", err)
	}
}
