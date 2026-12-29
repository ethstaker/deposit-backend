package generic

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/EthStaker/deposit-backend/beacon"
	"github.com/EthStaker/deposit-backend/service/handlers"
	"github.com/EthStaker/deposit-backend/service/middleware"
	apiv1 "github.com/attestantio/go-eth2-client/api/v1"
)

const GenesisPattern = "GET /api/v1/genesis"

var _ handlers.Handler = (*GenesisHandler)(nil)

type GenesisHandler struct {
	logger *slog.Logger
	beacon beacon.BeaconProvider
}

// genesisResponse matches the beacon API's envelope.
type genesisResponse struct {
	Data *apiv1.Genesis `json:"data"`
}

func NewGenesisHandler(logger *slog.Logger, b beacon.BeaconProvider) handlers.Handler {
	return &GenesisHandler{
		logger: logger.With("component", "genesis-handler"),
		beacon: b,
	}
}

func (h *GenesisHandler) Pattern() string {
	return GenesisPattern
}

func (h *GenesisHandler) Middleware() []middleware.Middleware {
	return []middleware.Middleware{}
}

func (h *GenesisHandler) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	genesis, err := h.beacon.Genesis(ctx)
	if err != nil {
		h.logger.Error("failed to get genesis", "error", err)
		w.WriteHeader(http.StatusInternalServerError)
		if err := json.NewEncoder(w).Encode(map[string]string{"error": "Failed to get genesis"}); err != nil {
			h.logger.Debug("failed to encode error response", "error", err)
		}
		return
	}

	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(genesisResponse{Data: genesis}); err != nil {
		h.logger.Debug("failed to encode genesis", "error", err)
	}
}
