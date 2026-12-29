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

const DepositContractPattern = "GET /api/v1/deposit_contract"

var _ handlers.Handler = (*DepositContractHandler)(nil)

type DepositContractHandler struct {
	logger *slog.Logger
	beacon beacon.BeaconProvider
}

// depositContractResponse matches the beacon API's envelope.
type depositContractResponse struct {
	Data *apiv1.DepositContract `json:"data"`
}

func NewDepositContractHandler(logger *slog.Logger, b beacon.BeaconProvider) handlers.Handler {
	return &DepositContractHandler{
		logger: logger.With("component", "deposit-contract-handler"),
		beacon: b,
	}
}

func (h *DepositContractHandler) Pattern() string {
	return DepositContractPattern
}

func (h *DepositContractHandler) Middleware() []middleware.Middleware {
	return []middleware.Middleware{}
}

func (h *DepositContractHandler) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	depositContract, err := h.beacon.DepositContract(ctx)
	if err != nil {
		h.logger.Error("failed to get deposit contract", "error", err)
		w.WriteHeader(http.StatusInternalServerError)
		if err := json.NewEncoder(w).Encode(map[string]string{"error": "Failed to get deposit contract"}); err != nil {
			h.logger.Debug("failed to encode error response", "error", err)
		}
		return
	}

	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(depositContractResponse{Data: depositContract}); err != nil {
		h.logger.Debug("failed to encode deposit contract", "error", err)
	}
}
