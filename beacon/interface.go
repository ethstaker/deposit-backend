package beacon

import (
	"context"

	apiv1 "github.com/attestantio/go-eth2-client/api/v1"
	"github.com/attestantio/go-eth2-client/spec/electra"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/ethereum/go-ethereum/common"
)

type BeaconProvider interface {
	// Health returns an error if the cached data is missing or stale.
	Health(ctx context.Context) error
	Head(ctx context.Context) (HeadInfo, error)
	Fork(ctx context.Context, stateID string) (*ForkResponse, error)
	Genesis(ctx context.Context) (*apiv1.Genesis, error)
	DepositContract(ctx context.Context) (*apiv1.DepositContract, error)
	LookupValidator(ctx context.Context, pubkey phase0.BLSPubKey) (*apiv1.Validator, error)
	LookupBuilder(ctx context.Context, pubkey phase0.BLSPubKey) (*BuilderResponse, error)
	Validators(ctx context.Context, executionAddress common.Address) (ValidatorSummaries, error)
	Builders(ctx context.Context, executionAddress common.Address) (BuilderSummaries, error)
}

// Temporary until attestant client supports non-state based routes
type BuilderResponse struct {
	Index   gloas.BuilderIndex `json:"index"`
	Status  string             `json:"status"`
	Builder *gloas.Builder     `json:"builder"`
}

type HeadInfo struct {
	Slot phase0.Slot `json:"slot"`
}

// ForkResponse keeps the beacon API envelope so callers can check whether the node is optimistic.
type ForkResponse struct {
	ExecutionOptimistic bool         `json:"execution_optimistic"`
	Finalized           bool         `json:"finalized"`
	Data                *phase0.Fork `json:"data"`
}

type ValidatorSummary struct {
	Validator                 *apiv1.Validator                    `json:"validator"`
	PendingConsolidations     []*electra.PendingConsolidation     `json:"pending_consolidations,omitempty"`
	PendingDeposits           []*electra.PendingDeposit           `json:"pending_deposits,omitempty"`
	PendingPartialWithdrawals []*electra.PendingPartialWithdrawal `json:"pending_partial_withdrawals,omitempty"`
}

type ValidatorSummaries []ValidatorSummary

type BuilderSummary struct {
	Builder            *BuilderResponse                  `json:"builder"`
	PendingPayments    []*gloas.BuilderPendingPayment    `json:"pending_payments,omitempty"`
	PendingWithdrawals []*gloas.BuilderPendingWithdrawal `json:"pending_withdrawals,omitempty"`
}

type BuilderSummaries []BuilderSummary
