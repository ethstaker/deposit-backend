package beacon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	eth2client "github.com/attestantio/go-eth2-client"
	"github.com/attestantio/go-eth2-client/api"
	apiv1 "github.com/attestantio/go-eth2-client/api/v1"
	"github.com/attestantio/go-eth2-client/multi"
	"github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/electra"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/ethereum/go-ethereum/common"
	"github.com/rs/zerolog"
	"golang.org/x/sync/errgroup"
)

const (
	stateRetryInterval = 100 * time.Millisecond
	stateRetryTimeout  = 4 * time.Second
)

type cacheRecord struct {
	slot     phase0.Slot
	birthday time.Time

	// genesisValidatorsRoot identifies the chain this record describes.
	genesisValidatorsRoot phase0.Root
	chain                 *chainInfo

	validatorSummaries map[common.Address]ValidatorSummaries
	builderSummaries   map[common.Address]BuilderSummaries
	buildersByPubkey   map[phase0.BLSPubKey]*BuilderSummary
}

type Client struct {
	logger *slog.Logger
	beacon eth2client.Service

	cancel context.CancelFunc

	updateMutex sync.Mutex
	cache       atomic.Pointer[cacheRecord]

	refreshInterval uint64
	// lastRefresh is the slot of the last attempt to refresh the cache.
	lastRefresh atomic.Uint64
	chainInfo   *chainInfoFetcher
}

var _ BeaconProvider = (*Client)(nil)

func NewClient(ctx context.Context, logger *slog.Logger, level zerolog.Level, beaconUrls []string, apiKey string, refreshInterval uint64) (*Client, error) {
	out := new(Client)
	out.refreshInterval = refreshInterval

	logger.Debug("connecting to beacon node", "urls", beaconUrls)
	ctx, cancel := context.WithCancel(ctx)
	params := []multi.Parameter{
		multi.WithAddresses(beaconUrls),
		multi.WithLogLevel(level),
		// Start even if the beacon node is down, and connect once it is available.
		multi.WithAllowDelayedStart(true),
	}
	headers := make(map[string]string)
	if apiKey != "" {
		headers["X-API-Key"] = apiKey
		params = append(params, multi.WithExtraHeaders(headers))
	}
	out.chainInfo = &chainInfoFetcher{urls: beaconUrls, headers: headers, logLevel: level}
	client, err := multi.New(ctx, params...)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("failed to create beacon client: %w", err)
	}

	out.logger = logger
	out.beacon = client
	out.cancel = cancel

	// Prime the cache.
	updateCtx, updateCancel := context.WithTimeout(ctx, 60*time.Second)
	defer updateCancel()
	start := time.Now()
	logger.Debug("priming cache")
	err = out.updateCache(updateCtx, 0, phase0.Root{})
	if err != nil {
		// Without a cache, every head event triggers a refresh.
		logger.Warn("failed to prime cache, will retry on the next head event", "error", err)
	} else {
		logger.Debug("primed cache", "duration", time.Since(start))
	}

	// Subscribe to head events to update the cache.
	err = client.(eth2client.EventsProvider).Events(ctx, &api.EventsOpts{
		HeadHandler: out.handleHeadEvent,
		Topics:      []string{"head"},
	})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("failed to subscribe to head events: %w", err)
	}
	logger.Debug("subscribed to head events")

	return out, nil
}

func errorIs404(err error) bool {
	var apiErr *api.Error
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode == http.StatusNotFound
	}
	return false
}

func isActiveBuilder(gloasState *gloas.BeaconState, builder *gloas.Builder) bool {

	return builder.DepositEpoch < gloasState.FinalizedCheckpoint.Epoch &&
		builder.WithdrawableEpoch == phase0.Epoch(0xffffffffffffffff) // FarFutureEpoch
}

// genesisValidatorsRoot reads the root from the state rather than the client's Genesis call,
// which can return a cached value for several minutes after the chain is reset.
func genesisValidatorsRoot(state *spec.VersionedBeaconState) (phase0.Root, error) {
	if state == nil || state.IsEmpty() {
		return phase0.Root{}, errors.New("empty beacon state")
	}
	switch state.Version {
	case spec.DataVersionPhase0:
		return state.Phase0.GenesisValidatorsRoot, nil
	case spec.DataVersionAltair:
		return state.Altair.GenesisValidatorsRoot, nil
	case spec.DataVersionBellatrix:
		return state.Bellatrix.GenesisValidatorsRoot, nil
	case spec.DataVersionCapella:
		return state.Capella.GenesisValidatorsRoot, nil
	case spec.DataVersionDeneb:
		return state.Deneb.GenesisValidatorsRoot, nil
	case spec.DataVersionElectra:
		return state.Electra.GenesisValidatorsRoot, nil
	case spec.DataVersionFulu:
		return state.Fulu.GenesisValidatorsRoot, nil
	case spec.DataVersionGloas:
		return state.Gloas.GenesisValidatorsRoot, nil
	default:
		return phase0.Root{}, fmt.Errorf("unsupported state version %s", state.Version)
	}
}

// shouldReplace reports whether data for the given chain and slot should replace the current record.
// Slots are only comparable within a chain: testnets like Ephemery are periodically reset to slot 0.
func shouldReplace(current *cacheRecord, root phase0.Root, slot phase0.Slot) bool {
	return current == nil || current.genesisValidatorsRoot != root || slot >= current.slot
}

// fetchState gets a state by root. Beacon nodes can send a head event slightly before they serve
// its state, so a missing state is retried for a short while.
// See https://github.com/sigp/lighthouse/issues/10997
func (c *Client) fetchState(ctx context.Context, state string, commonOpts api.CommonOpts) (*spec.VersionedBeaconState, error) {
	deadline := time.Now().Add(stateRetryTimeout)
	for {
		resp, err := c.beacon.(*multi.Service).BeaconState(ctx, &api.BeaconStateOpts{
			State:  state,
			Common: commonOpts,
		})
		if err == nil {
			return resp.Data, nil
		}
		if !errorIs404(err) || time.Now().After(deadline) {
			return nil, fmt.Errorf("failed to get beacon state: %w", err)
		}
		c.logger.Debug("beacon state not available yet, retrying", "state", state)
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("failed to get beacon state: %w", ctx.Err())
		case <-time.After(stateRetryInterval):
		}
	}
}

// updateCache refreshes the cache from the state with the given slot and root, or from the head
// state if the slot is 0. The state is requested by root, because just after a head event,
// requesting it by slot can return the state from before the new block.
func (c *Client) updateCache(ctx context.Context, slot phase0.Slot, stateRoot phase0.Root) error {
	if !c.updateMutex.TryLock() {
		c.logger.Debug("cache update in progress, skipping")
		// If we can't lock, that's fine, something else is in the process of updating the cache.
		return nil
	}
	defer c.updateMutex.Unlock()

	client := c.beacon.(*multi.Service)

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(60 * time.Second)
	}
	commonOpts := api.CommonOpts{
		Timeout: time.Until(deadline),
	}

	if slot == 0 {
		// Get the head slot.
		beaconBlockHeader, err := client.BeaconBlockHeader(ctx, &api.BeaconBlockHeaderOpts{
			Block:  "head",
			Common: commonOpts,
		})
		if err != nil {
			return fmt.Errorf("failed to get beacon block header: %w", err)
		}
		slot = beaconBlockHeader.Data.Header.Message.Slot
		stateRoot = beaconBlockHeader.Data.Header.Message.StateRoot
	}

	c.lastRefresh.Store(uint64(slot))
	start := time.Now()
	c.logger.Debug("updating cache", "slot", slot)

	var validators map[phase0.ValidatorIndex]*apiv1.Validator
	pendingConsolidations := make(map[phase0.ValidatorIndex][]*electra.PendingConsolidation, 64)
	pendingDeposits := make(map[phase0.BLSPubKey][]*electra.PendingDeposit, 64)
	pendingPartialWithdrawals := make(map[phase0.ValidatorIndex][]*electra.PendingPartialWithdrawal, 64)
	var pendingDepositsList []*electra.PendingDeposit

	// Fetch the state first, because it may not be available yet. The requests for pending items
	// treat a 404 as there being none.
	state := fmt.Sprintf("%#x", stateRoot)
	beaconState, err := c.fetchState(ctx, state, commonOpts)
	if err != nil {
		return err
	}

	group, wgCtx := errgroup.WithContext(ctx)
	group.Go(func() error {
		validatorsResponse, err := client.Validators(wgCtx, &api.ValidatorsOpts{
			State:  state,
			Common: commonOpts,
		})
		if err != nil {
			return fmt.Errorf("failed to get validators: %w", err)
		}
		validators = validatorsResponse.Data
		return nil
	})
	group.Go(func() error {
		pendingConsolidationsResponse, err := client.PendingConsolidations(wgCtx, &api.PendingConsolidationsOpts{
			State:  state,
			Common: commonOpts,
		})
		if err != nil {
			if errorIs404(err) {
				return nil
			}
			return fmt.Errorf("failed to get pending consolidations: %w", err)
		}
		for _, consolidation := range pendingConsolidationsResponse.Data {
			pendingConsolidations[consolidation.SourceIndex] = append(pendingConsolidations[consolidation.SourceIndex], consolidation)
			pendingConsolidations[consolidation.TargetIndex] = append(pendingConsolidations[consolidation.TargetIndex], consolidation)
		}
		return nil
	})
	group.Go(func() error {
		pendingDepositsResponse, err := client.PendingDeposits(wgCtx, &api.PendingDepositsOpts{
			State:  state,
			Common: commonOpts,
		})
		if err != nil {
			if errorIs404(err) {
				return nil
			}
			return fmt.Errorf("failed to get pending deposits: %w", err)
		}
		pendingDepositsList = pendingDepositsResponse.Data
		for _, deposit := range pendingDepositsResponse.Data {
			pendingDeposits[deposit.Pubkey] = append(pendingDeposits[deposit.Pubkey], deposit)
		}
		return nil
	})
	group.Go(func() error {
		pendingPartialWithdrawalsResponse, err := client.PendingPartialWithdrawals(wgCtx, &api.PendingPartialWithdrawalsOpts{
			State:  state,
			Common: commonOpts,
		})
		if err != nil {
			if errorIs404(err) {
				return nil
			}
			return fmt.Errorf("failed to get pending partial withdrawals: %w", err)
		}
		for _, partialWithdrawal := range pendingPartialWithdrawalsResponse.Data {
			pendingPartialWithdrawals[partialWithdrawal.ValidatorIndex] = append(pendingPartialWithdrawals[partialWithdrawal.ValidatorIndex], partialWithdrawal)
		}
		return nil
	})
	if err := group.Wait(); err != nil {
		return fmt.Errorf("failed to update cache: %w", err)
	}

	root, err := genesisValidatorsRoot(beaconState)
	if err != nil {
		return fmt.Errorf("failed to get genesis validators root: %w", err)
	}
	current := c.cache.Load()
	if !shouldReplace(current, root, slot) {
		c.logger.Debug("beacon node is behind the cache, skipping", "slot", slot, "cached_slot", current.slot)
		return nil
	}
	if current != nil && current.genesisValidatorsRoot != root {
		c.logger.Warn("genesis validators root changed, replacing cache", "slot", slot, "cached_slot", current.slot)
	}

	var chain *chainInfo
	if current != nil && current.genesisValidatorsRoot == root {
		chain = current.chain
	} else {
		chain, err = c.chainInfo.fetch(ctx, root)
		if err != nil {
			return fmt.Errorf("failed to get chain info: %w", err)
		}
		if len(c.chainInfo.urls) > 1 && chain.isEphemery() {
			c.logger.Warn("multiple beacon URLs are configured on Ephemery, which can mix data from before and after a reset; use only one",
				"chain_id", chain.depositContract.ChainID)
		}
	}

	// The rest of the function is pure, so allocate the cache now.

	cache := new(cacheRecord)
	cache.slot = slot
	cache.birthday = time.Now()
	cache.genesisValidatorsRoot = root
	cache.chain = chain

	cache.validatorSummaries = make(map[common.Address]ValidatorSummaries, len(validators))
	cache.builderSummaries = make(map[common.Address]BuilderSummaries)
	cache.buildersByPubkey = make(map[phase0.BLSPubKey]*BuilderSummary)

	// Includes 0x00 validators, which are not added to the cache.
	knownPubkeys := make(map[phase0.BLSPubKey]struct{}, len(validators))

	for _, validator := range validators {
		knownPubkeys[validator.Validator.PublicKey] = struct{}{}

		if bytes.HasPrefix(validator.Validator.WithdrawalCredentials, []byte{0x00}) {
			// We can ignore 0x00 validators, since they don't have an execution address.
			continue
		}

		withdrawalAddress := common.BytesToAddress(validator.Validator.WithdrawalCredentials[12:])

		summary := ValidatorSummary{
			Validator:                 validator,
			PendingConsolidations:     pendingConsolidations[validator.Index],
			PendingDeposits:           pendingDeposits[validator.Validator.PublicKey],
			PendingPartialWithdrawals: pendingPartialWithdrawals[validator.Index],
		}

		cache.validatorSummaries[withdrawalAddress] = append(cache.validatorSummaries[withdrawalAddress], summary)
	}

	if beaconState.Version == spec.DataVersionGloas {
		gloasState := beaconState.Gloas
		// keep a temporary map from builder index to the map entries
		builderMap := make(map[gloas.BuilderIndex]*BuilderSummary)
		builders := gloasState.Builders
		builderPendingPayments := gloasState.BuilderPendingPayments
		builderPendingWithdrawals := gloasState.BuilderPendingWithdrawals

		for index, builder := range builders {
			response := &BuilderResponse{
				Index:   gloas.BuilderIndex(index),
				Status:  "pending",
				Builder: builder,
			}
			if isActiveBuilder(gloasState, builder) {
				response.Status = "active"
			}
			if builder.WithdrawableEpoch != phase0.Epoch(0xffffffffffffffff) {
				response.Status = "exited"
			}
			summary := &BuilderSummary{
				Builder: response,
			}
			builderMap[gloas.BuilderIndex(index)] = summary
			cache.buildersByPubkey[builder.PublicKey] = summary
		}
		for _, pendingPayment := range builderPendingPayments {
			if builder, ok := builderMap[pendingPayment.Withdrawal.BuilderIndex]; ok {
				builder.PendingPayments = append(builder.PendingPayments, pendingPayment)
			}
		}
		for _, pendingWithdrawal := range builderPendingWithdrawals {
			if builder, ok := builderMap[pendingWithdrawal.BuilderIndex]; ok {
				builder.PendingWithdrawals = append(builder.PendingWithdrawals, pendingWithdrawal)
			}
		}
		for _, summary := range builderMap {
			withdrawalAddress := common.BytesToAddress(summary.Builder.Builder.ExecutionAddress[:])
			cache.builderSummaries[withdrawalAddress] = append(cache.builderSummaries[withdrawalAddress], *summary)
		}
	}

	// We aren't done yet- we want to check if any pending deposits are for validators
	// that don't exist in the state yet.
	addMissingValidatorDeposits(pendingDepositsList, knownPubkeys, cache)
	c.cache.Store(cache)
	c.logger.Debug("updated cache", "duration", time.Since(start))

	return nil
}

// addMissingValidatorDeposits processes pending deposits for validators that don't exist in the state yet.
// It groups deposits by pubkey and adds them to the cache. The first deposit for each pubkey sets the
// withdrawal credentials, and subsequent deposits for the same pubkey are added to the PendingDeposits list.
// knownPubkeys holds the pubkey of every validator in the state. Deposits for those are top-ups, whose withdrawal
// credentials are ignored by the chain, so they are skipped here.
func addMissingValidatorDeposits(pendingDepositsList []*electra.PendingDeposit, knownPubkeys map[phase0.BLSPubKey]struct{}, cache *cacheRecord) {
	// First, make a map from pubkey to ValidatorSummary. The first deposit for each pubkey creates the ValidatorSummary,
	// which sets the WithdrawalCredentials.
	// Subsequent deposits for the same pubkey add to the PendingDeposits list.
	depositsMissingFromState := make(map[phase0.BLSPubKey]ValidatorSummary)
	for _, deposit := range pendingDepositsList {
		if _, known := knownPubkeys[deposit.Pubkey]; known {
			continue
		}
		summary, exists := depositsMissingFromState[deposit.Pubkey]
		if exists {
			summary.PendingDeposits = append(summary.PendingDeposits, deposit)
			depositsMissingFromState[deposit.Pubkey] = summary
		} else {
			// Create a new summary for this pubkey.
			depositsMissingFromState[deposit.Pubkey] = ValidatorSummary{
				Validator: &apiv1.Validator{
					Validator: &phase0.Validator{
						PublicKey:             deposit.Pubkey,
						WithdrawalCredentials: deposit.WithdrawalCredentials,
					},
				},
				PendingDeposits: []*electra.PendingDeposit{deposit},
			}
		}
	}
	// depositsMissingFromState now contains a map from pubkey to ValidatorSummary.
	// We need to add each of them to the cache.
	for _, summary := range depositsMissingFromState {
		withdrawalAddress := common.BytesToAddress(summary.Validator.Validator.WithdrawalCredentials[12:])
		// Ignore 0x00 withdrawal addresses.
		if bytes.HasPrefix(summary.Validator.Validator.WithdrawalCredentials, []byte{0x00}) {
			continue
		}
		cache.validatorSummaries[withdrawalAddress] = append(cache.validatorSummaries[withdrawalAddress], summary)
	}
}

// shouldRefresh reports whether a head event at the given slot should refresh the cache.
func (c *Client) shouldRefresh(slot phase0.Slot) bool {
	if c.cache.Load() == nil {
		return true
	}
	last := c.lastRefresh.Load()
	// A slot behind the last refresh means that the chain was reset, or the beacon node is lagging.
	return uint64(slot) < last || uint64(slot)-last >= c.refreshInterval
}

func (c *Client) handleHeadEvent(ctx context.Context, head *apiv1.HeadEvent) {
	c.logger.Debug("head event", "slot", head.Slot)
	if !c.shouldRefresh(head.Slot) {
		return
	}
	err := c.updateCache(ctx, head.Slot, head.State)
	if err != nil {
		c.logger.Error("failed to update cache", "error", err)
	}
}

func (c *Client) Stop() {
	c.cancel()
}

func (c *Client) Head(ctx context.Context) (HeadInfo, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(12 * time.Second)
	}
	client := c.beacon.(*multi.Service)
	resp, err := client.BeaconBlockHeader(ctx, &api.BeaconBlockHeaderOpts{
		Block:  "head",
		Common: api.CommonOpts{Timeout: time.Until(deadline)},
	})
	if err != nil {
		return HeadInfo{}, fmt.Errorf("failed to get beacon block header: %w", err)
	}
	return HeadInfo{
		Slot: resp.Data.Header.Message.Slot,
	}, nil
}

// Fork is a pass-through for the beacon node's /eth/v1/beacon/states/{state_id}/fork.
func (c *Client) Fork(ctx context.Context, stateID string) (*ForkResponse, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(12 * time.Second)
	}
	client := c.beacon.(*multi.Service)
	resp, err := client.Fork(ctx, &api.ForkOpts{
		State:  stateID,
		Common: api.CommonOpts{Timeout: time.Until(deadline)},
	})
	if err != nil {
		return nil, err
	}
	out := &ForkResponse{Data: resp.Data}
	if v, ok := resp.Metadata["execution_optimistic"].(bool); ok {
		out.ExecutionOptimistic = v
	}
	if v, ok := resp.Metadata["finalized"].(bool); ok {
		out.Finalized = v
	}
	return out, nil
}

// Simply pass-through for the regular validator query.
func (c *Client) LookupValidator(ctx context.Context, pubkey phase0.BLSPubKey) (*apiv1.Validator, error) {

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(12 * time.Second)
	}
	commonOpts := api.CommonOpts{
		Timeout: time.Until(deadline),
	}
	httpClient := c.beacon.(*multi.Service)
	validator, err := httpClient.Validators(ctx, &api.ValidatorsOpts{
		PubKeys: []phase0.BLSPubKey{pubkey},
		State:   "head",
		Common:  commonOpts,
	})
	if err != nil {
		return nil, err
	}
	if len(validator.Data) == 0 {
		return nil, nil
	}
	for _, v := range validator.Data {
		if bytes.Equal(v.Validator.PublicKey[:], pubkey[:]) {
			return v, nil
		}
	}
	return nil, fmt.Errorf("validator not found in response")
}

func (c *Client) Validators(ctx context.Context, executionAddress common.Address) (ValidatorSummaries, error) {
	cache := c.cache.Load()
	if cache == nil {
		return nil, fmt.Errorf("cache not initialized")
	}
	return cache.validatorSummaries[executionAddress], nil
}

// TODO: once attestant client supports non-state based routes, replace this
func (c *Client) LookupBuilder(ctx context.Context, pubkey phase0.BLSPubKey) (*BuilderResponse, error) {
	cache := c.cache.Load()
	if cache == nil {
		return nil, fmt.Errorf("cache not initialized")
	}
	builder, ok := cache.buildersByPubkey[pubkey]
	if !ok {
		return nil, nil
	}
	return builder.Builder, nil
}

func (c *Client) Builders(ctx context.Context, executionAddress common.Address) (BuilderSummaries, error) {
	cache := c.cache.Load()
	if cache == nil {
		return nil, fmt.Errorf("cache not initialized")
	}
	return cache.builderSummaries[executionAddress], nil
}
