package beacon

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	eth2client "github.com/attestantio/go-eth2-client"
	"github.com/attestantio/go-eth2-client/api"
	apiv1 "github.com/attestantio/go-eth2-client/api/v1"
	eth2http "github.com/attestantio/go-eth2-client/http"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/rs/zerolog"
)

// chainInfo holds values that are fixed for the lifetime of a chain.
type chainInfo struct {
	genesis         *apiv1.Genesis
	depositContract *apiv1.DepositContract
}

// ephemeryForkVersion is Ephemery's genesis fork version. Unlike its chain ID, it is the same after every reset.
var ephemeryForkVersion = phase0.Version{0x10, 0x00, 0x10, 0x1b}

func (i *chainInfo) isEphemery() bool {
	return i.genesis.GenesisForkVersion == ephemeryForkVersion
}

// chainInfoFetcher gets chainInfo from the beacon nodes. It uses a new client each time, because
// clients cache these values for up to five minutes, which outlives a testnet reset.
type chainInfoFetcher struct {
	urls     []string
	headers  map[string]string
	logLevel zerolog.Level
}

// fetch returns the info from the first beacon node that is on the chain with the given genesis
// validators root. Around a reset, some nodes may still be on the old chain.
func (f *chainInfoFetcher) fetch(ctx context.Context, root phase0.Root) (*chainInfo, error) {
	var errs []error
	for i, url := range f.urls {
		info, err := f.fetchFrom(ctx, url)
		if err != nil {
			errs = append(errs, fmt.Errorf("beacon node %d: %w", i, err))
			continue
		}
		if info.genesis.GenesisValidatorsRoot != root {
			errs = append(errs, fmt.Errorf("beacon node %d is on another chain, with genesis validators root %#x", i, info.genesis.GenesisValidatorsRoot))
			continue
		}
		return info, nil
	}
	return nil, fmt.Errorf("no beacon node provided chain info for genesis validators root %#x: %w", root, errors.Join(errs...))
}

func (f *chainInfoFetcher) fetchFrom(ctx context.Context, url string) (*chainInfo, error) {
	// The client's background goroutines run until its context is cancelled.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	client, err := eth2http.New(ctx,
		eth2http.WithAddress(url),
		eth2http.WithLogLevel(f.logLevel),
		eth2http.WithExtraHeaders(f.headers),
		// Share connections rather than leaving idle ones behind with each client.
		eth2http.WithHTTPClient(http.DefaultClient),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create client: %w", err)
	}
	genesis, err := client.(eth2client.GenesisProvider).Genesis(ctx, &api.GenesisOpts{})
	if err != nil {
		return nil, fmt.Errorf("failed to get genesis: %w", err)
	}
	depositContract, err := client.(eth2client.DepositContractProvider).DepositContract(ctx, &api.DepositContractOpts{})
	if err != nil {
		return nil, fmt.Errorf("failed to get deposit contract: %w", err)
	}
	if genesis.Data == nil || depositContract.Data == nil {
		return nil, errors.New("empty response")
	}
	return &chainInfo{genesis: genesis.Data, depositContract: depositContract.Data}, nil
}

// Genesis returns the genesis of the chain that the cache describes.
func (c *Client) Genesis(_ context.Context) (*apiv1.Genesis, error) {
	cache := c.cache.Load()
	if cache == nil {
		return nil, errors.New("cache not initialized")
	}
	return cache.chain.genesis, nil
}

// DepositContract returns the deposit contract of the chain that the cache describes.
func (c *Client) DepositContract(_ context.Context) (*apiv1.DepositContract, error) {
	cache := c.cache.Load()
	if cache == nil {
		return nil, errors.New("cache not initialized")
	}
	return cache.chain.depositContract, nil
}
