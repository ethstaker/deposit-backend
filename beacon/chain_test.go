package beacon

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/rs/zerolog"
)

type fakeChain struct {
	root    phase0.Root
	chainID uint64
}

// newFakeNode serves the endpoints needed to fetch chain info, for whichever chain is stored.
func newFakeNode(t *testing.T, chain *atomic.Pointer[fakeChain]) string {
	t.Helper()
	mux := http.NewServeMux()
	handle := func(path string, body func() string) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, body())
		})
	}
	handle("/eth/v1/node/syncing", func() string {
		return `{"data":{"head_slot":"4","sync_distance":"0","is_syncing":false,"is_optimistic":false,"el_offline":false}}`
	})
	handle("/eth/v1/node/version", func() string { return `{"data":{"version":"fake"}}` })
	handle("/eth/v1/beacon/genesis", func() string {
		return fmt.Sprintf(`{"data":{"genesis_time":"1797534600","genesis_validators_root":"%#x","genesis_fork_version":"0x1000101b"}}`, chain.Load().root)
	})
	handle("/eth/v1/config/deposit_contract", func() string {
		return fmt.Sprintf(`{"data":{"chain_id":"%d","address":"0x00000000219ab540356cbb839cbe05303d7705fa"}}`, chain.Load().chainID)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server.URL
}

func TestChainInfoFetcher(t *testing.T) {
	oldChain := &fakeChain{root: phase0.Root{0x01}, chainID: 39438167}
	newChain := &fakeChain{root: phase0.Root{0x02}, chainID: 39438168}

	var first, second atomic.Pointer[fakeChain]
	first.Store(oldChain)
	second.Store(oldChain)
	fetcher := &chainInfoFetcher{
		urls:     []string{newFakeNode(t, &first), newFakeNode(t, &second)},
		logLevel: zerolog.Disabled,
	}

	expect := func(want *fakeChain) {
		t.Helper()
		info, err := fetcher.fetch(t.Context(), want.root)
		if err != nil {
			t.Fatalf("Failed to fetch chain info: %v", err)
		}
		if info.genesis.GenesisValidatorsRoot != want.root {
			t.Fatalf("Expected root %#x, got %#x", want.root, info.genesis.GenesisValidatorsRoot)
		}
		if info.depositContract.ChainID != want.chainID {
			t.Fatalf("Expected chain ID %d, got %d", want.chainID, info.depositContract.ChainID)
		}
	}

	expect(oldChain)

	if _, err := fetcher.fetch(t.Context(), newChain.root); err == nil {
		t.Fatalf("Expected an error when no node is on the chain")
	}

	// Only the second node has reset, so the first must be skipped.
	second.Store(newChain)
	expect(newChain)

	// The first node's earlier responses must not be cached.
	first.Store(newChain)
	fetcher.urls = fetcher.urls[:1]
	expect(newChain)
}
