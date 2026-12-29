package beacon

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/attestantio/go-eth2-client/multi"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/rs/zerolog"
)

// TestUpdateCache_RequestsStateByRoot checks that the state is requested by root rather than by
// slot, retried while it's missing, and that nothing else is requested until it's available.
func TestUpdateCache_RequestsStateByRoot(t *testing.T) {
	root := phase0.Root{0xab}

	var mu sync.Mutex
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/eth/v1/node/syncing":
			_, _ = fmt.Fprint(w, `{"data":{"head_slot":"4","sync_distance":"0","is_syncing":false,"is_optimistic":false,"el_offline":false}}`)
		case r.URL.Path == "/eth/v1/node/version":
			_, _ = fmt.Fprint(w, `{"data":{"version":"fake"}}`)
		case strings.Contains(r.URL.Path, "/states/"):
			mu.Lock()
			defer mu.Unlock()
			requests = append(requests, r.URL.Path)
			// Missing twice, then an error that isn't retried.
			if len(requests) <= 2 {
				w.WriteHeader(http.StatusNotFound)
			} else {
				w.WriteHeader(http.StatusInternalServerError)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	node, err := multi.New(ctx, multi.WithAddresses([]string{server.URL}), multi.WithLogLevel(zerolog.Disabled))
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	client := &Client{logger: slog.New(slog.DiscardHandler), beacon: node}

	if err := client.updateCache(ctx, 4, root); err == nil {
		t.Fatalf("Expected an error from the beacon node")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(requests) != 3 {
		t.Fatalf("Expected 3 requests, got %v", requests)
	}
	want := fmt.Sprintf("/eth/v2/debug/beacon/states/%#x", root)
	for _, path := range requests {
		if path != want {
			t.Fatalf("Expected request for %s, got %s", want, path)
		}
	}
}
