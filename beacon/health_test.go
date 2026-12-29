package beacon

import (
	"log/slog"
	"net/http/httptest"
	"testing"
	"time"

	apiv1 "github.com/attestantio/go-eth2-client/api/v1"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/rs/zerolog"
)

func TestHealth(t *testing.T) {
	const maxAge = 4*slotDuration + staleGracePeriod

	tests := []struct {
		name    string
		cache   *cacheRecord
		healthy bool
	}{
		{"no cache", nil, false},
		{"fresh", &cacheRecord{birthday: time.Now()}, true},
		{"just within the limit", &cacheRecord{birthday: time.Now().Add(-maxAge + time.Minute)}, true},
		{"stale", &cacheRecord{birthday: time.Now().Add(-maxAge - time.Second)}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &Client{refreshInterval: 4}
			client.cache.Store(tt.cache)
			if err := client.Health(t.Context()); (err == nil) != tt.healthy {
				t.Fatalf("Expected healthy %v, got error %v", tt.healthy, err)
			}
		})
	}
}

func TestShouldRefresh(t *testing.T) {
	cached := &cacheRecord{slot: 100}

	tests := []struct {
		name     string
		cache    *cacheRecord
		interval uint64
		slot     phase0.Slot
		want     bool
	}{
		{"no cache", nil, 4, 101, true},
		{"before the interval", cached, 4, 103, false},
		{"at the interval", cached, 4, 104, true},
		{"slot at the interval was missed", cached, 4, 105, true},
		{"behind the last refresh", cached, 4, 3, true},
		{"no interval", cached, 0, 101, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &Client{refreshInterval: tt.interval}
			client.cache.Store(tt.cache)
			client.lastRefresh.Store(100)
			if got := client.shouldRefresh(tt.slot); got != tt.want {
				t.Fatalf("Expected %v, got %v", tt.want, got)
			}
		})
	}
}

func TestNewClient_BeaconNodeDown(t *testing.T) {
	server := httptest.NewServer(nil)
	server.Close()

	client, err := NewClient(t.Context(), slog.New(slog.DiscardHandler), zerolog.Disabled, []string{server.URL}, "", 4)
	if err != nil {
		t.Fatalf("Expected to start without a beacon node, got %v", err)
	}
	defer client.Stop()
	if err := client.Health(t.Context()); err == nil {
		t.Fatalf("Expected to be unhealthy without a beacon node")
	}
}

func TestIsEphemery(t *testing.T) {
	tests := []struct {
		name    string
		version phase0.Version
		want    bool
	}{
		{"mainnet", phase0.Version{}, false},
		{"hoodi", phase0.Version{0x10, 0x00, 0x09, 0x10}, false},
		{"ephemery", phase0.Version{0x10, 0x00, 0x10, 0x1b}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			chain := &chainInfo{genesis: &apiv1.Genesis{GenesisForkVersion: tt.version}}
			if got := chain.isEphemery(); got != tt.want {
				t.Fatalf("Expected %v, got %v", tt.want, got)
			}
		})
	}
}
