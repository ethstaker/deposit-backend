package beacon

import (
	"context"
	"errors"
	"fmt"
	"time"
)

const (
	slotDuration = 12 * time.Second

	// staleGracePeriod is how long past the refresh interval the cache may go without a refresh
	// before it is considered stale. It allows for missed slots and brief beacon node restarts.
	staleGracePeriod = 5 * time.Minute
)

// Health returns an error if the cache is missing, or hasn't been refreshed recently.
func (c *Client) Health(_ context.Context) error {
	cache := c.cache.Load()
	if cache == nil {
		return errors.New("cache not initialized")
	}
	maxAge := time.Duration(c.refreshInterval)*slotDuration + staleGracePeriod
	if age := time.Since(cache.birthday); age > maxAge {
		return fmt.Errorf("cache is stale: slot %d was cached %s ago", cache.slot, age.Round(time.Second))
	}
	return nil
}
