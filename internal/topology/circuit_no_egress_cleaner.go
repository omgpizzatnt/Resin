package topology

import (
	"log"
	"sync"
	"time"

	"github.com/Resinat/Resin/internal/node"
	"github.com/Resinat/Resin/internal/scanloop"
	"github.com/Resinat/Resin/internal/subscription"
)

// CircuitNoEgressCleaner periodically disables nodes that have stayed
// circuit-open for at least the configured delay without ever obtaining a
// known egress IP. Such nodes cannot be reached by the probes that would
// prove their quality, so keeping them active only wastes probe budget.
//
// The sweep covers every subscription and marks the affected nodes evicted,
// which excludes them from all platform views. Nodes that recover (a healthy
// probe result clears the circuit) re-enter the pool on the next
// subscription refresh, when their non-evicted status is restored.
type CircuitNoEgressCleaner struct {
	subManager *SubscriptionManager
	pool       *GlobalNodePool
	// disableAfterNs is read on every sweep so the runtime config value can
	// be hot-patched. <= 0 disables the cleaner (sweep no-ops).
	disableAfterNs func() int64
	onNodeEvicted  func(subID string, hash node.Hash)

	stopCh chan struct{}
	wg     sync.WaitGroup
}

// NewCircuitNoEgressCleaner creates a cleaner whose sweep delay comes from
// the given closure, so runtime config changes apply on the next sweep.
func NewCircuitNoEgressCleaner(
	subManager *SubscriptionManager,
	pool *GlobalNodePool,
	disableAfterNs func() int64,
) *CircuitNoEgressCleaner {
	return &CircuitNoEgressCleaner{
		subManager:     subManager,
		pool:           pool,
		disableAfterNs: disableAfterNs,
		stopCh:         make(chan struct{}),
	}
}

// SetOnNodeEvicted sets the callback invoked for each newly-evicted node.
func (c *CircuitNoEgressCleaner) SetOnNodeEvicted(fn func(subID string, hash node.Hash)) {
	c.onNodeEvicted = fn
}

// Start launches the background sweep goroutine.
func (c *CircuitNoEgressCleaner) Start() {
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		scanloop.Run(c.stopCh, scanloop.DefaultMinInterval, scanloop.DefaultJitterRange, c.sweep)
	}()
}

// Stop signals the cleaner to stop and waits for it to finish.
func (c *CircuitNoEgressCleaner) Stop() {
	close(c.stopCh)
	c.wg.Wait()
}

func (c *CircuitNoEgressCleaner) sweep() {
	delayNs := c.disableAfterNs()
	if delayNs <= 0 {
		return
	}
	now := time.Now().UnixNano()
	pred := func(entry *node.NodeEntry) bool {
		return shouldEvictCircuitNoEgress(entry, now, c.disableAfterNs())
	}

	anyEvicted := false
	c.subManager.Range(func(id string, sub *subscription.Subscription) bool {
		evicted := c.sweepOneSubscription(id, sub, pred)
		if evicted > 0 {
			anyEvicted = true
			log.Printf("[circuit-no-egress] disabled %d nodes on sub %s", evicted, id)
		}
		return true
	})
	if anyEvicted {
		log.Printf("[circuit-no-egress] sweep complete")
	}
}

func (c *CircuitNoEgressCleaner) sweepOneSubscription(
	id string,
	sub *subscription.Subscription,
	pred func(*node.NodeEntry) bool,
) int {
	var evictedHashes []node.Hash
	sub.WithOpLock(func() {
		_, evictedHashes = CleanupSubscriptionNodesWithConfirmNoLock(
			sub,
			c.pool,
			pred,
			nil,
		)
	})
	if c.onNodeEvicted != nil {
		for _, h := range evictedHashes {
			c.onNodeEvicted(id, h)
		}
	}
	return len(evictedHashes)
}

// shouldEvictCircuitNoEgress reports whether the node should be disabled:
// circuit-open for at least delayNs and without a known egress IP.
func shouldEvictCircuitNoEgress(entry *node.NodeEntry, now int64, delayNs int64) bool {
	if entry == nil || delayNs <= 0 {
		return false
	}
	circuitSince := entry.CircuitOpenSince.Load()
	if circuitSince <= 0 || now-circuitSince <= delayNs {
		return false
	}
	ip := entry.GetEgressIP()
	return !ip.IsValid()
}
