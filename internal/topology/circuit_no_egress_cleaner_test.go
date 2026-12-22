package topology

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"net/netip"

	"github.com/Resinat/Resin/internal/node"
	"github.com/Resinat/Resin/internal/subscription"
)

func circuitNoEgressTestPool() *GlobalNodePool {
	return NewGlobalNodePool(PoolConfig{
		MaxLatencyTableEntries: 16,
		MaxConsecutiveFailures: func() int { return 2 },
	})
}

func registerCircuitNoEgressNode(t *testing.T, subMgr *SubscriptionManager, pool *GlobalNodePool, subID, typeName string) *node.NodeEntry {
	t.Helper()
	sub := subscription.NewSubscription(subID, subID, "http://example.com", true, false) // persistent sub
	subMgr.Register(sub)

	hash := node.HashFromRawOptions([]byte(`{"type":"` + typeName + `"}`))
	pool.AddNodeFromSub(hash, []byte(`{"type":"` + typeName + `"}`), sub.ID)
	sub.ManagedNodes().StoreNode(hash, subscription.ManagedNode{Tags: []string{"tag1"}})

	entry, ok := pool.GetEntry(hash)
	if !ok {
		t.Fatalf("entry for %s not found", typeName)
	}
	return entry
}

func makeCleaner(subMgr *SubscriptionManager, pool *GlobalNodePool, delay time.Duration) *CircuitNoEgressCleaner {
	ns := int64(delay)
	return NewCircuitNoEgressCleaner(subMgr, pool, func() int64 { return ns })
}

// A node circuit-open longer than the delay, without an egress IP, is evicted.
func TestCircuitNoEgressCleaner_Evicted(t *testing.T) {
	subMgr := NewSubscriptionManager()
	pool := circuitNoEgressTestPool()
	entry := registerCircuitNoEgressNode(t, subMgr, pool, "sub-a", "node-a")
	entry.CircuitOpenSince.Store(time.Now().Add(-1 * time.Hour).UnixNano())

	cleaner := makeCleaner(subMgr, pool, 30*time.Minute)
	cleaner.sweep()

	sub, _ := subMgr.Get("sub-a")
	managed, still := sub.ManagedNodes().LoadNode(entry.Hash)
	if !still {
		t.Fatal("evicted node should remain in managed nodes")
	}
	if !managed.Evicted {
		t.Fatal("expected node to be marked evicted")
	}
}

// A circuit-open node that already knows its egress IP is kept.
func TestCircuitNoEgressCleaner_WithEgressKept(t *testing.T) {
	subMgr := NewSubscriptionManager()
	pool := circuitNoEgressTestPool()
	entry := registerCircuitNoEgressNode(t, subMgr, pool, "sub-b", "node-b")
	entry.CircuitOpenSince.Store(time.Now().Add(-1 * time.Hour).UnixNano())

	ip, _ := netip.ParseAddr("1.2.3.4")
	pool.UpdateNodeEgressIP(entry.Hash, &ip, nil)

	cleaner := makeCleaner(subMgr, pool, 30*time.Minute)
	cleaner.sweep()

	sub, _ := subMgr.Get("sub-b")
	managed, _ := sub.ManagedNodes().LoadNode(entry.Hash)
	if managed.Evicted {
		t.Fatal("circuit-open node with egress IP must not be evicted")
	}
}

// A node open for less than the delay is kept.
func TestCircuitNoEgressCleaner_UnderDelayKept(t *testing.T) {
	subMgr := NewSubscriptionManager()
	pool := circuitNoEgressTestPool()
	entry := registerCircuitNoEgressNode(t, subMgr, pool, "sub-c", "node-c")
	entry.CircuitOpenSince.Store(time.Now().Add(-10 * time.Minute).UnixNano())

	cleaner := makeCleaner(subMgr, pool, 30*time.Minute)
	cleaner.sweep()

	sub, _ := subMgr.Get("sub-c")
	managed, _ := sub.ManagedNodes().LoadNode(entry.Hash)
	if managed.Evicted {
		t.Fatal("node open under the delay must not be evicted")
	}
}

// A non-circuit (healthy) node is kept.
func TestCircuitNoEgressCleaner_HealthyKept(t *testing.T) {
	subMgr := NewSubscriptionManager()
	pool := circuitNoEgressTestPool()
	entry := registerCircuitNoEgressNode(t, subMgr, pool, "sub-d", "node-d")
	entry.CircuitOpenSince.Store(0)

	cleaner := makeCleaner(subMgr, pool, 30*time.Minute)
	cleaner.sweep()

	sub, _ := subMgr.Get("sub-d")
	managed, _ := sub.ManagedNodes().LoadNode(entry.Hash)
	if managed.Evicted {
		t.Fatal("healthy node must not be evicted")
	}
}

// delay <= 0 disables the sweep entirely.
func TestCircuitNoEgressCleaner_ZeroDelayNoOp(t *testing.T) {
	subMgr := NewSubscriptionManager()
	pool := circuitNoEgressTestPool()
	entry := registerCircuitNoEgressNode(t, subMgr, pool, "sub-e", "node-e")
	entry.CircuitOpenSince.Store(time.Now().Add(-1 * time.Hour).UnixNano())

	cleaner := makeCleaner(subMgr, pool, 0)
	cleaner.sweep()

	sub, _ := subMgr.Get("sub-e")
	managed, _ := sub.ManagedNodes().LoadNode(entry.Hash)
	if managed.Evicted {
		t.Fatal("sweep must be a no-op when the delay is zero")
	}
}

// The delay closure is re-read on every sweep: shrinking from off to on
// enables the cleaner without a restart.
func TestCircuitNoEgressCleaner_DynamicDelayPulled(t *testing.T) {
	subMgr := NewSubscriptionManager()
	pool := circuitNoEgressTestPool()
	entry := registerCircuitNoEgressNode(t, subMgr, pool, "sub-f", "node-f")
	entry.CircuitOpenSince.Store(time.Now().Add(-2 * time.Hour).UnixNano())

	var delayNs atomic.Int64
	cleaner := NewCircuitNoEgressCleaner(subMgr, pool, func() int64 { return delayNs.Load() })

	delayNs.Store(0)
	cleaner.sweep()
	if m, _ := subMgr.Lookup("sub-f").ManagedNodes().LoadNode(entry.Hash); m.Evicted {
		t.Fatal("node evicted while delay was off")
	}

	delayNs.Store(int64(1 * time.Hour))
	cleaner.sweep()
	m, _ := subMgr.Lookup("sub-f").ManagedNodes().LoadNode(entry.Hash)
	if !m.Evicted {
		t.Fatal("node should be evicted once the delay turns on")
	}
}

// A node that recovers in the TOCTOU window between the candidate pass and
// the confirmation pass is not evicted (two-pass confirm semantics).
func TestCircuitNoEgressCleaner_CONFIRM_TwoPass(t *testing.T) {
	subMgr := NewSubscriptionManager()
	pool := circuitNoEgressTestPool()
	entry := registerCircuitNoEgressNode(t, subMgr, pool, "sub-g", "node-g")

	sub, _ := subMgr.Get("sub-g")
	calls := 0
	n, hashes := CleanupSubscriptionNodesWithConfirmNoLock(sub, pool, func(e *node.NodeEntry) bool {
		calls++
		// Stable on the candidate pass, recovered on the confirm pass.
		return calls <= 1 && e == entry
	}, nil)
	if calls < 2 {
		t.Fatalf("expected two passes, got %d calls", calls)
	}
	if n != 0 || len(hashes) != 0 {
		t.Fatalf("expected no eviction after recovery, got n=%d hashes=%v", n, hashes)
	}
	if m, _ := sub.ManagedNodes().LoadNode(entry.Hash); m.Evicted {
		t.Fatal("recovered node must not be evicted")
	}
}

// onNodeEvicted fires for each newly-evicted node.
func TestCircuitNoEgressCleaner_OnNodeEvicted(t *testing.T) {
	subMgr := NewSubscriptionManager()
	pool := circuitNoEgressTestPool()
	entry := registerCircuitNoEgressNode(t, subMgr, pool, "sub-h", "node-h")
	entry.CircuitOpenSince.Store(time.Now().Add(-1 * time.Hour).UnixNano())

	var mu sync.Mutex
	calls := 0
	cleaner := makeCleaner(subMgr, pool, 30*time.Minute)
	cleaner.SetOnNodeEvicted(func(subID string, hash node.Hash) {
		mu.Lock()
		calls++
		mu.Unlock()
	})
	cleaner.sweep()

	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("expected 1 onNodeEvicted call, got %d", calls)
	}
}
