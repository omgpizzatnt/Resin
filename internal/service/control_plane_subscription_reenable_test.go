package service

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/Resinat/Resin/internal/node"
	"github.com/Resinat/Resin/internal/state"
	"github.com/Resinat/Resin/internal/subscription"
)

// TestUpdateSubscription_ReEnableRestoresAutoDisabledNodes verifies that
// re-enabling a subscription clears the evicted marks left by the
// circuit-no-egress sweep, so its nodes re-enter the pool and platform
// views instead of inheriting the eviction state on the next refresh.
func TestUpdateSubscription_ReEnableRestoresAutoDisabledNodes(t *testing.T) {
	cp, subMgr, pool := newCleanupSubscriptionTestService()

	dir := t.TempDir()
	engine, closer, err := state.PersistenceBootstrap(
		filepath.Join(dir, "state"),
		filepath.Join(dir, "cache"),
	)
	if err != nil {
		t.Fatalf("PersistenceBootstrap: %v", err)
	}
	t.Cleanup(func() {
		_ = closer.Close()
	})
	cp.Engine = engine

	// Two subs hold the node so the pool entry survives the sweep's
	// reference removal (single-sub entries are dropped, which is a
	// different, pre-existing semantic).
	sub := subscription.NewSubscription("sub-reenable", "sub-reenable", "https://example.com/a", false, false)
	sub.SetFetchConfig("https://example.com/a", 5*60*int64(time.Second))
	subMgr.Register(sub)
	sub2 := subscription.NewSubscription("sub-reenable-2", "sub-reenable-2", "https://example.com/b", true, false)
	sub2.SetFetchConfig("https://example.com/b", 5*60*int64(time.Second))
	subMgr.Register(sub2)

	raw := []byte(`{"type":"ss","server":"9.9.9.9","port":443}`)
	hash := node.HashFromRawOptions(raw)
	pool.AddNodeFromSub(hash, raw, sub.ID)
	pool.AddNodeFromSub(hash, raw, sub2.ID)
	sub.ManagedNodes().StoreNode(hash, subscription.ManagedNode{Tags: []string{"n1"}})
	sub2.ManagedNodes().StoreNode(hash, subscription.ManagedNode{Tags: []string{"n2"}})

	// Simulate the sweep having disabled the node for this sub only.
	managed, _ := sub.ManagedNodes().LoadNode(hash)
	managed.Evicted = true
	sub.ManagedNodes().StoreNode(hash, managed)
	pool.RemoveNodeFromSub(hash, sub.ID)

	if pool.IsNodeDisabled(hash) {
		t.Fatal("precondition: node should still resolve via the enabled second sub")
	}
	if _, ok := pool.GetEntry(hash); !ok {
		t.Fatal("precondition: pool entry should still be held by the second sub")
	}

	_, err = cp.UpdateSubscription(sub.ID, json.RawMessage(`{"enabled":true}`))
	if err != nil {
		t.Fatalf("UpdateSubscription: %v", err)
	}

	restored, ok := sub.ManagedNodes().LoadNode(hash)
	if !ok {
		t.Fatal("managed node entry missing after re-enable")
	}
	if restored.Evicted {
		t.Fatal("expected the evicted mark to be cleared on re-enable")
	}
	entry, ok := pool.GetEntry(hash)
	if !ok {
		t.Fatal("pool entry should be present after re-enable")
	}
	ids := entry.SubscriptionIDs()
	if len(ids) != 2 {
		t.Fatalf("expected pool entry to hold both sub references, got %v", ids)
	}
}
