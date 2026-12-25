package routing_test

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/Resinat/Resin/internal/platform"
)

func TestRouteByUniqueEgressIP_EliminatesDisguiseNodeBias(t *testing.T) {
	pool, subMgr := setupPool(t)

	// 100 disguised nodes sharing 10.0.0.1 vs 1 node on 10.0.0.2.
	for i := 0; i < 100; i++ {
		makeRoutableNode(t, pool, subMgr, fmt.Sprintf(`{"sni":"fake-%d.example"}`, i), "10.0.0.1", "cloudflare.com", 50*time.Millisecond)
	}
	hB := makeRoutableNode(t, pool, subMgr, `{"sni":"real-b.example"}`, "10.0.0.2", "cloudflare.com", 60*time.Millisecond)

	setPolicy := func(policy platform.AllocationPolicy) {
		plat := platform.NewPlatform(platID, platName, nil, nil)
		plat.AllocationPolicy = policy
		if err := pool.ReplacePlatform(plat); err != nil {
			t.Fatalf("replace platform: %v", err)
		}
	}

	router := makeRouter(pool, nil)

	// RANDOM_IP: 10.0.0.2 must get ~50% (not ~1%).
	setPolicy(platform.AllocationPolicyRandomIP)
	hitsB := 0
	const trials = 400
	for i := 0; i < trials; i++ {
		res, err := router.RouteRequest(platName, "", "example.com")
		if err != nil {
			t.Fatalf("RANDOM_IP route %d: %v", i, err)
		}
		if res.NodeHash == hB {
			hitsB++
		}
	}
	if hitsB < 140 || hitsB > 260 {
		t.Fatalf("RANDOM_IP hitsB = %d/%d, expected ~200 (fair 1/2 split despite 100 disguised nodes)", hitsB, trials)
	}

	// ROUND_ROBIN_IP: alternates strictly between the two distinct IPs.
	setPolicy(platform.AllocationPolicyRoundRobinIP)
	r1, err := router.RouteRequest(platName, "", "example.com")
	if err != nil {
		t.Fatalf("ROUND_ROBIN_IP #1: %v", err)
	}
	r2, err := router.RouteRequest(platName, "", "example.com")
	if err != nil {
		t.Fatalf("ROUND_ROBIN_IP #2: %v", err)
	}
	if r1.EgressIP == r2.EgressIP {
		t.Fatalf("ROUND_ROBIN_IP returned same IP twice: %v", r1.EgressIP)
	}

	// PREFER_UNUSED_IP: two distinct accounts get two distinct egress IPs.
	setPolicy(platform.AllocationPolicyPreferUnusedIP)
	a1, err := router.RouteRequest(platName, "acct-1", "example.com")
	if err != nil {
		t.Fatalf("PREFER_UNUSED_IP acct-1: %v", err)
	}
	a2, err := router.RouteRequest(platName, "acct-2", "example.com")
	if err != nil {
		t.Fatalf("PREFER_UNUSED_IP acct-2: %v", err)
	}
	if a1.EgressIP == a2.EgressIP || a1.EgressIP != netip.MustParseAddr("10.0.0.1") && a1.EgressIP != netip.MustParseAddr("10.0.0.2") {
		t.Fatalf("PREFER_UNUSED_IP failed to spread accounts across distinct IPs: a1=%v a2=%v", a1.EgressIP, a2.EgressIP)
	}
}
