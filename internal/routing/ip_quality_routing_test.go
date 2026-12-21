package routing_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/Resinat/Resin/internal/model"
	"github.com/Resinat/Resin/internal/platform"
	"github.com/Resinat/Resin/internal/quality"
	"github.com/Resinat/Resin/internal/topology"
)

var letters = []string{"a", "b", "c"}

// replaceWithQualityPlatform swaps the pool's platform for one that filters on
// IP quality. The platform must be built after the default lookup is set.
func replaceWithQualityPlatform(t *testing.T, pool *topology.GlobalNodePool, filter model.IPQualityFilter) {
	t.Helper()
	plat := platform.NewPlatform(platID, platName, nil, nil)
	plat.IPQualityFilter = filter
	if err := pool.ReplacePlatform(plat); err != nil {
		t.Fatalf("replace platform: %v", err)
	}
}

func TestRandomRoute_QualityGateSkipsWorseIPs(t *testing.T) {
	pool, subMgr := setupPool(t)
	records := map[netip.Addr]*quality.Record{}
	score := func(ip string, v int) netip.Addr {
		addr := netip.MustParseAddr(ip)
		records[addr] = &quality.Record{FraudScore: &v}
		return addr
	}

	prev := platform.DefaultQualityLookup()
	platform.SetDefaultQualityLookup(func(ip netip.Addr) *quality.Record { return records[ip.Unmap()] })
	t.Cleanup(func() { platform.SetDefaultQualityLookup(prev) })

	for i, ip := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"} {
		score(ip, 5)
		makeRoutableNode(t, pool, subMgr, `{"gate":"good`+letters[i]+`"}`, ip, "cloudflare.com", 50*time.Millisecond)
	}
	for i, ip := range []string{"10.0.1.1", "10.0.1.2", "10.0.1.3"} {
		score(ip, 80)
		makeRoutableNode(t, pool, subMgr, `{"gate":"bad`+letters[i]+`"}`, ip, "cloudflare.com", 50*time.Millisecond)
	}

	replaceWithQualityPlatform(t, pool, model.IPQualityFilter{Enabled: true, MaxFraudScore: 30})
	plat, _ := pool.GetPlatform(platID)
	if plat.View().Size() != 3 {
		t.Fatalf("worse IPs must be skipped: want 3 routable, got %d", plat.View().Size())
	}

	router := makeRouter(pool, nil)
	for i := 0; i < 200; i++ {
		res, err := router.RouteRequest(platName, "", "example.com")
		if err != nil {
			t.Fatalf("route %d: %v", i, err)
		}
		entry, _ := pool.GetEntry(res.NodeHash)
		if got := records[entry.GetEgressIP()].FraudScore; *got != 5 {
			t.Fatalf("route %d landed on a skipped IP with score %d", i, *got)
		}
	}
}

func TestRandomRoute_QualityHighToLowWithoutGate(t *testing.T) {
	pool, subMgr := setupPool(t)
	records := map[netip.Addr]*quality.Record{}
	prev := platform.DefaultQualityLookup()
	platform.SetDefaultQualityLookup(func(ip netip.Addr) *quality.Record { return records[ip.Unmap()] })
	t.Cleanup(func() { platform.SetDefaultQualityLookup(prev) })

	for i, ip := range []string{"10.0.2.1", "10.0.2.2", "10.0.2.3"} {
		v := 5
		records[netip.MustParseAddr(ip)] = &quality.Record{FraudScore: &v}
		makeRoutableNode(t, pool, subMgr, `{"rank":"high`+letters[i]+`"}`, ip, "cloudflare.com", 50*time.Millisecond)
	}
	for i, ip := range []string{"10.0.3.1", "10.0.3.2", "10.0.3.3"} {
		v := 60
		records[netip.MustParseAddr(ip)] = &quality.Record{FraudScore: &v}
		makeRoutableNode(t, pool, subMgr, `{"rank":"low`+letters[i]+`"}`, ip, "cloudflare.com", 50*time.Millisecond)
	}

	// No score limit: every IP passes the gate, but better ones are used first.
	replaceWithQualityPlatform(t, pool, model.IPQualityFilter{Enabled: true})
	plat, _ := pool.GetPlatform(platID)
	if plat.View().Size() != 6 {
		t.Fatalf("without a limit all 6 nodes stay routable, got %d", plat.View().Size())
	}

	router := makeRouter(pool, nil)
	low := 0
	const rounds = 600
	for i := 0; i < rounds; i++ {
		res, err := router.RouteRequest(platName, "", "example.com")
		if err != nil {
			t.Fatalf("route %d: %v", i, err)
		}
		entry, _ := pool.GetEntry(res.NodeHash)
		if *records[entry.GetEgressIP()].FraudScore == 60 {
			low++
		}
	}
	// Eight draws miss all three better IPs with probability (1/2)^8 per round.
	if low > rounds/25 {
		t.Fatalf("lower-quality IPs were chosen %d of %d times; quality is not preferred", low, rounds)
	}
}
