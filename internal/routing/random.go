package routing

import (
	"errors"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/Resinat/Resin/internal/node"
	"github.com/Resinat/Resin/internal/platform"
)

var ErrNoAvailableNodes = errors.New("no available nodes")

// nodeSet converts an exclude list into a lookup set; nil list yields nil set.
func nodeSet(list []node.Hash) map[node.Hash]struct{} {
	if len(list) == 0 {
		return nil
	}
	set := make(map[node.Hash]struct{}, len(list))
	for _, h := range list {
		set[h] = struct{}{}
	}
	return set
}

// containsNode reports whether h is in the given exclude list.
func containsNode(list []node.Hash, h node.Hash) bool {
	for _, x := range list {
		if x == h {
			return true
		}
	}
	return false
}

var randomRouteRNGPool = sync.Pool{
	New: func() any {
		return rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))
	},
}

// randomRoute selects a routable node using P2C with latency/load scoring.
// It intentionally trusts Platform.View as the routable source of truth and
// does not do extra pool scans/availability validation on the hot path.
// Post-pick race handling (node removed right after selection) is handled by
// the caller in RouteRequest.
func randomRoute(
	plat *platform.Platform,
	stats *IPLoadStats,
	pool PoolAccessor,
	targetDomain string,
	authorities []string,
	p2cWindow time.Duration,
	exclude []node.Hash,
) (node.Hash, error) {
	view := plat.View()
	size := view.Size()
	if size == 0 {
		return node.Zero, ErrNoAvailableNodes
	}

	rng := randomRouteRNGPool.Get().(*rand.Rand)
	defer randomRouteRNGPool.Put(rng)

	if plat.AllocationPolicy.ByIP() {
		return routeByUniqueEgressIP(plat, stats, pool, targetDomain, authorities, p2cWindow, exclude, rng)
	}

	var pick func() (node.Hash, bool)
	if len(exclude) == 0 {
		pick = func() (node.Hash, bool) {
			return view.RandomPick(rng)
		}
	} else {
		// With exclusions, sample from the deterministic survivor list so a
		// live node is never missed by random sampling. This path only runs
		// on a connect-failure retry, so a full view scan is acceptable.
		excluded := nodeSet(exclude)
		candidates := make([]node.Hash, 0, size)
		view.Range(func(h node.Hash) bool {
			if _, hit := excluded[h]; !hit {
				candidates = append(candidates, h)
			}
			return true
		})
		if len(candidates) == 0 {
			return node.Zero, ErrNoAvailableNodes
		}
		pick = func() (node.Hash, bool) {
			return candidates[rng.IntN(len(candidates))], true
		}
	}

	// Pick 1st candidate.
	h1, ok1 := pick()
	if !ok1 {
		return node.Zero, ErrNoAvailableNodes
	}

	// If view has one node, use it directly.
	if size == 1 {
		return h1, nil
	}

	var h2 node.Hash
	if plat.IPQualityFilter.Enabled {
		// A platform filtering on IP quality draws a few candidates and keeps the
		// two with the best quality, so higher-quality IPs are used first; the
		// allocation policy only decides between equals.
		h1, h2 = pickBestQualityPair(pick, plat, pool)
		if h2 == h1 {
			return h1, nil
		}
	} else {
		// Pick 2nd candidate; best-effort to make distinct.
		var ok2 bool
		h2, ok2 = pick()
		if !ok2 {
			return h1, nil
		}
		if h2 == h1 {
			for i := 0; i < 3; i++ {
				candidate, ok := pick()
				if !ok {
					break
				}
				if candidate != h1 {
					h2 = candidate
					break
				}
			}
			if h2 == h1 {
				return h1, nil
			}
		}
	}

	// Quality decides between candidates of different rank. The pair drawing
	// above only widens the candidate pool; the allocation policy still
	// compares candidates of equal quality.
	if plat.IPQualityFilter.Enabled {
		e1, _ := pool.GetEntry(h1)
		e2, _ := pool.GetEntry(h2)
		if r1, r2 := plat.IPQualityRank(e1), plat.IPQualityRank(e2); r1 != r2 {
			if r1 < r2 {
				return h1, nil
			}
			return h2, nil
		}
	}

	// Determine effective latency for comparison.
	lat1, lat2 := compareLatencies(h1, h2, pool, targetDomain, authorities, p2cWindow)

	// Calculate scores.
	s1 := calculateScore(h1, lat1, plat, stats, pool)
	s2 := calculateScore(h2, lat2, plat, stats, pool)

	// Lower score is better.
	selected := h2 // favor h2 on tie
	if s1 < s2 {
		selected = h1
	}
	return selected, nil
}

// compareLatencies determines the latency values for h1 and h2.
// Implements the 3-level comparison logic:
// 1. Target domain present in both and recent.
// 2. Common authority domains present in both and recent.
// 3. Fallback to 0 (empty) for both.
func compareLatencies(
	h1, h2 node.Hash,
	pool PoolAccessor,
	target string,
	authorities []string,
	window time.Duration,
) (time.Duration, time.Duration) {
	e1, ok1 := pool.GetEntry(h1)
	e2, ok2 := pool.GetEntry(h2)
	if !ok1 || !ok2 || e1.LatencyTable == nil || e2.LatencyTable == nil {
		return 0, 0
	}

	now := time.Now()

	// 1. Target domain check.
	// target can be empty if extracted domain is invalid/empty, handle gracefully.
	lat1, ok1 := lookupRecentDomainLatency(e1, target, now, window)
	lat2, ok2 := lookupRecentDomainLatency(e2, target, now, window)
	if ok1 && ok2 {
		return lat1, lat2
	}

	// 2. Authority intersection check.
	lat1, lat2, ok := averageComparableAuthorityLatencies(e1, e2, authorities, now, window)
	if ok {
		return lat1, lat2
	}

	// 3. Fallback.
	return 0, 0
}

func isRecent(t time.Time, now time.Time, window time.Duration) bool {
	return now.Sub(t) <= window
}

// calculateScore computes the score for a node based on platform allocation policy.
// Lower is better.
func calculateScore(
	h node.Hash,
	latency time.Duration,
	plat *platform.Platform,
	stats *IPLoadStats,
	pool PoolAccessor,
) float64 {
	entry, _ := pool.GetEntry(h)
	// If entry is nil (race), treat as high load/latency?
	// But we hold ref via pool, only deletion removes it.
	// Assuming existence since we just picked it from view.

	// Lease count from stats.
	var leaseCount int64
	if entry != nil {
		ip := entry.GetEgressIP()
		if ip.IsValid() {
			leaseCount = stats.Get(ip)
		}
	}

	// If latency is 0 (empty/incompatible), score = LeaseCount strictly.
	if latency <= 0 {
		return float64(leaseCount)
	}

	// Policy-based scoring.
	switch plat.AllocationPolicy {
	case platform.AllocationPolicyPreferLowLatency:
		return float64(latency)
	case platform.AllocationPolicyPreferIdleIP:
		return float64(leaseCount)
	case platform.AllocationPolicyBalanced:
		fallthrough
	default:
		// (LeaseCount + 1) * Latency
		return float64(leaseCount+1) * float64(latency)
	}
}

// qualitySampleSize is how many candidates a quality-filtered platform draws.
// With half the pool worse, eight draws miss every better IP under 0.4% of the time.
const qualitySampleSize = 8

// pickBestQualityPair returns the two distinct candidates with the lowest
// quality rank out of up to qualitySampleSize draws.
func pickBestQualityPair(pick func() (node.Hash, bool), plat *platform.Platform, pool PoolAccessor) (node.Hash, node.Hash) {
	var h1, h2 node.Hash
	var r1, r2 int
	for i := 0; i < qualitySampleSize; i++ {
		h, ok := pick()
		if !ok {
			break
		}
		entry, _ := pool.GetEntry(h)
		r := plat.IPQualityRank(entry)
		switch {
		case h1 == node.Zero || r < r1:
			h2, r2 = h1, r1
			h1, r1 = h, r
		case h != h1 && (h2 == node.Zero || r < r2):
			h2, r2 = h, r
		}
	}
	return h1, h2
}
