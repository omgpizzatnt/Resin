package routing

import (
	"math/rand/v2"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Resinat/Resin/internal/node"
	"github.com/Resinat/Resin/internal/platform"
)

// rrCursors tracks per-platform round-robin indices for ROUND_ROBIN_IP.
var (
	rrCursorsMu sync.Mutex
	rrCursors   = make(map[string]*atomic.Uint64)
)

func nextRRCursor(platformID string) uint64 {
	rrCursorsMu.Lock()
	c, ok := rrCursors[platformID]
	if !ok {
		c = &atomic.Uint64{}
		rrCursors[platformID] = c
	}
	rrCursorsMu.Unlock()
	return c.Add(1) - 1
}

// routeByUniqueEgressIP groups routable nodes by normalized egress IP so
// duplicate disguised nodes sharing an exit IP never get extra selection
// weight. After selecting an IP bucket according to plat.AllocationPolicy, it
// picks the healthiest / lowest-latency node within that bucket.
func routeByUniqueEgressIP(
	plat *platform.Platform,
	stats *IPLoadStats,
	pool PoolAccessor,
	targetDomain string,
	authorities []string,
	p2cWindow time.Duration,
	exclude []node.Hash,
	rng *rand.Rand,
) (node.Hash, error) {
	view := plat.View()
	excluded := nodeSet(exclude)

	type bucket struct {
		ip        netip.Addr
		members   []node.Hash
		bestRank  int
		loadCount int64
	}
	bucketsByIP := make(map[netip.Addr]*bucket)
	view.Range(func(h node.Hash) bool {
		if excluded != nil {
			if _, hit := excluded[h]; hit {
				return true
			}
		}
		entry, ok := pool.GetEntry(h)
		if !ok || entry == nil || !entry.IsHealthy() {
			return true
		}
		ip := entry.GetEgressIP()
		if !ip.IsValid() {
			return true
		}
		ip = ip.Unmap()
		b, exists := bucketsByIP[ip]
		if !exists {
			var load int64
			if stats != nil {
				load = stats.Get(ip)
			}
			rank := platform.IPQualityUnknownRank
			if plat.IPQualityFilter.Enabled {
				rank = plat.IPQualityRank(entry)
			}
			b = &bucket{ip: ip, bestRank: rank, loadCount: load}
			bucketsByIP[ip] = b
		}
		b.members = append(b.members, h)
		return true
	})

	if len(bucketsByIP) == 0 {
		return node.Zero, ErrNoAvailableNodes
	}

	buckets := make([]*bucket, 0, len(bucketsByIP))
	for _, b := range bucketsByIP {
		buckets = append(buckets, b)
	}

	var chosen *bucket
	switch plat.AllocationPolicy {
	case platform.AllocationPolicyRoundRobinIP:
		sort.Slice(buckets, func(i, j int) bool {
			return buckets[i].ip.Compare(buckets[j].ip) < 0
		})
		idx := nextRRCursor(plat.ID) % uint64(len(buckets))
		chosen = buckets[idx]

	case platform.AllocationPolicyPreferUnusedIP, platform.AllocationPolicyLeastConnections:
		// Find minimum load; tie-break by quality rank (when quality filter is
		// enabled) and then uniformly at random among tied buckets.
		bestLoad := buckets[0].loadCount
		bestRank := buckets[0].bestRank
		tied := buckets[:0]
		for _, b := range buckets {
			if b.loadCount < bestLoad || (b.loadCount == bestLoad && plat.IPQualityFilter.Enabled && b.bestRank < bestRank) {
				bestLoad = b.loadCount
				bestRank = b.bestRank
				tied = tied[:0]
				tied = append(tied, b)
			} else if b.loadCount == bestLoad && (!plat.IPQualityFilter.Enabled || b.bestRank == bestRank) {
				tied = append(tied, b)
			}
		}
		chosen = tied[rng.IntN(len(tied))]

	case platform.AllocationPolicyRandomIP:
		fallthrough
	default:
		// Uniform 1/U selection over distinct egress IPs.
		chosen = buckets[rng.IntN(len(buckets))]
	}

	// Pick the best path inside the selected egress IP bucket.
	if len(chosen.members) == 1 {
		return chosen.members[0], nil
	}
	h1 := chosen.members[rng.IntN(len(chosen.members))]
	h2 := chosen.members[rng.IntN(len(chosen.members))]
	if h2 == h1 {
		for _, m := range chosen.members {
			if m != h1 {
				h2 = m
				break
			}
		}
	}
	lat1, lat2 := compareLatencies(h1, h2, pool, targetDomain, authorities, p2cWindow)
	if lat1 > 0 && lat2 > 0 {
		if lat1 <= lat2 {
			return h1, nil
		}
		return h2, nil
	}
	if lat1 > 0 {
		return h1, nil
	}
	return h2, nil
}
