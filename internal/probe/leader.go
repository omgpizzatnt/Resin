package probe

import (
	"bytes"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/Resinat/Resin/internal/node"
)

// EgressLeaderStats summarizes probe savings from egress-IP leader election.
type EgressLeaderStats struct {
	UniqueEgressIPs    int `json:"unique_egress_ips"`
	Leaders            int `json:"leaders"`
	SuppressedFollower int `json:"suppressed_followers"`
}

// egressLeaderSet holds the currently elected leader node hashes per egress IP.
// Nodes sharing a verified egress IP elect up to K leaders (healthy first,
// then lowest known latency, then deterministic hash order). Remaining nodes
// become standby followers and skip periodic probes until a leader fails.
type egressLeaderSet struct {
	mu      sync.RWMutex
	leaders map[node.Hash]struct{}
	stats   EgressLeaderStats
	enabled bool
}

func newEgressLeaderSet() *egressLeaderSet {
	return &egressLeaderSet{
		leaders: make(map[node.Hash]struct{}),
	}
}

type leaderCandidate struct {
	hash        node.Hash
	circuitOpen bool
	healthy     bool
	latNs       int64 // 0 when unknown (sorted after known positive latencies)
}

func (s *egressLeaderSet) recompute(limit int, entries []leaderItem, now time.Time, authorities []string) {
	if s == nil {
		return
	}
	if limit <= 0 {
		s.mu.Lock()
		s.enabled = false
		s.leaders = make(map[node.Hash]struct{})
		s.stats = EgressLeaderStats{}
		s.mu.Unlock()
		return
	}

	byIP := make(map[netip.Addr][]leaderCandidate)
	for _, it := range entries {
		if it.entry == nil {
			continue
		}
		ip := it.entry.GetEgressIP()
		if !ip.IsValid() {
			continue
		}
		ip = ip.Unmap()
		lat := bestKnownLatencyNs(it.entry, authorities, now)
		byIP[ip] = append(byIP[ip], leaderCandidate{
			hash:        it.hash,
			circuitOpen: it.entry.IsCircuitOpen(),
			healthy:     it.entry.IsHealthy(),
			latNs:       lat,
		})
	}

	nextLeaders := make(map[node.Hash]struct{}, len(byIP)*limit)
	suppressed := 0
	for _, group := range byIP {
		sort.Slice(group, func(i, j int) bool {
			a, b := group[i], group[j]
			if a.healthy != b.healthy {
				return a.healthy
			}
			if a.circuitOpen != b.circuitOpen {
				return !a.circuitOpen
			}
			// Prefer nodes with a measured positive latency, lowest first.
			aHas, bHas := a.latNs > 0, b.latNs > 0
			if aHas != bHas {
				return aHas
			}
			if aHas && a.latNs != b.latNs {
				return a.latNs < b.latNs
			}
			return bytes.Compare(a.hash[:], b.hash[:]) < 0
		})
		keep := limit
		if keep > len(group) {
			keep = len(group)
		}
		for i := 0; i < keep; i++ {
			nextLeaders[group[i].hash] = struct{}{}
		}
		if len(group) > keep {
			suppressed += len(group) - keep
		}
	}

	s.mu.Lock()
	s.enabled = true
	s.leaders = nextLeaders
	s.stats = EgressLeaderStats{
		UniqueEgressIPs:    len(byIP),
		Leaders:            len(nextLeaders),
		SuppressedFollower: suppressed,
	}
	s.mu.Unlock()
}

type leaderItem struct {
	hash  node.Hash
	entry *node.NodeEntry
}

// isSuppressed reports whether a node with a known egress IP is currently a
// standby follower (not elected as a leader). Nodes without an egress IP are
// never suppressed so their initial probe always runs.
func (s *egressLeaderSet) isSuppressed(hash node.Hash, entry *node.NodeEntry) bool {
	if s == nil || entry == nil {
		return false
	}
	ip := entry.GetEgressIP()
	if !ip.IsValid() {
		return false
	}
	s.mu.RLock()
	enabled := s.enabled
	_, isLeader := s.leaders[hash]
	s.mu.RUnlock()
	return enabled && !isLeader
}

func (s *egressLeaderSet) getStats() EgressLeaderStats {
	if s == nil {
		return EgressLeaderStats{}
	}
	s.mu.RLock()
	st := s.stats
	s.mu.RUnlock()
	return st
}

func bestKnownLatencyNs(entry *node.NodeEntry, authorities []string, now time.Time) int64 {
	if entry == nil || entry.LatencyTable == nil {
		return 0
	}
	var sum int64
	var count int64
	for _, domain := range authorities {
		if stats, ok := entry.LatencyTable.GetDomainStats(domain); ok && stats.Ewma > 0 {
			sum += int64(stats.Ewma)
			count++
		}
	}
	if count > 0 {
		return sum / count
	}
	_ = now
	return 0
}
