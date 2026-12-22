package service

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/Resinat/Resin/internal/blocklist"
	"github.com/Resinat/Resin/internal/node"
	"github.com/Resinat/Resin/internal/quality"
)

// BlockIPCriteria selects pool IPs to freeze in one bulk operation.
// Every dimension is independent; an IP matching any selected dimension is
// blocked. A zero-value request blocks nothing.
type BlockIPCriteria struct {
	// Timeouts blocks nodes with no outbound / no latency data ever recorded.
	Timeouts bool
	// CircuitOpen blocks egress IPs of nodes whose failure circuit is open.
	CircuitOpen bool
	// BadQuality blocks egress IPs whose last known fraud score is at
	// least MinFraudScore.
	BadQuality    bool
	MinFraudScore int
	// Untested blocks egress IPs that never produced a quality record.
	Untested bool
	// ManualIPs are blocked unconditionally.
	ManualIPs []string
}

// BlockIPResult reports what a bulk block operation did.
type BlockIPResult struct {
	Blocked    int `json:"blocked"`
	NewBlocked int `json:"new_blocked"`
	// Matched is the number of distinct IPs this request's criteria
	// selected, counting ones already in the blocklist.
	Matched int               `json:"matched"`
	Leases  int               `json:"leases_released"`
	Entries []blocklist.Entry `json:"entries"`
}

// ListIPBlocklist returns every frozen egress IP.
func (s *ControlPlaneService) ListIPBlocklist() []blocklist.Entry {
	if s == nil || s.Blocklist == nil {
		return nil
	}
	return s.Blocklist.All()
}

// IPBlocklistFilters narrows the blocklist listing by live dimensions.
// Every set field must match; quality-based dimensions fall back to the
// IP's last quality record, node-based ones to the pool nodes owning the IP.
type IPBlocklistFilters struct {
	SubscriptionID string // must be owned by a node of this subscription
	Region         string // country code, case-insensitive
	FraudScoreMin  *int   // 0-100; the IP's fraud score must be >= min
	FraudScoreMax  *int   // 0-100; the IP's fraud score must be <= max
	Status         string // healthy|circuit_open|pending_test|error|disabled
	IPType         string // NATIVE|BROADCAST
	Residential    string // RESIDENTIAL|DATACENTER
}

// IPBlocklistItem is a blocked IP enriched with the live dimensions the
// filtered listing filters on.
type IPBlocklistItem struct {
	IP            string   `json:"ip"`
	Source        string   `json:"source"`
	BlockedAtNs   int64    `json:"blocked_at_ns"`
	Region        string   `json:"region,omitempty"`
	FraudScore    *int     `json:"fraud_score,omitempty"`
	IsBroadcast   *bool    `json:"is_broadcast,omitempty"`
	IsResidential *bool    `json:"is_residential,omitempty"`
	Statuses      []string `json:"statuses"`
	Subscriptions []string `json:"subscriptions,omitempty"`
}

func normalizeIPBlocklistFilters(f *IPBlocklistFilters) error {
	if f.FraudScoreMin != nil && (*f.FraudScoreMin < 0 || *f.FraudScoreMin > 100) {
		return invalidArg("fraud_score_min must be between 0 and 100")
	}
	if f.FraudScoreMax != nil && (*f.FraudScoreMax < 0 || *f.FraudScoreMax > 100) {
		return invalidArg("fraud_score_max must be between 0 and 100")
	}
	if f.FraudScoreMin != nil && f.FraudScoreMax != nil && *f.FraudScoreMin > *f.FraudScoreMax {
		return invalidArg("fraud_score_min must be <= fraud_score_max")
	}
	switch f.Status {
	case "", "healthy", "circuit_open", "pending_test", "error", "disabled":
	default:
		return invalidArg("status must be healthy, circuit_open, pending_test, error or disabled")
	}
	switch f.IPType {
	case "", "NATIVE", "BROADCAST":
	default:
		return invalidArg("ip_type must be NATIVE or BROADCAST")
	}
	switch f.Residential {
	case "", "RESIDENTIAL", "DATACENTER":
	default:
		return invalidArg("residential must be RESIDENTIAL or DATACENTER")
	}
	return nil
}

// nodeDisplayStatus mirrors the WebUI node status: disabled > error >
// circuit_open / pending_test > healthy.
func (s *ControlPlaneService) nodeDisplayStatus(entry *node.NodeEntry, subLookup node.SubLookupFunc) string {
	if !entry.HasEnabledSubscription(subLookup) {
		return "disabled"
	}
	if !entry.HasOutbound() {
		return "error"
	}
	if entry.IsCircuitOpen() {
		if entry.FailureCount.Load() > 0 {
			return "circuit_open"
		}
		return "pending_test"
	}
	return "healthy"
}

// ListIPBlocklistFiltered lists frozen egress IPs matching every set filter
// dimension. The listing is enriched with the live dimensions themselves so
// callers can display and select them.
func (s *ControlPlaneService) ListIPBlocklistFiltered(filters IPBlocklistFilters) ([]IPBlocklistItem, error) {
	if s == nil || s.Blocklist == nil {
		return nil, invalidArg("ip blocklist is not available")
	}
	if err := normalizeIPBlocklistFilters(&filters); err != nil {
		return nil, err
	}

	type ipLive struct {
		region   string
		statuses map[string]struct{}
		subs     map[string]string // id -> display name
	}
	live := map[string]*ipLive{}
	if s.Pool != nil {
		subLookup := s.Pool.MakeSubLookup()
		s.Pool.Range(func(_ node.Hash, entry *node.NodeEntry) bool {
			ip := entry.GetEgressIP()
			if !ip.IsValid() {
				return true
			}
			key := ip.Unmap().String()
			info := live[key]
			if info == nil {
				info = &ipLive{statuses: map[string]struct{}{}, subs: map[string]string{}}
				live[key] = info
			}
			if region := entry.GetRegion(nil); region != "" {
				info.region = region
			}
			info.statuses[s.nodeDisplayStatus(entry, subLookup)] = struct{}{}
			for _, subID := range entry.SubscriptionIDs() {
				if sub := s.SubMgr.Lookup(subID); sub != nil {
					info.subs[subID] = sub.Name()
				}
			}
			return true
		})
	}
	var qualityLookup func(netip.Addr) *quality.Record
	if s.Quality != nil {
		qualityLookup = s.Quality.Lookup
	}

	out := []IPBlocklistItem{}
	for _, e := range s.Blocklist.All() {
		addr, _ := netip.ParseAddr(e.IP)
		var q *quality.Record
		if addr.IsValid() && qualityLookup != nil {
			q = qualityLookup(addr)
		}

		// Country: prefer a pool node's cached region, fall back to a live
		// GeoIP lookup so orphaned IPs still carry one.
		info := live[e.IP]
		region := ""
		if info != nil {
			region = info.region
		}
		if region == "" && s.GeoIP != nil && addr.IsValid() {
			region = s.GeoIP.Lookup(addr)
		}

		statuses := []string{}
		var subNames []string
		if info != nil {
			for status := range info.statuses {
				statuses = append(statuses, status)
			}
			sort.Strings(statuses)
			for _, name := range info.subs {
				subNames = append(subNames, name)
			}
			sort.Strings(subNames)
		}

		match := true
		if filters.SubscriptionID != "" {
			match = info != nil
			if match {
				_, match = info.subs[filters.SubscriptionID]
			}
		}
		if match && filters.Region != "" {
			match = region != "" && strings.EqualFold(region, filters.Region)
		}
		if match && (filters.FraudScoreMin != nil || filters.FraudScoreMax != nil) {
			match = q != nil && q.FraudScore != nil
			if match {
				if filters.FraudScoreMin != nil && *q.FraudScore < *filters.FraudScoreMin {
					match = false
				}
				if match && filters.FraudScoreMax != nil && *q.FraudScore > *filters.FraudScoreMax {
					match = false
				}
			}
		}
		if match && filters.Status != "" {
			match = false
			for _, status := range statuses {
				if status == filters.Status {
					match = true
					break
				}
			}
		}
		if match && filters.IPType != "" {
			match = q != nil && q.IsBroadcast != nil && *q.IsBroadcast == (filters.IPType == "BROADCAST")
		}
		if match && filters.Residential != "" {
			match = q != nil && q.IsResidential != nil && *q.IsResidential == (filters.Residential == "RESIDENTIAL")
		}
		if !match {
			continue
		}

		item := IPBlocklistItem{
			IP:            e.IP,
			Source:        e.Source,
			BlockedAtNs:   e.BlockedAtNs,
			Region:        region,
			Statuses:      statuses,
			Subscriptions: subNames,
		}
		// A blocked IP may have no quality record (never tested, or its
		// record was evicted): the quality dimensions stay empty then.
		if q != nil {
			item.FraudScore = q.FraudScore
			item.IsBroadcast = q.IsBroadcast
			item.IsResidential = q.IsResidential
		}
		out = append(out, item)
	}
	return out, nil
}

// BlockIPs freezes the IPs matching any selected dimension. Frozen IPs stop
// receiving egress/latency probes and quality lookups, drop out of every
// platform's routable view, and their sticky leases are released immediately.
func (s *ControlPlaneService) BlockIPs(criteria BlockIPCriteria) (*BlockIPResult, error) {
	if s == nil || s.Blocklist == nil {
		return nil, invalidArg("ip blocklist is not available")
	}
	if criteria.BadQuality && (criteria.MinFraudScore < 0 || criteria.MinFraudScore > 100) {
		return nil, invalidArg("min_fraud_score must be between 0 and 100")
	}

	// ip -> source; manual always wins, a scan source never downgrades.
	sourceByIP := map[string]string{}

	add := func(ip string, source string) {
		if prev, known := sourceByIP[ip]; known && prev != blocklist.SourceManual && source != blocklist.SourceManual {
			return
		}
		sourceByIP[ip] = source
	}

	for _, raw := range criteria.ManualIPs {
		ip := strings.TrimSpace(raw)
		if ip == "" {
			continue
		}
		if _, err := netip.ParseAddr(ip); err != nil {
			return nil, invalidArg(fmt.Sprintf("invalid IP address %q", raw))
		}
		add(ip, blocklist.SourceManual)
	}

	if criteria.Timeouts || criteria.CircuitOpen || criteria.BadQuality || criteria.Untested {
		var qualityLookup func(netip.Addr) *quality.Record
		if s.Quality != nil {
			qualityLookup = s.Quality.Lookup
		}
		s.Pool.Range(func(_ node.Hash, entry *node.NodeEntry) bool {
			ip := entry.GetEgressIP()
			if !ip.IsValid() {
				return true
			}
			ip = ip.Unmap()
			if _, known := sourceByIP[ip.String()]; known {
				return true // already picked; keep the existing source
			}
			var source string
			switch {
			case criteria.CircuitOpen && entry.IsCircuitOpen():
				source = blocklist.SourceCircuitOpen
			case criteria.Timeouts && !entry.HasLatency():
				source = blocklist.SourceTimeout
			}
			if source == "" && criteria.BadQuality && qualityLookup != nil {
				rec := qualityLookup(ip)
				if rec != nil && rec.FraudScore != nil && *rec.FraudScore >= criteria.MinFraudScore {
					source = blocklist.SourceBadQuality
				}
			}
			if source == "" && criteria.Untested && qualityLookup != nil {
				rec := qualityLookup(ip)
				if rec == nil || !rec.HasData() {
					source = blocklist.SourceUntested
				}
			}
			if source != "" {
				add(ip.String(), source)
			}
			return true
		})
	}

	bySource := make(map[string][]string)
	for ip, source := range sourceByIP {
		bySource[source] = append(bySource[source], ip)
	}
	newBlocked := 0
	for source, ips := range bySource {
		newBlocked += s.Blocklist.Block(ips, source)
	}

	released := s.releaseBlocklistLeases(sourceByIP)

	return &BlockIPResult{
		Blocked:    s.Blocklist.Len(),
		NewBlocked: newBlocked,
		Matched:    len(sourceByIP),
		Leases:     released,
		Entries:    s.Blocklist.All(),
	}, nil
}

// AddBlocklistIPs manually freezes egress IPs.
func (s *ControlPlaneService) AddBlocklistIPs(ips []string) (*BlockIPResult, error) {
	res, err := s.BlockIPs(BlockIPCriteria{ManualIPs: ips})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// UnblockIPs manually unfreezes egress IPs. Unblocked IPs re-enter probing
// and platform views on the next node re-evaluation.
func (s *ControlPlaneService) UnblockIPs(ips []string) (int, error) {
	if s == nil || s.Blocklist == nil {
		return 0, invalidArg("ip blocklist is not available")
	}
	if len(ips) == 0 {
		return 0, invalidArg("ips is required")
	}
	removed := s.Blocklist.Unblock(ips)
	if removed == 0 {
		return 0, notFound("none of the given IPs are blocked")
	}
	return removed, nil
}

// releaseBlocklistLeases drops sticky leases that pin a just-frozen egress
// IP so new requests immediately route to unfrozen IPs.
func (s *ControlPlaneService) releaseBlocklistLeases(sourceByIP map[string]string) int {
	if s.Router == nil || len(sourceByIP) == 0 {
		return 0
	}
	var netIPs []netip.Addr
	for ip := range sourceByIP {
		if a, err := netip.ParseAddr(ip); err == nil {
			netIPs = append(netIPs, a)
		}
	}
	return s.Router.ReleaseLeasesForEgressIPs(netIPs...)
}
