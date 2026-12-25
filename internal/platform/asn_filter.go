package platform

import (
	"fmt"
	"sort"

	"github.com/Resinat/Resin/internal/node"
)

// ValidateASNExcludes validates an ASN exclusion list.
func ValidateASNExcludes(asns []uint32) error {
	for _, a := range asns {
		if a == 0 {
			return fmt.Errorf("asn_excludes: ASN must be > 0")
		}
	}
	return nil
}

// NormalizeASNExcludes deduplicates and sorts excluded ASNs.
func NormalizeASNExcludes(asns []uint32) []uint32 {
	if len(asns) == 0 {
		return []uint32{}
	}
	seen := make(map[uint32]struct{}, len(asns))
	out := make([]uint32, 0, len(asns))
	for _, a := range asns {
		if a == 0 {
			continue
		}
		if _, ok := seen[a]; ok {
			continue
		}
		seen[a] = struct{}{}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// matchASNFilter returns false when the node's known ASN/hosting metadata is
// excluded by the platform. Unknown ASNs (asn == 0) are allowed through so
// deployments without GeoLite2-ASN never collapse to an empty pool.
func (p *Platform) matchASNFilter(entry *node.NodeEntry) bool {
	if p == nil || (!p.ExcludeHosting && len(p.ASNExcludes) == 0) {
		return true
	}
	asn := entry.GetEgressASN()
	if asn == 0 {
		return true
	}
	if p.ExcludeHosting && entry.IsEgressHosting() {
		return false
	}
	for _, excluded := range p.ASNExcludes {
		if asn == excluded {
			return false
		}
	}
	return true
}
