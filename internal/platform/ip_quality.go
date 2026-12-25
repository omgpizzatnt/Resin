package platform

import (
	"fmt"
	"net/netip"
	"sync/atomic"

	"github.com/Resinat/Resin/internal/model"
	"github.com/Resinat/Resin/internal/node"
	"github.com/Resinat/Resin/internal/quality"
)

// QualityLookupFunc returns the quality record of an egress IP, or nil when
// it has no record.
type QualityLookupFunc func(ip netip.Addr) *quality.Record

// defaultQualityLookup is shared by every platform built by this package.
var defaultQualityLookup atomic.Pointer[QualityLookupFunc]

// SetDefaultQualityLookup sets the lookup used by platforms built afterwards.
// Existing platforms keep the lookup they were built with; replacing a platform
// picks up the new one.
func SetDefaultQualityLookup(fn QualityLookupFunc) {
	if fn == nil {
		var nilFn QualityLookupFunc
		defaultQualityLookup.Store(&nilFn)
		return
	}
	defaultQualityLookup.Store(&fn)
}

// DefaultQualityLookup returns the lookup platforms are built with.
func DefaultQualityLookup() QualityLookupFunc {
	if fn := defaultQualityLookup.Load(); fn != nil {
		return *fn
	}
	return nil
}

// NormalizeIPQualityFilter fills omitted dimension values with ANY.
func NormalizeIPQualityFilter(f model.IPQualityFilter) model.IPQualityFilter {
	if f.IPType == "" {
		f.IPType = model.IPQualityAny
	}
	if f.Residential == "" {
		f.Residential = model.IPQualityAny
	}
	return f
}

// ValidateIPQualityFilter checks the dimension values of a platform filter.
func ValidateIPQualityFilter(f model.IPQualityFilter) error {
	if f.MaxFraudScore < 0 || f.MaxFraudScore > 100 {
		return fmt.Errorf("ip_quality_filter.max_fraud_score: must be between 0 and 100")
	}
	switch f.IPType {
	case "", model.IPQualityAny, model.IPQualityNative, model.IPQualityBroadcast:
	default:
		return fmt.Errorf("ip_quality_filter.ip_type: must be %s, %s, or %s",
			model.IPQualityAny, model.IPQualityNative, model.IPQualityBroadcast)
	}
	switch f.Residential {
	case "", model.IPQualityAny, model.IPQualityResidential, model.IPQualityDatacenter:
	default:
		return fmt.Errorf("ip_quality_filter.residential: must be %s, %s, or %s",
			model.IPQualityAny, model.IPQualityResidential, model.IPQualityDatacenter)
	}
	return nil
}

// IsIPQualityFiltered reports whether the platform gates nodes on IP quality.
func (p *Platform) IsIPQualityFiltered() bool {
	return p.IPQualityFilter.Enabled
}

// IPQualityUnknownRank orders an IP without a fraud score after every scored IP.
const IPQualityUnknownRank = 409

// IPQualityRank orders an egress IP by quality; lower is better. The fraud score
// dominates: one point outweighs being broadcast and non-residential combined.
func (p *Platform) IPQualityRank(entry *node.NodeEntry) int {
	if entry == nil {
		return IPQualityUnknownRank
	}
	ip := entry.GetEgressIP()
	if !ip.IsValid() || p.qualityLookup == nil {
		return IPQualityUnknownRank
	}
	rec := p.qualityLookup(ip)
	if rec == nil || rec.FraudScore == nil {
		return IPQualityUnknownRank
	}
	rank := *rec.FraudScore * 4
	if rec.IsBroadcast != nil && *rec.IsBroadcast {
		rank++
	}
	if rec.IsResidential != nil && !*rec.IsResidential {
		rank += 2
	}
	if (rec.IsProxy != nil && *rec.IsProxy) || (rec.IsVPN != nil && *rec.IsVPN) ||
		(rec.IsTor != nil && *rec.IsTor) || (rec.IsAbuser != nil && *rec.IsAbuser) {
		rank += 2
	}
	return rank
}

// MatchIPQualityFilter reports whether a record satisfies every restricted
// dimension. A restricted dimension the source did not report counts as
// unknown and fails the filter unless AllowUnknown is set.
func MatchIPQualityFilter(f model.IPQualityFilter, rec *quality.Record) bool {
	if f.MaxFraudScore > 0 {
		if rec == nil || rec.FraudScore == nil {
			return f.AllowUnknown
		}
		if *rec.FraudScore > f.MaxFraudScore {
			return false
		}
	}
	switch f.IPType {
	case model.IPQualityNative, model.IPQualityBroadcast:
		if rec == nil || rec.IsBroadcast == nil {
			return f.AllowUnknown
		}
		if *rec.IsBroadcast != (f.IPType == model.IPQualityBroadcast) {
			return false
		}
	}
	switch f.Residential {
	case model.IPQualityResidential, model.IPQualityDatacenter:
		if rec == nil || rec.IsResidential == nil {
			return f.AllowUnknown
		}
		if *rec.IsResidential != (f.Residential == model.IPQualityResidential) {
			return false
		}
	}
	if f.BlockProxy {
		if rec == nil || rec.IsProxy == nil {
			if !f.AllowUnknown {
				return false
			}
		} else if *rec.IsProxy {
			return false
		}
	}
	if f.BlockVPN {
		if rec == nil || rec.IsVPN == nil {
			if !f.AllowUnknown {
				return false
			}
		} else if *rec.IsVPN {
			return false
		}
	}
	if f.BlockTor {
		if rec == nil || rec.IsTor == nil {
			if !f.AllowUnknown {
				return false
			}
		} else if *rec.IsTor {
			return false
		}
	}
	if f.BlockAbuser {
		if rec == nil || rec.IsAbuser == nil {
			if !f.AllowUnknown {
				return false
			}
		} else if *rec.IsAbuser {
			return false
		}
	}
	return true
}
