package platform

import (
	"fmt"
	"slices"
	"sort"
	"sync"

	"github.com/Resinat/Resin/internal/node"
)

// ValidateDisableOnStatusCodes validates HTTP status codes that trigger
// platform-scoped auto-disable (must be valid HTTP status codes 100..599).
func ValidateDisableOnStatusCodes(codes []int) error {
	for _, c := range codes {
		if c < 100 || c > 599 {
			return fmt.Errorf("disable_on_status_codes: invalid HTTP status code %d (expected 100-599)", c)
		}
	}
	return nil
}

// NormalizeDisableOnStatusCodes deduplicates and sorts status codes.
func NormalizeDisableOnStatusCodes(codes []int) []int {
	if len(codes) == 0 {
		return []int{}
	}
	seen := make(map[int]struct{}, len(codes))
	out := make([]int, 0, len(codes))
	for _, c := range codes {
		if _, ok := seen[c]; ok {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	sort.Ints(out)
	return out
}

// DisabledNodeRecord records why and when a node was auto-disabled on one platform.
type DisabledNodeRecord struct {
	NodeHash     string `json:"node_hash"`
	StatusCode   int    `json:"status_code"`
	DisabledAtNs int64  `json:"disabled_at_ns"`
}

type disabledNodeSet struct {
	mu      sync.RWMutex
	entries map[node.Hash]DisabledNodeRecord
}

func newDisabledNodeSet() *disabledNodeSet {
	return &disabledNodeSet{entries: make(map[node.Hash]DisabledNodeRecord)}
}

func (s *disabledNodeSet) has(h node.Hash) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	_, ok := s.entries[h]
	s.mu.RUnlock()
	return ok
}

func (s *disabledNodeSet) add(h node.Hash, statusCode int, atNs int64) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.entries[h]; exists {
		return false
	}
	s.entries[h] = DisabledNodeRecord{
		NodeHash:     h.Hex(),
		StatusCode:   statusCode,
		DisabledAtNs: atNs,
	}
	return true
}

func (s *disabledNodeSet) remove(h node.Hash) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.entries[h]; !exists {
		return false
	}
	delete(s.entries, h)
	return true
}

func (s *disabledNodeSet) list() []DisabledNodeRecord {
	if s == nil {
		return []DisabledNodeRecord{}
	}
	s.mu.RLock()
	out := make([]DisabledNodeRecord, 0, len(s.entries))
	for _, rec := range s.entries {
		out = append(out, rec)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].DisabledAtNs != out[j].DisabledAtNs {
			return out[i].DisabledAtNs > out[j].DisabledAtNs
		}
		return out[i].NodeHash < out[j].NodeHash
	})
	return out
}

// ShouldDisableOnStatus reports whether the upstream HTTP status code should
// automatically disable the serving node on this platform.
func (p *Platform) ShouldDisableOnStatus(statusCode int) bool {
	if p == nil || len(p.DisableOnStatusCodes) == 0 || statusCode < 100 || statusCode > 599 {
		return false
	}
	return slices.Contains(p.DisableOnStatusCodes, statusCode)
}

// IsNodeDisabled reports whether h is disabled on this platform.
func (p *Platform) IsNodeDisabled(h node.Hash) bool {
	return p != nil && p.disabledNodes.has(h)
}

// DisableNode records a platform-scoped disable for h and removes it from the
// platform's routable view. Returns true if h was newly disabled.
func (p *Platform) DisableNode(h node.Hash, statusCode int, atNs int64) bool {
	if p == nil || !p.disabledNodes.add(h, statusCode, atNs) {
		return false
	}
	p.viewMu.Lock()
	p.view.Remove(h)
	p.viewMu.Unlock()
	return true
}

// EnableDisabledNode removes h from this platform's auto-disabled set.
// Callers should trigger NotifyDirty(h, ...) to restore it into the view if eligible.
func (p *Platform) EnableDisabledNode(h node.Hash) bool {
	return p != nil && p.disabledNodes.remove(h)
}

// ListDisabledNodes returns a snapshot of platform-scoped auto-disabled nodes.
func (p *Platform) ListDisabledNodes() []DisabledNodeRecord {
	if p == nil {
		return []DisabledNodeRecord{}
	}
	return p.disabledNodes.list()
}
