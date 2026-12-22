// Package blocklist maintains the frozen egress-IP blocklist.
// Blocked IPs are excluded from probing and from every platform's
// routable view; unblocking is manual only.
package blocklist

import (
	"sort"
	"sync/atomic"
	"time"

	"github.com/puzpuzpuz/xsync/v4"
)

// Entry is one blocked egress IP.
type Entry struct {
	IP          string `json:"ip"`
	Source      string `json:"source"`
	BlockedAtNs int64  `json:"blocked_at_ns"`
}

// Source labels how an IP entered the blocklist.
const (
	SourceManual      = "manual"
	SourceTimeout     = "timeout"
	SourceCircuitOpen = "circuit_open"
	SourceBadQuality  = "bad_quality"
	SourceUntested    = "untested"
)

// Store persists the blocklist. A nil Store keeps it in memory only.
type Store interface {
	LoadIPBlocklist() ([]Entry, error)
	PutIPBlocklist(entries []Entry) error
	DeleteIPBlocklist(ips []string) (int, error)
}

// Manager holds the live blocklist and fires OnChanged(ip) for every IP
// that entered or left the list.
type Manager struct {
	entries   xsync.Map[string, Entry]
	store     Store
	OnChanged atomic.Pointer[func(string)]
}

// SetOnChange installs the callback fired after Block or Unblock, called
// once per changed IP.
func (m *Manager) SetOnChange(fn func(ip string)) {
	ptr := &fn
	m.OnChanged.Store(ptr)
}

// fireOnChange runs the callback for each changed IP.
func (m *Manager) fireOnChange(changed []string) {
	if fn := m.OnChanged.Load(); fn != nil {
		for _, ip := range changed {
			(*fn)(ip)
		}
	}
}

// SetStore wires persistence. Block and Unblock then write through to the
// store; a store error is swallowed (the in-memory set stays authoritative
// and is re-synced on the next restart from Load).
func (m *Manager) SetStore(store Store) {
	m.store = store
}

// Load restores the persisted blocklist. Entries already in memory keep
// their timestamps.
func (m *Manager) Load() error {
	if m.store == nil {
		return nil
	}
	entries, err := m.store.LoadIPBlocklist()
	if err != nil {
		return err
	}
	for i := range entries {
		if _, ok := m.entries.Load(entries[i].IP); !ok {
			m.entries.Store(entries[i].IP, entries[i])
		}
	}
	return nil
}

// Contains reports whether the IP is blocked.
func (m *Manager) Contains(ip string) bool {
	_, ok := m.entries.Load(ip)
	return ok
}

// Block adds IPs to the list. Returns how many were newly blocked.
// Pre-existing entries keep their original source and timestamp.
func (m *Manager) Block(ips []string, source string) int {
	if len(ips) == 0 {
		return 0
	}
	now := time.Now().UnixNano()
	var newEntries []Entry
	var changed []string
	added := 0
	for _, ip := range ips {
		if ip == "" {
			continue
		}
		if _, loaded := m.entries.LoadOrStore(ip, Entry{IP: ip, Source: source, BlockedAtNs: now}); !loaded {
			added++
			changed = append(changed, ip)
			newEntries = append(newEntries, Entry{IP: ip, Source: source, BlockedAtNs: now})
		}
	}
	if added > 0 {
		if m.store != nil {
			_ = m.store.PutIPBlocklist(newEntries)
		}
		m.fireOnChange(changed)
	}
	return added
}

// Unblock removes IPs from the list. Returns how many were removed.
func (m *Manager) Unblock(ips []string) int {
	if len(ips) == 0 {
		return 0
	}
	removed := 0
	var changed []string
	for _, ip := range ips {
		if _, ok := m.entries.LoadAndDelete(ip); ok {
			removed++
			changed = append(changed, ip)
		}
	}
	if removed > 0 {
		if m.store != nil {
			_, _ = m.store.DeleteIPBlocklist(changed)
		}
		m.fireOnChange(changed)
	}
	return removed
}

// All returns every blocked entry, sorted by IP.
func (m *Manager) All() []Entry {
	var out []Entry
	m.entries.Range(func(ip string, entry Entry) bool {
		out = append(out, entry)
		return true
	})
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

// Len reports the number of blocked IPs.
func (m *Manager) Len() int {
	var n int
	m.entries.Range(func(string, Entry) bool {
		n++
		return true
	})
	return n
}

// NewManager creates an empty Manager.
func NewManager() *Manager {
	return &Manager{entries: *xsync.NewMap[string, Entry]()}
}
