package blocklist

import (
	"sync"
	"testing"
)

// fakeStore records writes and serves them back on Load, so the manager's
// write-through and reload paths can be asserted without a real database.
type fakeStore struct {
	mu      sync.Mutex
	entries []Entry
	put     []Entry
	deleted []string
}

func (s *fakeStore) LoadIPBlocklist() ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Entry, len(s.entries))
	copy(out, s.entries)
	return out, nil
}

func (s *fakeStore) PutIPBlocklist(entries []Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.put = append(s.put, entries...)
	s.entries = append(s.entries, entries...)
	return nil
}

func (s *fakeStore) DeleteIPBlocklist(ips []string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	keep := s.entries[:0]
	for _, e := range s.entries {
		drop := false
		for _, ip := range ips {
			if e.IP == ip {
				drop = true
				break
			}
		}
		if drop {
			n++
			continue
		}
		keep = append(keep, e)
	}
	s.entries = keep
	s.deleted = append(s.deleted, ips...)
	return n, nil
}

func TestBlock_Unblock_ChangeEvents(t *testing.T) {
	m := NewManager()
	var events []string
	var mu sync.Mutex
	m.SetOnChange(func(ip string) {
		mu.Lock()
		events = append(events, ip)
		mu.Unlock()
	})

	if got := m.Block([]string{"1.2.3.4", "5.6.7.8"}, SourceManual); got != 2 {
		t.Fatalf("Block new = %d, want 2", got)
	}
	if got := m.Block([]string{"1.2.3.4"}, SourceTimeout); got != 0 {
		t.Fatalf("Block duplicate = %d, want 0 (kept, no re-add)", got)
	}
	if !m.Contains("1.2.3.4") || !m.Contains("5.6.7.8") {
		t.Fatal("Contains after Block failed")
	}
	if m.Contains("9.9.9.9") {
		t.Fatal("unknown IP reported blocked")
	}

	// Duplicates must not overwrite the manual source.
	entries := m.All()
	if len(entries) != 2 {
		t.Fatalf("All = %d entries, want 2", len(entries))
	}
	if entries[0].Source != SourceManual {
		t.Fatalf("first entry source = %q, want manual", entries[0].Source)
	}

	if got := m.Unblock([]string{"5.6.7.8"}); got != 1 {
		t.Fatalf("Unblock = %d, want 1", got)
	}
	if got := m.Unblock([]string{"5.5.5.5"}); got != 0 {
		t.Fatalf("Unblock unknown = %d, want 0", got)
	}
	if m.Contains("5.6.7.8") {
		t.Fatal("5.6.7.8 still blocked after Unblock")
	}

	mu.Lock()
	defer mu.Unlock()
	want := []string{"1.2.3.4", "5.6.7.8", "5.6.7.8"}
	if len(events) != len(want) {
		t.Fatalf("events = %v, want %v", events, want)
	}
	for i := range want {
		if events[i] != want[i] {
			t.Fatalf("events = %v, want %v", events, want)
		}
	}
}

func TestLoad_RestoresPersistedEntries(t *testing.T) {
	store := &fakeStore{entries: []Entry{{IP: "8.8.8.8", Source: SourceBadQuality, BlockedAtNs: 1}}}
	m := NewManager()
	m.SetStore(store)
	if err := m.Load(); err != nil {
		t.Fatal(err)
	}
	if !m.Contains("8.8.8.8") {
		t.Fatal("Load did not restore the persisted entry")
	}
	entries := m.All()
	if len(entries) != 1 || entries[0].Source != SourceBadQuality {
		t.Fatalf("All after Load = %+v", entries)
	}

	// Reload must not clobber a newer in-memory entry.
	if got := m.Block([]string{"8.8.8.8"}, SourceManual); got != 0 {
		t.Fatalf("Block existing = %d, want 0", got)
	}
	if err := m.Load(); err != nil {
		t.Fatal(err)
	}
	// The persisted entry keeps its original source; a re-block of an IP
	// already in memory does not overwrite it.
	if got := m.All()[0].Source; got != SourceBadQuality {
		t.Fatalf("source after re-load = %q, want bad_quality (kept)", got)
	}

	// Write-through lands in the store.
	if got := m.Block([]string{"1.1.1.1"}, SourceUntested); got != 1 {
		t.Fatalf("Block = %d, want 1", got)
	}
	if len(store.put) != 1 || store.put[0].IP != "1.1.1.1" {
		t.Fatalf("store put = %+v", store.put)
	}
	if got := m.Unblock([]string{"1.1.1.1"}); got != 1 {
		t.Fatalf("Unblock = %d, want 1", got)
	}
	if len(store.deleted) != 1 || store.deleted[0] != "1.1.1.1" {
		t.Fatalf("store deleted = %+v", store.deleted)
	}
}

// Source labels keep their coupling to the scan criteria.
var _ = SourceManual
