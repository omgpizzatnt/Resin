package quality

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Resinat/Resin/internal/node"
)

func TestParseResponse(t *testing.T) {
	now := int64(1700000000000000000)
	ip := netip.MustParseAddr("1.2.3.4")

	rec, err := ParseResponse([]byte(`{"ip":"9.9.9.9","fraudScore":12,"isBroadcast":false,"isResidential":true}`), ip, now)
	if err != nil {
		t.Fatalf("full response: %v", err)
	}
	if rec.FraudScore == nil || *rec.FraudScore != 12 || rec.IsBroadcast == nil || *rec.IsBroadcast || rec.IsResidential == nil || !*rec.IsResidential {
		t.Fatalf("fields not parsed: %+v", rec)
	}
	if rec.Status != StatusSuccess && rec.HasData() != true {
		t.Fatalf("status: %+v", rec)
	}

	rec, err = ParseResponse([]byte(`{"ip":"9.9.9.9","fraudScore":7}`), ip, now)
	if err != nil || rec.IsBroadcast != nil || rec.IsResidential != nil {
		t.Fatalf("partial response: rec=%+v err=%v", rec, err)
	}

	if _, err := ParseResponse([]byte(`{}`), ip, now); err == nil {
		t.Fatal("empty object must fail")
	}
	if _, err := ParseResponse([]byte(`not json`), ip, now); err == nil {
		t.Fatal("non-JSON must fail")
	}
	if _, err := ParseResponse([]byte(`{"fraudScore":101}`), ip, now); err == nil {
		t.Fatal("out-of-range score must fail")
	}
}

func TestManagerDueAndApply(t *testing.T) {
	m := NewManager(Config{
		Enabled: func() bool { return true },
		URL:     func() string { return "https://api.example.com" },
	})
	now := time.Unix(0, 1700000000000000000)
	m.now = func() time.Time { return now }

	ip := netip.MustParseAddr("1.2.3.4")
	if !m.Due(ip) {
		t.Fatal("unknown IP is due")
	}

	score := 10
	broadcast, residential := false, true
	m.apply(ip, &Record{IP: ip.String(), FraudScore: &score, IsBroadcast: &broadcast, IsResidential: &residential, CheckedAtNs: now.UnixNano()}, nil)
	if m.Due(ip) {
		t.Fatal("fresh record must not be due")
	}

	// Advance past the TTL.
	m.now = func() time.Time { return now.Add(8 * 24 * time.Hour) }
	if !m.Due(ip) {
		t.Fatal("expired record must be due")
	}

	// A failed lookup keeps the data and records the attempt.
	failNow := now.Add(9 * 24 * time.Hour)
	m.now = func() time.Time { return failNow }
	m.apply(ip, nil, errors.New("boom"))
	rec := m.Lookup(ip)
	if !rec.HasData() || rec.Status != StatusSuccess {
		t.Fatalf("failed lookup must keep previous data: %+v", rec)
	}
	m.now = func() time.Time { return failNow.Add(5 * time.Minute) }
	if m.Due(ip) {
		t.Fatal("recent failed attempt must back off, not retry immediately")
	}
	m.now = func() time.Time { return failNow.Add(2 * time.Hour) }
	if !m.Due(ip) {
		t.Fatal("failed attempt must retry after the backoff")
	}
}

func TestManagerStoreRoundTrip(t *testing.T) {
	store := &memStore{}
	m := NewManager(Config{
		Enabled: func() bool { return true },
		URL:     func() string { return "https://api.example.com" },
		Store:   store,
	})
	ip := netip.MustParseAddr("1.2.3.4")
	score := 25
	m.apply(ip, &Record{IP: ip.String(), FraudScore: &score, CheckedAtNs: 1, AttemptedAtNs: 1}, nil)
	m.flush()
	if len(store.saved) != 1 {
		t.Fatalf("flush must persist one record, got %d", len(store.saved))
	}

	other := NewManager(Config{Store: store})
	if err := other.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	rec := other.Lookup(ip)
	if rec == nil || rec.FraudScore == nil || *rec.FraudScore != 25 {
		t.Fatalf("record lost across managers: %+v", rec)
	}
}

func TestManagerLookupViaFetch(t *testing.T) {
	called := 0
	var gotURL string
	m := NewManager(Config{
		Enabled: func() bool { return true },
		URL:     func() string { return "https://ippure.example.com/v1/info" },
		Fetch: func(hash node.Hash, url string) ([]byte, error) {
			called++
			gotURL = url
			return []byte(`{"ip":"1.2.3.4","fraudScore":3,"isBroadcast":false,"isResidential":true}`), nil
		},
	})
	ip := netip.MustParseAddr("1.2.3.4")
	m.lookup(qualityItem{ip: ip, hash: node.HashFromRawOptions([]byte(`{}`))})
	if called != 1 || gotURL != "https://ippure.example.com/v1/info" {
		t.Fatalf("fetch called=%d url=%q", called, gotURL)
	}
	rec := m.Lookup(ip)
	if rec == nil || rec.FraudScore == nil || *rec.FraudScore != 3 {
		t.Fatalf("record not stored: %+v", rec)
	}

	m.lookup(qualityItem{ip: netip.MustParseAddr("4.5.6.7"), hash: node.HashFromRawOptions([]byte(`{}`))})
	if rec := m.Lookup(netip.MustParseAddr("4.5.6.7")); rec == nil || rec.HasData() || rec.Status != StatusFailed {
		t.Fatalf("failed lookup record: %+v", rec)
	}
}

type memStore struct {
	saved []Record
}

func (s *memStore) LoadIPQuality() ([]Record, error) { return s.saved, nil }
func (s *memStore) PutIPQuality(records []Record) error {
	s.saved = append([]Record(nil), records...)
	return nil
}

// Regression: a failed first lookup must not panic when the OnChanged hook is
// wired (sameData receives a nil previous record).
func TestManagerFailedLookupWithOnChanged(t *testing.T) {
	changed := 0
	m := NewManager(Config{
		Enabled:   func() bool { return true },
		URL:       func() string { return "https://ippure.example.com/v1/info" },
		OnChanged: func(netip.Addr) { changed++ },
		Fetch: func(node.Hash, string) ([]byte, error) {
			return nil, errors.New("boom")
		},
	})
	ip := netip.MustParseAddr("9.9.9.9")
	m.lookup(qualityItem{ip: ip, hash: node.HashFromRawOptions([]byte(`{}`))})
	m.lookup(qualityItem{ip: ip, hash: node.HashFromRawOptions([]byte(`{}`))})
	if rec := m.Lookup(ip); rec == nil || rec.HasData() || rec.Status != StatusFailed {
		t.Fatalf("failed lookup record: %+v", rec)
	}
	if changed != 0 {
		t.Fatalf("data-only change hook must not fire without data: %d", changed)
	}
}

func TestFailureCategory(t *testing.T) {
	cases := map[string]string{
		`Get "https://x/v1/info": context deadline exceeded`:                               "timeout",
		`tls: failed to verify certificate: x509: certificate signed by unknown authority`: "tls",
		`egress changed during lookup`:                                                     "egress_changed",
		`status_503`:                                                                       "http_status",
		`something else`:                                                                   "other",
	}
	for reason, want := range cases {
		if got := FailureCategory(reason); got != want {
			t.Errorf("FailureCategory(%q) = %q, want %q", reason, got, want)
		}
	}
}

func TestManagerRetryFailed(t *testing.T) {
	m := NewManager(Config{
		Enabled: func() bool { return true },
		URL:     func() string { return "https://ippure.example.com/v1/info" },
	})
	now := time.Unix(0, 1700000000000000000)
	m.now = func() time.Time { return now }
	ip := netip.MustParseAddr("1.2.3.4")
	m.apply(ip, nil, errors.New(`Get "https://x": context deadline exceeded`))
	if m.Due(ip) {
		t.Fatal("a fresh failure must wait for the backoff")
	}
	stats := m.Snapshot(nil)
	if stats.Failed != 1 || stats.FailureReasons["timeout"] != 1 {
		t.Fatalf("stats must report the failed attempt and its reason: %+v", stats)
	}
	if n := m.RetryFailed(); n != 1 {
		t.Fatalf("RetryFailed = %d, want 1", n)
	}
	if !m.Due(ip) {
		t.Fatal("RetryFailed must make the failed record due again")
	}

	// Records with data are never reset.
	score := 9
	m.apply(ip, &Record{FraudScore: &score, CheckedAtNs: now.UnixNano()}, nil)
	m.now = func() time.Time { return now.Add(time.Minute) }
	m.apply(ip, nil, errors.New("boom"))
	if rec := m.Lookup(ip); !rec.HasData() || !rec.LastAttemptFailed() || rec.Reason != "boom" {
		t.Fatalf("retained data must keep the failure reason: %+v", rec)
	}
	if n := m.RetryFailed(); n != 0 {
		t.Fatalf("RetryFailed must skip records with data, got %d", n)
	}
}

func TestManagerProbeNow(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.42")
	frozenIP := netip.MustParseAddr("203.0.113.99")
	h := node.HashFromRawOptions([]byte(`{"n":"manual"}`))
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)

	calls := 0
	m := NewManager(Config{
		Enabled:     func() bool { return true },
		URL:         func() string { return "https://ippure.example.com/v1/info" },
		FailBackoff: func() time.Duration { return time.Hour },
		SkipHosting: func(addr netip.Addr) bool { return addr == ip },
		Skip:        func(addr netip.Addr) bool { return addr == frozenIP },
		Fetch: func(node.Hash, string) ([]byte, error) {
			calls++
			return []byte(`{"ip":"203.0.113.42","fraudScore":12,"isResidential":true,"isBroadcast":false}`), nil
		},
	})
	m.now = func() time.Time { return now }

	// Seed a recently-failed record within fail-backoff.
	m.apply(ip, nil, errors.New("timeout"))
	if m.Due(ip) {
		t.Fatal("precondition: failed record should be in backoff")
	}

	// ProbeNow must bypass backoff and SkipHosting.
	rec, err := m.ProbeNow(ip, h)
	if err != nil {
		t.Fatalf("ProbeNow failed: %v", err)
	}
	if calls != 1 || rec == nil || rec.FraudScore == nil || *rec.FraudScore != 12 {
		t.Fatalf("unexpected ProbeNow result: calls=%d rec=%+v", calls, rec)
	}

	// ProbeNow must still refuse frozen blocklist IPs.
	if _, err := m.ProbeNow(frozenIP, h); err == nil {
		t.Fatal("ProbeNow must refuse frozen blocklist IP")
	}
}

// Regression: IP quality lookups must only be queued through healthy nodes;
// an IP whose nodes are all unhealthy is skipped entirely.
func TestManagerScanOnlyHealthyNodes(t *testing.T) {
	m := NewManager(Config{
		Enabled: func() bool { return true },
		URL:     func() string { return "https://ippure.example.com/v1/info" },
		Fetch:   func(node.Hash, string) ([]byte, error) { return []byte(`{"fraudScore":1}`), nil },
		RangeEgress: func(fn func(netip.Addr, node.Hash, bool) bool) bool {
			good := node.HashFromRawOptions([]byte(`{"n":"good"}`))
			bad := node.HashFromRawOptions([]byte(`{"n":"bad"}`))
			dead := node.HashFromRawOptions([]byte(`{"n":"dead"}`))
			// 10.0.0.1 has a healthy and an unhealthy node; 10.0.0.2 only unhealthy.
			if !fn(netip.MustParseAddr("10.0.0.1"), bad, false) {
				t.Fatal("range aborted early")
			}
			if !fn(netip.MustParseAddr("10.0.0.1"), good, true) {
				t.Fatal("range aborted early")
			}
			if !fn(netip.MustParseAddr("10.0.0.2"), dead, false) {
				t.Fatal("range aborted early")
			}
			return true
		},
	})
	m.scan()

	var queued []qualityItem
	for {
		select {
		case item := <-m.queue:
			queued = append(queued, item)
		default:
			if len(queued) != 1 {
				t.Fatalf("queued %d items, want exactly the healthy node's IP", len(queued))
			}
			if queued[0].ip.String() != "10.0.0.1" {
				t.Fatalf("queued IP = %s, want 10.0.0.1", queued[0].ip)
			}
			if queued[0].hash.String() != node.HashFromRawOptions([]byte(`{"n":"good"}`)).String() {
				t.Fatalf("queued node = %s, want the healthy one", queued[0].hash.String())
			}
			return
		}
	}
}

// A lookup whose primary source fails must fall through to the fallback
// source before giving up on the IP.
func TestManagerLookupFallback(t *testing.T) {
	calls := []string{}
	m := NewManager(Config{
		Enabled: func() bool { return true },
		URL:     func() string { return "https://primary.example.com/v1/info" },
		FallbackURLs: func() []string {
			return []string{"https://fallback1.example.com/v1/info", "https://fallback2.example.com/v1/info"}
		},
		Fetch: func(_ node.Hash, url string) ([]byte, error) {
			calls = append(calls, url)
			if url == "https://fallback2.example.com/v1/info" {
				return []byte(`{"ip":"1.2.3.4","fraudScore":9,"isBroadcast":false,"isResidential":true}`), nil
			}
			return nil, errors.New(`Get "https://x": context deadline exceeded`)
		},
	})
	ip := netip.MustParseAddr("1.2.3.4")
	m.lookup(qualityItem{ip: ip, hash: node.HashFromRawOptions([]byte(`{}`))})

	want := []string{
		"https://primary.example.com/v1/info",
		"https://fallback1.example.com/v1/info",
		"https://fallback2.example.com/v1/info",
	}
	if len(calls) != 3 || calls[0] != want[0] || calls[1] != want[1] || calls[2] != want[2] {
		t.Fatalf("fetch order = %v, want %v", calls, want)
	}
	rec := m.Lookup(ip)
	if rec == nil || rec.FraudScore == nil || *rec.FraudScore != 9 {
		t.Fatalf("fallback result not stored: %+v", rec)
	}
	if strings.Contains(rec.Reason, "context deadline") {
		t.Fatalf("a successful lookup must not carry a stale failure reason: %+v", rec)
	}
}
