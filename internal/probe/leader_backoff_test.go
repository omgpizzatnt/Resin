package probe

import (
	"net/netip"
	"testing"
	"time"

	"github.com/Resinat/Resin/internal/node"
)

func TestEgressLeaderElection_SuppressesDuplicatesAndPromotes(t *testing.T) {
	ip := netip.MustParseAddr("198.51.100.42")
	n1 := node.NewNodeEntry(node.Hash{1}, nil, time.Now(), 8)
	n2 := node.NewNodeEntry(node.Hash{2}, nil, time.Now(), 8)
	n3 := node.NewNodeEntry(node.Hash{3}, nil, time.Now(), 8)
	nNoIP := node.NewNodeEntry(node.Hash{4}, nil, time.Now(), 8)

	for _, e := range []*node.NodeEntry{n1, n2, n3} {
		e.SetEgressIP(ip)
	}
	// Give n2 and n3 latency records; n2 is fastest.
	n2.LatencyTable.Update("cloudflare.com", 40*time.Millisecond, 10*time.Minute)
	n3.LatencyTable.Update("cloudflare.com", 90*time.Millisecond, 10*time.Minute)

	s := newEgressLeaderSet()
	items := []leaderItem{
		{hash: n1.Hash, entry: n1},
		{hash: n2.Hash, entry: n2},
		{hash: n3.Hash, entry: n3},
		{hash: nNoIP.Hash, entry: nNoIP},
	}
	s.recompute(1, items, time.Now(), []string{"cloudflare.com"})

	if s.isSuppressed(n2.Hash, n2) {
		t.Fatal("expected fastest node n2 to be elected leader")
	}
	if !s.isSuppressed(n1.Hash, n1) || !s.isSuppressed(n3.Hash, n3) {
		t.Fatal("expected n1 and n3 to be suppressed followers")
	}
	if s.isSuppressed(nNoIP.Hash, nNoIP) {
		t.Fatal("expected node without egress IP to never be suppressed")
	}
	st := s.getStats()
	if st.UniqueEgressIPs != 1 || st.Leaders != 1 || st.SuppressedFollower != 2 {
		t.Fatalf("unexpected leader stats: %+v", st)
	}

	// Simulate n2 hitting circuit open: n3 (next lowest latency) must be promoted.
	n2.CircuitOpenSince.Store(time.Now().UnixNano())
	s.recompute(1, items, time.Now(), []string{"cloudflare.com"})
	if s.isSuppressed(n3.Hash, n3) {
		t.Fatal("expected n3 to be promoted once n2 circuit-opened")
	}
	if !s.isSuppressed(n2.Hash, n2) {
		t.Fatal("expected circuit-open n2 to become suppressed when healthier follower exists")
	}
}

func TestBackoffProbeInterval(t *testing.T) {
	base := time.Hour
	e := node.NewNodeEntry(node.Hash{9}, nil, time.Now(), 0)
	if got := backoffProbeInterval(base, e, 3); got != base {
		t.Fatalf("0 failures: got %v want %v", got, base)
	}
	e.FailureCount.Store(5) // 2 above threshold => 4x
	if got := backoffProbeInterval(base, e, 3); got != 4*base {
		t.Fatalf("5 failures: got %v want %v", got, 4*base)
	}
	e.FailureCount.Store(100) // capped at min(base*64, 7d) = 64h
	if got := backoffProbeInterval(base, e, 3); got != 64*base {
		t.Fatalf("100 failures: got %v want %v", got, 64*base)
	}
	e.FailureCount.Store(3)
	e.SetLastError("unsupported protocol foo")
	if got := backoffProbeInterval(base, e, 3); got != 64*base {
		t.Fatalf("permanent error: got %v want %v", got, 64*base)
	}
}
