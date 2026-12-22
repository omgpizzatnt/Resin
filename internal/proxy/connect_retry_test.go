package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Resinat/Resin/internal/node"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

// storeE2EOutbound stores a custom outbound on the env pool node built from
// the given raw options (same technique as setProxyE2EOutboundDialFunc).
func storeE2EOutbound(t *testing.T, env *proxyE2EEnv, raw json.RawMessage, ob adapter.Outbound) node.Hash {
	t.Helper()
	hash := node.HashFromRawOptions(raw)
	entry, ok := env.pool.GetEntry(hash)
	if !ok {
		t.Fatalf("node %s not in pool", hash.Hex())
	}
	var wrapped adapter.Outbound = ob
	entry.Outbound.Store(&wrapped)
	return hash
}

// passiveResultRecorder captures passive success/failure feedback per node.
type passiveResultRecorder struct {
	mu      sync.Mutex
	fail    map[node.Hash]int
	succeed map[node.Hash]int
}

func newPassiveResultRecorder() *passiveResultRecorder {
	return &passiveResultRecorder{
		fail:    map[node.Hash]int{},
		succeed: map[node.Hash]int{},
	}
}

func (r *passiveResultRecorder) ApplyFeedback(hash node.Hash, _ uint64, f node.Feedback) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if f.Result != nil {
		if *f.Result {
			r.succeed[hash]++
		} else {
			r.fail[hash]++
		}
	}
	return true
}

// TestPrepareConnectTunnel_TestNet2TargetFailsFast verifies that a client
// which locally sinkholed the target host (198.18.0.0/15) gets a clear
// TARGET_IP_UNROUTABLE error instead of burning connect timeouts on the pool.
func TestPrepareConnectTunnel_TestNet2TargetFailsFast(t *testing.T) {
	env := newProxyE2EEnv(t)
	dials := 0
	deadOutbound := &mockOutbound{dialFunc: func(_ context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
		dials++
		return nil, errors.New("should not be dialed")
	}}
	storeE2EOutbound(t, env, json.RawMessage(`{"type":"stub","server":"127.0.0.1","server_port":1}`), deadOutbound)

	prepared := prepareConnectTunnel(
		context.Background(),
		tunnelDeps{router: env.router, pool: env.pool},
		"plat", "", "198.18.2.45:443",
	)
	if prepared.session != nil {
		t.Fatalf("expected a guard rejection, got session")
	}
	if prepared.proxyErr != ErrTargetIPUnroutable {
		t.Fatalf("expected TARGET_IP_UNROUTABLE, got %v", prepared.proxyErr)
	}
	if dials != 0 {
		t.Fatalf("guard must fail before any node dial, got %d dials", dials)
	}
}

// TestPrepareConnectTunnel_AllNodesDeadReturnsLastConnectFailure verifies
// that when every node in the view fails to connect, the request reports the
// last connect failure (not a bare "no nodes") after exhausting the retry
// budget.
func TestPrepareConnectTunnel_AllNodesDeadReturnsLastConnectFailure(t *testing.T) {
	env := newProxyE2EEnv(t)

	deadRaw := json.RawMessage(`{"type":"stub","server":"127.0.0.1","server_port":1}`)
	deadHash := node.HashFromRawOptions(deadRaw)
	otherRaw := json.RawMessage(`{"type":"stub","server":"127.0.0.1","server_port":3}`)
	otherHash := addSecondE2ENode(t, env, otherRaw, "203.0.113.30")

	boom := errors.New("refused")
	fail := func(_ context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
		return nil, boom
	}
	storeE2EOutbound(t, env, deadRaw, &mockOutbound{dialFunc: fail})
	storeE2EOutbound(t, env, otherRaw, &mockOutbound{dialFunc: fail})

	recorder := newPassiveResultRecorder()
	prepared := prepareConnectTunnel(
		context.Background(),
		tunnelDeps{router: env.router, pool: env.pool, health: recorder},
		"plat", "", "example.com:443",
	)
	if prepared.session != nil {
		t.Fatalf("expected failure, got session")
	}
	if prepared.proxyErr != ErrUpstreamConnectFailed {
		t.Fatalf("expected the last connect failure as root cause, got %v", prepared.proxyErr)
	}
	// Both nodes should have been tried (distinct nodes, not the same one
	// twice). Passive feedback arrives on a goroutine; poll briefly.
	deadline := time.After(2 * time.Second)
	for {
		recorder.mu.Lock()
		haveDead := recorder.fail[deadHash] > 0
		haveOther := recorder.fail[otherHash] > 0
		recorder.mu.Unlock()
		if haveDead && haveOther {
			break
		}
		select {
		case <-deadline:
			recorder.mu.Lock()
			t.Fatalf("expected both nodes to be tried once, got %v", recorder.fail)
			recorder.mu.Unlock()
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// TestPrepareConnectTunnel_RetriesOnAnotherNode verifies that a failed
// upstream connect re-routes around the dead node instead of failing the
// request, and that the dead node gets a passive failure recorded.
func TestPrepareConnectTunnel_RetriesOnAnotherNode(t *testing.T) {
	env := newProxyE2EEnv(t)

	deadRaw := json.RawMessage(`{"type":"stub","server":"127.0.0.1","server_port":1}`)
	aliveRaw := json.RawMessage(`{"type":"stub","server":"127.0.0.1","server_port":2}`)
	deadHash := node.HashFromRawOptions(deadRaw)
	aliveHash := addSecondE2ENode(t, env, aliveRaw, "203.0.113.20")

	deadCalls := 0
	deadOutbound := &mockOutbound{dialFunc: func(_ context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
		deadCalls++
		return nil, errors.New("upstream connect refused")
	}}
	storeE2EOutbound(t, env, deadRaw, deadOutbound)

	aliveOutbound := &mockOutbound{dialFunc: func(_ context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
		nc, pc := net.Pipe()
		go pc.Close()
		return nc, nil
	}}
	storeE2EOutbound(t, env, aliveRaw, aliveOutbound)

	recorder := newPassiveResultRecorder()
	// Random routing sometimes starts on the alive node, in which case the
	// dead node is never dialed. Repeat the request until one starts on
	// the dead node: that iteration must re-route to the alive node and
	// record a passive failure on the dead node.
	globalDeadline := time.Now().Add(5 * time.Second)
	for i := 0; i < 64; i++ {
		recorder.mu.Lock()
		failuresBefore := recorder.fail[deadHash]
		recorder.mu.Unlock()

		prepared := prepareConnectTunnel(
			context.Background(),
			tunnelDeps{router: env.router, pool: env.pool, health: recorder},
			"plat", "", "example.com:443",
		)
		if prepared.session == nil {
			t.Fatalf("request %d: no session (proxyErr=%v upstreamErr=%v node=%s)",
				i, prepared.proxyErr, prepared.upstreamErr, prepared.route.NodeHash.Hex())
		}
		if prepared.route.NodeHash != aliveHash {
			t.Fatalf("request %d: expected success on the alive node, got %s", i, prepared.route.NodeHash.Hex())
		}

		if !time.Now().Before(globalDeadline) {
			break
		}
		waitEnd := time.Now().Add(500 * time.Millisecond)
		retried := false
		for {
			recorder.mu.Lock()
			retried = recorder.fail[deadHash] > failuresBefore
			recorder.mu.Unlock()
			if retried {
				break
			}
			if time.Now().After(waitEnd) {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if retried {
			return
		}
	}
	t.Fatalf("no request started on the dead node in 64 attempts (deadCalls=%d)", deadCalls)
}
