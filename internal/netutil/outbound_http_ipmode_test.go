package netutil

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type fakeIPModeOutbound struct {
	adapter.Outbound
	calls []struct {
		network string
		addr    string
	}
	failNet string
}

func (f *fakeIPModeOutbound) DialContext(_ context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	f.calls = append(f.calls, struct {
		network string
		addr    string
	}{network: network, addr: destination.String()})
	if f.failNet != "" && network == f.failNet {
		return nil, errors.New("family unavailable")
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func TestDialOutboundWithIPMode(t *testing.T) {
	orig := lookupNetIP
	defer func() { lookupNetIP = orig }()

	lookupNetIP = func(_ context.Context, network, host string) ([]netip.Addr, error) {
		switch network {
		case "ip4":
			return []netip.Addr{netip.MustParseAddr("104.21.79.4")}, nil
		case "ip6":
			return []netip.Addr{netip.MustParseAddr("2606:4700:3030::6815:4f04")}, nil
		default:
			return nil, errors.New("unexpected network")
		}
	}

	// auto keeps hostname untouched.
	ob := &fakeIPModeOutbound{}
	conn, err := dialOutboundWithIPMode(context.Background(), ob, N.NetworkTCP, "my.ippure.com:443", "auto")
	if err != nil {
		t.Fatalf("auto: %v", err)
	}
	_ = conn.Close()
	if ob.calls[0].addr != "my.ippure.com:443" {
		t.Fatalf("auto addr = %q, want my.ippure.com:443", ob.calls[0].addr)
	}

	// prefer_v4 resolves IPv4 literal and dials tcp4.
	ob = &fakeIPModeOutbound{}
	conn, err = dialOutboundWithIPMode(context.Background(), ob, N.NetworkTCP, "my.ippure.com:443", "prefer_v4")
	if err != nil {
		t.Fatalf("prefer_v4: %v", err)
	}
	_ = conn.Close()
	if ob.calls[0].network != "tcp4" || ob.calls[0].addr != "104.21.79.4:443" {
		t.Fatalf("prefer_v4 got %+v", ob.calls[0])
	}

	// prefer_v6 falls back to IPv4 when IPv6 dial fails.
	ob = &fakeIPModeOutbound{failNet: "tcp6"}
	conn, err = dialOutboundWithIPMode(context.Background(), ob, N.NetworkTCP, "my.ippure.com:443", "prefer_v6")
	if err != nil {
		t.Fatalf("prefer_v6 fallback: %v", err)
	}
	_ = conn.Close()
	if len(ob.calls) != 2 || ob.calls[0].network != "tcp6" || ob.calls[1].network != "tcp4" {
		t.Fatalf("prefer_v6 fallback calls = %+v", ob.calls)
	}

	// only_v6 fails when IPv6 dial fails instead of falling back.
	ob = &fakeIPModeOutbound{failNet: "tcp6"}
	if _, err := dialOutboundWithIPMode(context.Background(), ob, N.NetworkTCP, "my.ippure.com:443", "only_v6"); err == nil {
		t.Fatal("only_v6 should fail when tcp6 dial fails")
	}
	if len(ob.calls) != 1 {
		t.Fatalf("only_v6 must not fall back, calls = %+v", ob.calls)
	}

	// only_v4 rejects IPv6 literal targets directly.
	ob = &fakeIPModeOutbound{}
	if _, err := dialOutboundWithIPMode(context.Background(), ob, N.NetworkTCP, "[2606:4700::1]:443", "only_v4"); err == nil {
		t.Fatal("only_v4 should reject IPv6 literal target")
	}
}
