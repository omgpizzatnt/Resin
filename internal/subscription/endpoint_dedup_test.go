package subscription

import (
	"testing"

	"github.com/Resinat/Resin/internal/model"
)

func TestDedupByEndpoint_IgnoresDisguiseTweaks(t *testing.T) {
	nodes := []ParsedNode{
		{
			Tag:        "Node-A-SNI1",
			RawOptions: []byte(`{"type":"vless","server":"Example.COM","server_port":443,"uuid":"u1","tls":{"enabled":true,"server_name":"a.cdn.example","utls":{"fingerprint":"chrome"}},"transport":{"type":"ws","path":"/ws","headers":{"Host":"a.cdn.example"}}}`),
		},
		{
			Tag:        "Node-A-SNI2-Disguise",
			RawOptions: []byte(`{"type":"vless","server":"example.com","server_port":443,"uuid":"u1","tls":{"enabled":true,"server_name":"b.cdn.example","utls":{"fingerprint":"firefox"}},"transport":{"type":"ws","path":"/ws","headers":{"Host":"b.cdn.example"}}}`),
		},
		{
			Tag:        "Node-A-DiffPath",
			RawOptions: []byte(`{"type":"vless","server":"example.com","server_port":443,"uuid":"u1","tls":{"enabled":true,"server_name":"c.cdn.example"},"transport":{"type":"ws","path":"/hk","headers":{"Host":"c.cdn.example"}}}`),
		},
		{
			Tag:        "Node-B-DiffUUID",
			RawOptions: []byte(`{"type":"vless","server":"example.com","server_port":443,"uuid":"u2","tls":{"enabled":true,"server_name":"a.cdn.example"},"transport":{"type":"ws","path":"/ws"}}`),
		},
	}

	// none keeps all 4
	kept, dropped := DedupByEndpoint(nodes, model.DedupModeNone, 1)
	if len(kept) != 4 || dropped != 0 {
		t.Fatalf("none: kept=%d dropped=%d, want 4, 0", len(kept), dropped)
	}

	// strict_endpoint collapses SNI/Host/uTLS disguise while keeping distinct path and distinct UUID
	kept, dropped = DedupByEndpoint(nodes, model.DedupModeStrictEndpoint, 1)
	if len(kept) != 3 || dropped != 1 {
		t.Fatalf("strict_endpoint(1): kept=%d dropped=%d, want 3, 1", len(kept), dropped)
	}
	if kept[0].Tag != "Node-A-SNI1" || kept[1].Tag != "Node-A-DiffPath" || kept[2].Tag != "Node-B-DiffUUID" {
		t.Fatalf("unexpected kept tags: %+v", kept)
	}

	// endpoint collapses all transport/TLS disguise tweaks on same (type, server, port, uuid)
	kept, dropped = DedupByEndpoint(nodes, model.DedupModeEndpoint, 1)
	if len(kept) != 2 || dropped != 2 {
		t.Fatalf("endpoint(1): kept=%d dropped=%d, want 2, 2", len(kept), dropped)
	}

	// maxPerEndpoint=2 retains 1 standby copy per endpoint
	kept, dropped = DedupByEndpoint(nodes, model.DedupModeEndpoint, 2)
	if len(kept) != 3 || dropped != 1 {
		t.Fatalf("endpoint(2): kept=%d dropped=%d, want 3, 1", len(kept), dropped)
	}
}
