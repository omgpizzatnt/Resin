package service

import (
	"net/netip"
	"testing"

	"github.com/Resinat/Resin/internal/quality"
)

func TestApplyNodeIPQuality_ExposesPartialReason(t *testing.T) {
	ip := netip.MustParseAddr("151.244.215.42")
	isProxy := false
	cp := newBlocklistServiceWithQuality(nil, []quality.Record{
		{
			IP:            ip.String(),
			IsProxy:       &isProxy,
			Sources:       []string{quality.SourceIPAPI},
			Status:        quality.StatusPartial,
			Reason:        "https://my.123169.xyz/v1/info: egress changed during lookup (expected 151.244.215.42, got 203.0.113.9)",
			CheckedAtNs:   100,
			AttemptedAtNs: 100,
		},
	})

	var ns NodeSummary
	cp.applyNodeIPQuality(&ns, ip)

	if ns.IPQualityStatus != string(quality.StatusPartial) {
		t.Fatalf("status = %q, want partial", ns.IPQualityStatus)
	}
	if ns.IPQualityFailureReason == "" {
		t.Fatal("expected IPQualityFailureReason to be populated for partial record with diagnostic Reason")
	}
}
