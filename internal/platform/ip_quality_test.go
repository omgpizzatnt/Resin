package platform

import (
	"net/netip"
	"testing"

	"github.com/Resinat/Resin/internal/model"
	"github.com/Resinat/Resin/internal/node"
	"github.com/Resinat/Resin/internal/quality"
)

func intp(v int) *int             { return &v }
func boolp(v bool) *bool          { return &v }
func egress(ip string) netip.Addr { return netip.MustParseAddr(ip) }

func TestMatchIPQualityFilter(t *testing.T) {
	scored := func(score int, broadcast, residential bool) *quality.Record {
		return &quality.Record{FraudScore: intp(score), IsBroadcast: boolp(broadcast), IsResidential: boolp(residential)}
	}
	cases := []struct {
		name   string
		filter model.IPQualityFilter
		rec    *quality.Record
		want   bool
	}{
		{"no record fails a scored filter", model.IPQualityFilter{MaxFraudScore: 30}, nil, false},
		{"no record passes when unknown allowed", model.IPQualityFilter{MaxFraudScore: 30, AllowUnknown: true}, nil, true},
		{"score within limit", model.IPQualityFilter{MaxFraudScore: 30}, scored(30, false, false), true},
		{"score above limit", model.IPQualityFilter{MaxFraudScore: 30}, scored(31, false, false), false},
		{"native only", model.IPQualityFilter{IPType: model.IPQualityNative}, scored(5, false, false), true},
		{"native only rejects broadcast", model.IPQualityFilter{IPType: model.IPQualityNative}, scored(5, true, false), false},
		{"residential only", model.IPQualityFilter{Residential: model.IPQualityResidential}, scored(5, false, true), true},
		{"datacenter only", model.IPQualityFilter{Residential: model.IPQualityDatacenter}, scored(5, false, false), true},
		{"every dimension must pass", model.IPQualityFilter{MaxFraudScore: 30, IPType: model.IPQualityNative, Residential: model.IPQualityResidential}, scored(10, false, true), true},
		{"one failing dimension fails", model.IPQualityFilter{MaxFraudScore: 30, IPType: model.IPQualityNative, Residential: model.IPQualityResidential}, scored(10, false, false), false},
		{"unrestricted dimension ignores missing data", model.IPQualityFilter{MaxFraudScore: 30}, &quality.Record{FraudScore: intp(10)}, true},
		{"restricted dimension with missing data fails", model.IPQualityFilter{MaxFraudScore: 30, Residential: model.IPQualityDatacenter}, &quality.Record{FraudScore: intp(10)}, false},
		{"restricted dimension with missing data allowed", model.IPQualityFilter{MaxFraudScore: 30, Residential: model.IPQualityDatacenter, AllowUnknown: true}, &quality.Record{FraudScore: intp(10)}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := MatchIPQualityFilter(tc.filter, tc.rec); got != tc.want {
				t.Fatalf("MatchIPQualityFilter = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestValidateIPQualityFilter(t *testing.T) {
	for _, bad := range []model.IPQualityFilter{
		{MaxFraudScore: 101},
		{MaxFraudScore: -1},
		{IPType: "HOSTING"},
		{Residential: "MOBILE"},
	} {
		if err := ValidateIPQualityFilter(bad); err == nil {
			t.Errorf("expected error for %+v", bad)
		}
	}
	if err := ValidateIPQualityFilter(model.IPQualityFilter{}); err != nil {
		t.Fatalf("zero filter must be valid: %v", err)
	}
}

func TestPlatform_EvaluateNode_IPQualityFilter(t *testing.T) {
	records := map[netip.Addr]*quality.Record{
		egress("10.0.0.1"): {FraudScore: intp(10), IsBroadcast: boolp(false), IsResidential: boolp(true)},
		egress("10.0.0.2"): {FraudScore: intp(80), IsBroadcast: boolp(false), IsResidential: boolp(true)},
	}
	prev := defaultQualityLookup.Load()
	SetDefaultQualityLookup(func(ip netip.Addr) *quality.Record { return records[ip.Unmap()] })
	t.Cleanup(func() {
		if prev != nil {
			defaultQualityLookup.Store(prev)
		}
	})

	good := makeFullyRoutableEntry(makeHash(`{"q":"good"}`), "sub1")
	good.SetEgressIP(egress("10.0.0.1"))
	bad := makeFullyRoutableEntry(makeHash(`{"q":"bad"}`), "sub1")
	bad.SetEgressIP(egress("10.0.0.2"))
	unknown := makeFullyRoutableEntry(makeHash(`{"q":"unknown"}`), "sub1")
	unknown.SetEgressIP(egress("10.0.0.3"))

	rangeAll := func(fn func(node.Hash, *node.NodeEntry) bool) {
		fn(good.Hash, good)
		fn(bad.Hash, bad)
		fn(unknown.Hash, unknown)
	}

	// Filter off: quality is not consulted.
	off := NewPlatform("off", "off", nil, nil)
	off.FullRebuild(rangeAll, alwaysLookup, usGeoLookup)
	if off.View().Size() != 3 {
		t.Fatalf("filter off: want 3 routable, got %d", off.View().Size())
	}

	strict := NewPlatform("strict", "strict", nil, nil)
	strict.IPQualityFilter = model.IPQualityFilter{Enabled: true, MaxFraudScore: 30}
	strict.FullRebuild(rangeAll, alwaysLookup, usGeoLookup)
	if strict.View().Size() != 1 || !strict.View().Contains(good.Hash) {
		t.Fatalf("strict filter: want only the good node, got size %d", strict.View().Size())
	}

	lenient := NewPlatform("lenient", "lenient", nil, nil)
	lenient.IPQualityFilter = model.IPQualityFilter{Enabled: true, MaxFraudScore: 30, AllowUnknown: true}
	lenient.FullRebuild(rangeAll, alwaysLookup, usGeoLookup)
	if lenient.View().Size() != 2 || !lenient.View().Contains(unknown.Hash) {
		t.Fatalf("unknown should pass when allowed: size %d", lenient.View().Size())
	}

	// A record that changes quality moves the node out of the pool at once.
	records[egress("10.0.0.1")] = &quality.Record{FraudScore: intp(95), IsBroadcast: boolp(false), IsResidential: boolp(true)}
	getEntry := func(h node.Hash) (*node.NodeEntry, bool) {
		switch h {
		case good.Hash:
			return good, true
		case bad.Hash:
			return bad, true
		default:
			return unknown, true
		}
	}
	strict.NotifyDirty(good.Hash, getEntry, alwaysLookup, usGeoLookup)
	if strict.View().Size() != 0 {
		t.Fatalf("node with worsened IP must leave the routable view, size %d", strict.View().Size())
	}

	// Quality ranking: fraud score dominates, then broadcast, then datacenter.
	if r := strict.IPQualityRank(nil); r != IPQualityUnknownRank {
		t.Fatalf("nil entry rank = %d, want unknown", r)
	}
	ranked := makeFullyRoutableEntry(makeHash(`{"q":"ranked"}`), "sub1")
	rankRecords := map[netip.Addr]*quality.Record{
		egress("10.0.1.1"): {FraudScore: intp(10), IsBroadcast: boolp(false), IsResidential: boolp(true)},
		egress("10.0.1.2"): {FraudScore: intp(10), IsBroadcast: boolp(true), IsResidential: boolp(false)},
		egress("10.0.1.3"): {FraudScore: intp(11), IsBroadcast: boolp(false), IsResidential: boolp(true)},
		egress("10.0.1.4"): {},
	}
	strict.qualityLookup = func(ip netip.Addr) *quality.Record { return rankRecords[ip.Unmap()] }
	rank := func(ip string) int {
		ranked.SetEgressIP(egress(ip))
		return strict.IPQualityRank(ranked)
	}
	if rank("10.0.1.1") >= rank("10.0.1.2") {
		t.Fatal("native residential must rank before broadcast datacenter at the same score")
	}
	if rank("10.0.1.2") >= rank("10.0.1.3") {
		t.Fatal("one fraud point must outweigh type and residential combined")
	}
	if rank("10.0.1.4") != IPQualityUnknownRank {
		t.Fatal("a record without a fraud score must rank as unknown")
	}
}
