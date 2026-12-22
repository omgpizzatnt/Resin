package service

import (
	"testing"

	"github.com/Resinat/Resin/internal/blocklist"
	"github.com/Resinat/Resin/internal/quality"
)

// fakeQualityStore seeds a fixed set of quality records via Load.
type fakeQualityStore struct {
	records []quality.Record
}

func (f *fakeQualityStore) LoadIPQuality() ([]quality.Record, error) {
	return f.records, nil
}

func (f *fakeQualityStore) PutIPQuality(records []quality.Record) error {
	return nil
}

func newBlocklistServiceWithQuality(ips []string, records []quality.Record) *ControlPlaneService {
	blMgr := blocklist.NewManager()
	for _, ip := range ips {
		blMgr.Block([]string{ip}, blocklist.SourceManual)
	}
	qMgr := quality.NewManager(quality.Config{Store: &fakeQualityStore{records: records}})
	if err := qMgr.Load(); err != nil {
		panic(err)
	}
	return &ControlPlaneService{Blocklist: blMgr, Quality: qMgr}
}

// A blocked IP without any quality record must list with empty quality
// dimensions instead of panicking on the nil record.
func TestListIPBlocklistFiltered_NoQualityRecord(t *testing.T) {
	cp := newBlocklistServiceWithQuality([]string{"10.0.0.1"}, nil)

	items, err := cp.ListIPBlocklistFiltered(IPBlocklistFilters{})
	if err != nil {
		t.Fatalf("ListIPBlocklistFiltered: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("expected 1 item, got %d", len(items))
	}
	if items[0].FraudScore != nil || items[0].IsBroadcast != nil || items[0].IsResidential != nil {
		t.Fatalf("quality dims should be empty without a record, got %+v", items[0])
	}

	// Quality-gated filters must simply not match an IP without a record.
	for _, f := range []IPBlocklistFilters{
		{FraudScoreMin: intPtr(0)},
		{IPType: "NATIVE"},
		{Residential: "RESIDENTIAL"},
	} {
		got, err := cp.ListIPBlocklistFiltered(f)
		if err != nil {
			t.Fatalf("filtered listing: %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("filter %+v should match no record-less IP, got %d", f, len(got))
		}
	}
}

// A blocked IP that does carry a record lists with its data dimensions.
func TestListIPBlocklistFiltered_WithQualityRecord(t *testing.T) {
	fraud := 42
	bcast := false
	res := true
	cp := newBlocklistServiceWithQuality(
		[]string{"10.0.0.2"},
		[]quality.Record{{
			IP:            "10.0.0.2",
			FraudScore:    &fraud,
			IsBroadcast:   &bcast,
			IsResidential: &res,
		}},
	)

	items, err := cp.ListIPBlocklistFiltered(IPBlocklistFilters{FraudScoreMin: intPtr(40)})
	if err != nil {
		t.Fatalf("ListIPBlocklistFiltered: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("expected 1 item, got %d", len(items))
	}
	if items[0].FraudScore == nil || *items[0].FraudScore != fraud {
		t.Fatalf("fraud score = %v, want %d", items[0].FraudScore, fraud)
	}
	if items[0].IsBroadcast == nil || *items[0].IsBroadcast {
		t.Fatal("is_broadcast should be the record's false")
	}
}

func intPtr(v int) *int { return &v }
