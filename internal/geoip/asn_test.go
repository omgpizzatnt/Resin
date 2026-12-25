package geoip

import (
	"net/netip"
	"path/filepath"
	"testing"
)

func TestOpenASNReader_MissingOrEmpty(t *testing.T) {
	r, err := OpenASNReader("")
	if err != nil {
		t.Fatalf("empty path error: %v", err)
	}
	defer r.Close()
	if got := r.Lookup(netip.MustParseAddr("1.1.1.1")); got != (ASNResult{}) {
		t.Fatalf("empty path lookup = %+v, want zero", got)
	}

	r2, err := OpenASNReader(filepath.Join(t.TempDir(), "missing.mmdb"))
	if err != nil {
		t.Fatalf("missing path error: %v", err)
	}
	defer r2.Close()
	if got := r2.Lookup(netip.MustParseAddr("8.8.8.8")); got != (ASNResult{}) {
		t.Fatalf("missing path lookup = %+v, want zero", got)
	}
}

func TestHostingASNSetAndExtend(t *testing.T) {
	if !IsHostingASN(16509) || !IsHostingASN(24940) || !IsHostingASN(63023) {
		t.Fatal("expected built-in cloud/hosting ASNs to be flagged")
	}
	if IsHostingASN(7922) {
		t.Fatal("did not expect residential ISP Comcast AS7922 to be flagged as hosting")
	}
	const testASN uint32 = 64512
	if err := ExtendHostingASNs(" 64512 , "); err != nil {
		t.Fatalf("ExtendHostingASNs valid: %v", err)
	}
	if !IsHostingASN(testASN) {
		t.Fatalf("expected extended ASN %d to be flagged", testASN)
	}
	if err := ExtendHostingASNs("not-an-asn"); err == nil {
		t.Fatal("expected error for invalid ASN entry")
	}
}
