package quality

import (
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Resinat/Resin/internal/node"
)

func TestParseProviderResponse_IPAPIsAndIPAPI(t *testing.T) {
	ip := netip.MustParseAddr("198.51.100.10")
	now := time.Now().UnixNano()

	// ipapi.is datacenter + proxy + abuser
	bodyAPIs := []byte(`{
		"ip": "198.51.100.10",
		"is_datacenter": true,
		"is_proxy": true,
		"is_vpn": false,
		"is_tor": false,
		"is_abuser": true,
		"is_mobile": false,
		"asn": {"asn": 24940, "org": "Hetzner Online GmbH", "type": "hosting"},
		"company": {"name": "Hetzner", "type": "hosting"},
		"location": {"country_code": "DE"}
	}`)
	rec, src, err := ParseProviderResponse(DefaultIPAPIsURL, bodyAPIs, ip, now)
	if err != nil {
		t.Fatalf("ipapi.is parse error: %v", err)
	}
	if src != SourceIPAPIs {
		t.Fatalf("src = %q, want %q", src, SourceIPAPIs)
	}
	if rec.IsResidential == nil || *rec.IsResidential {
		t.Fatalf("expected IsResidential=false for hosting ipapi.is record, got %v", rec.IsResidential)
	}
	if rec.IsProxy == nil || !*rec.IsProxy || rec.IsAbuser == nil || !*rec.IsAbuser {
		t.Fatalf("expected proxy=true and abuser=true, got %+v", rec)
	}
	if rec.ASN != 24940 || rec.Country != "de" {
		t.Fatalf("unexpected ASN/country: %+v", rec)
	}

	// ip-api.com clean residential ISP
	bodyIPAPI := []byte(`{
		"status": "success",
		"query": "198.51.100.10",
		"countryCode": "US",
		"isp": "Comcast Cable",
		"org": "Comcast Cable Communications",
		"as": "AS7922 Comcast Cable Communications, LLC",
		"mobile": false,
		"proxy": false,
		"hosting": false
	}`)
	rec2, src2, err := ParseProviderResponse(DefaultIPAPIURL, bodyIPAPI, ip, now)
	if err != nil {
		t.Fatalf("ip-api parse error: %v", err)
	}
	if src2 != SourceIPAPI {
		t.Fatalf("src = %q, want %q", src2, SourceIPAPI)
	}
	if rec2.IsResidential != nil {
		t.Fatalf("expected IsResidential=nil for hosting=false without mobile=true, got %v", *rec2.IsResidential)
	}
	if rec2.IsProxy == nil || *rec2.IsProxy {
		t.Fatalf("expected IsProxy=false, got %v", rec2.IsProxy)
	}
	if rec2.ASN != 7922 || rec2.Country != "us" {
		t.Fatalf("unexpected ASN/country: %+v", rec2)
	}
}

func TestManager_CrossCheckConservativeMerge(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.5")
	h := node.Hash{1}
	var calls atomic.Int32

	m := NewManager(Config{
		Enabled:      func() bool { return true },
		URL:          func() string { return "https://my.123169.xyz/v1/info" },
		FallbackURLs: func() []string { return []string{"https://my.ippure.com/v1/info", DefaultIPAPIsURL} },
		CrossCheck:   func() bool { return true },
		Fetch: func(_ node.Hash, url string) ([]byte, error) {
			calls.Add(1)
			switch url {
			case "https://my.123169.xyz/v1/info":
				return []byte(`{"ip":"203.0.113.5","fraudScore":10,"isBroadcast":false,"isResidential":true}`), nil
			case DefaultIPAPIsURL + "?q=203.0.113.5":
				return []byte(`{"ip":"203.0.113.5","is_datacenter":true,"is_proxy":true,"is_abuser":false,"asn":{"asn":16509,"org":"AWS","type":"hosting"}}`), nil
			default:
				return nil, errors.New("should not call second ippure mirror")
			}
		},
	})

	m.lookup(qualityItem{ip: ip, hash: h})

	// Should call 1st ippure mirror + ipapi.is, skipping 2nd ippure mirror.
	if got := calls.Load(); got != 2 {
		t.Fatalf("fetch calls = %d, want 2", got)
	}
	rec := m.Lookup(ip)
	if rec == nil {
		t.Fatal("expected record to be stored")
	}
	// Conservative safe-residential merge: datacenter flag overrides residential=true.
	if rec.IsResidential == nil || *rec.IsResidential {
		t.Fatalf("expected conservative IsResidential=false, got %v", rec.IsResidential)
	}
	if rec.IsProxy == nil || !*rec.IsProxy {
		t.Fatalf("expected IsProxy=true, got %v", rec.IsProxy)
	}
	if rec.FraudScore == nil || *rec.FraudScore != 10 {
		t.Fatalf("expected FraudScore=10, got %v", rec.FraudScore)
	}
	if len(rec.Sources) != 2 {
		t.Fatalf("expected 2 sources, got %v", rec.Sources)
	}
}

func TestManager_SkipHostingSavesQuota(t *testing.T) {
	hostingIP := netip.MustParseAddr("198.51.100.1")
	resIP := netip.MustParseAddr("198.51.100.2")
	var enqueued []netip.Addr

	m := NewManager(Config{
		Enabled: func() bool { return true },
		URL:     func() string { return "https://my.ippure.com/v1/info" },
		Fetch:   func(node.Hash, string) ([]byte, error) { return nil, nil },
		SkipHosting: func(ip netip.Addr) bool {
			return ip == hostingIP
		},
		RangeEgress: func(fn func(netip.Addr, node.Hash, bool) bool) bool {
			fn(hostingIP, node.Hash{1}, true)
			fn(resIP, node.Hash{2}, true)
			return true
		},
	})
	m.scan()
	for {
		select {
		case item := <-m.queue:
			enqueued = append(enqueued, item.ip)
		default:
			goto done
		}
	}
done:
	if len(enqueued) != 1 || enqueued[0] != resIP {
		t.Fatalf("enqueued = %v, want [%v]", enqueued, resIP)
	}
}

func TestResolveQualityURL(t *testing.T) {
	v6 := netip.MustParseAddr("2a13:7c00:3:4:f816:3eff:fe3d:2338")
	if got := ResolveQualityURL("http://ip-api.com/json/?fields=status,query,hosting", v6); got != "http://ip-api.com/json/2a13:7c00:3:4:f816:3eff:fe3d:2338?fields=status,query,hosting" {
		t.Fatalf("ip-api rewrite got %q", got)
	}
	if got := ResolveQualityURL("https://api.ipapi.is/", v6); got != "https://api.ipapi.is/?q=2a13%3A7c00%3A3%3A4%3Af816%3A3eff%3Afe3d%3A2338" {
		t.Fatalf("ipapi.is rewrite got %q", got)
	}
	if got := ResolveQualityURL("https://my.ippure.com/v1/info", v6); got != "https://my.ippure.com/v1/info" {
		t.Fatalf("ippure URL should remain unchanged, got %q", got)
	}
}

func TestManager_ContinuesPastEgressMismatch(t *testing.T) {
	targetV6 := netip.MustParseAddr("2a13:7c00:3:4:f816:3eff:fe3d:2338")
	otherV4 := netip.MustParseAddr("23.230.200.136")
	var requested []string

	m := NewManager(Config{
		Enabled:    func() bool { return true },
		CrossCheck: func() bool { return true },
		URL:        func() string { return "https://my.123169.xyz/v1/info" },
		FallbackURLs: func() []string {
			return []string{
				"https://my.ippure.com/v1/info",
				"http://ip-api.com/json/?fields=status,query,hosting,proxy",
			}
		},
		Fetch: func(_ node.Hash, url string) ([]byte, error) {
			requested = append(requested, url)
			switch url {
			case "https://my.123169.xyz/v1/info":
				// IPv4-only source hit by a dual-stack IPv6 node.
				return []byte(`{"ip":"23.230.200.136","fraudScore":3,"isResidential":false,"isBroadcast":false}`), nil
			case "https://my.ippure.com/v1/info":
				// Dual-stack source returns the expected IPv6 egress.
				return []byte(`{"ip":"2a13:7c00:3:4:f816:3eff:fe3d:2338","fraudScore":8,"isResidential":true,"isBroadcast":false}`), nil
			case "http://ip-api.com/json/2a13:7c00:3:4:f816:3eff:fe3d:2338?fields=status,query,hosting,proxy":
				return []byte(`{"status":"success","query":"2a13:7c00:3:4:f816:3eff:fe3d:2338","hosting":false,"proxy":true}`), nil
			default:
				t.Fatalf("unexpected URL: %s", url)
				return nil, nil
			}
		},
	})

	rec, err := m.ProbeNow(targetV6, node.Hash{9})
	if err != nil {
		t.Fatalf("ProbeNow failed: %v (requested=%v)", err, requested)
	}
	if rec == nil || rec.Status != StatusSuccess || rec.FraudScore == nil || *rec.FraudScore != 8 {
		t.Fatalf("unexpected target record: %+v", rec)
	}
	if rec.IsProxy == nil || !*rec.IsProxy {
		t.Fatalf("expected ip-api.com cross-check IsProxy=true, got %+v", rec)
	}
	if v4Rec := m.Lookup(otherV4); v4Rec == nil || !v4Rec.HasData() || *v4Rec.FraudScore != 3 {
		t.Fatalf("expected mismatched v4 record archived cleanly, got %+v", v4Rec)
	}
}

func TestParseIPAPIsFreeTierStringFields(t *testing.T) {
	ip := netip.MustParseAddr("2a13:7c00:3:4:f816:3eff:fe3d:2338")
	body := []byte(`{"ip":"2a13:7c00:3:4:f816:3eff:fe3d:2338","company":"as56971 network","asn":"AS56971 CGI GLOBAL LIMITED"}`)
	_, _, err := ParseProviderResponse("https://api.ipapi.is/", body, ip, 1)
	if err == nil || err.Error() != "missing_quality_fields" {
		t.Fatalf("expected missing_quality_fields for free-tier payload without risk flags, got %v", err)
	}
}

func TestManager_PartialPreservesDiagnosticNotes(t *testing.T) {
	target := netip.MustParseAddr("151.244.215.42")
	m := NewManager(Config{
		Enabled:    func() bool { return true },
		CrossCheck: func() bool { return true },
		URL:        func() string { return "https://my.123169.xyz/v1/info" },
		FallbackURLs: func() []string {
			return []string{"http://ip-api.com/json/?fields=status,query,hosting,proxy,mobile"}
		},
		Fetch: func(_ node.Hash, url string) ([]byte, error) {
			if url == "https://my.123169.xyz/v1/info" {
				return []byte(`{"ip":"203.0.113.99","fraudScore":50,"isResidential":false,"isBroadcast":true}`), nil
			}
			return []byte(`{"status":"success","query":"151.244.215.42","hosting":false,"proxy":false,"mobile":false}`), nil
		},
	})
	rec, err := m.ProbeNow(target, node.Hash{7})
	if err != nil {
		t.Fatalf("ProbeNow failed: %v", err)
	}
	if rec == nil || rec.Status != StatusPartial {
		t.Fatalf("expected StatusPartial, got %+v", rec)
	}
	if rec.LastAttemptFailed() {
		t.Fatal("partial record with diagnostic notes must not count as LastAttemptFailed")
	}
	if rec.IsResidential != nil {
		t.Fatalf("hosting=false alone must leave IsResidential nil, got %v", *rec.IsResidential)
	}
	if want := "expected 151.244.215.42, got 203.0.113.99"; !containsAll(rec.Reason, want) {
		t.Fatalf("expected Reason to contain %q, got %q", want, rec.Reason)
	}
}

func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		found := false
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
