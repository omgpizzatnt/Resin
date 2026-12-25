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
	if rec2.IsResidential == nil || !*rec2.IsResidential {
		t.Fatalf("expected IsResidential=true, got %v", rec2.IsResidential)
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
			case DefaultIPAPIsURL:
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
