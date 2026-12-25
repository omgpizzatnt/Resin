package quality

import (
	"encoding/json"
	"errors"
	"net/netip"
	neturl "net/url"
	"strconv"
	"strings"
)

// Provider identifier names stored in Record.Sources.
const (
	SourceIPPure = "ippure"
	SourceIPAPIs = "ipapi_is"
	SourceIPAPI  = "ip_api"
	SourceGeoIP  = "geoip"
)

// Default free keyless secondary providers for residential IP cross-checking.
const (
	DefaultIPAPIsURL = "https://api.ipapi.is/"
	DefaultIPAPIURL  = "http://ip-api.com/json/?fields=status,message,query,countryCode,isp,org,as,mobile,proxy,hosting"
)

// detectSource identifies the JSON parser to use from a source URL.
func detectSource(url string) string {
	lower := strings.ToLower(url)
	switch {
	case strings.Contains(lower, "ipapi.is"):
		return SourceIPAPIs
	case strings.Contains(lower, "ip-api.com"):
		return SourceIPAPI
	default:
		return SourceIPPure
	}
}

// ResolveQualityURL injects targetIP into provider URLs that support querying
// an explicit IP (ip-api.com and api.ipapi.is). Self-IP-only endpoints (such as
// ippure mirrors) are returned unchanged.
func ResolveQualityURL(rawURL string, targetIP netip.Addr) string {
	if !targetIP.IsValid() {
		return rawURL
	}
	ipStr := targetIP.Unmap().String()
	parsed, err := neturl.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	switch detectSource(rawURL) {
	case SourceIPAPI:
		trimmedPath := strings.TrimRight(parsed.Path, "/")
		if trimmedPath == "/json" {
			parsed.Path = "/json/" + ipStr
			return parsed.String()
		}
	case SourceIPAPIs:
		q := parsed.Query()
		if q.Get("q") == "" {
			q.Set("q", ipStr)
			parsed.RawQuery = q.Encode()
			return parsed.String()
		}
	}
	return rawURL
}

// ParseProviderResponse decodes a response body based on the configured source
// URL, falling back to ippure-compatible parsing for custom endpoints.
func ParseProviderResponse(url string, body []byte, ip netip.Addr, nowNs int64) (*Record, string, error) {
	src := detectSource(url)
	switch src {
	case SourceIPAPIs:
		rec, err := parseIPAPIsResponse(body, ip, nowNs)
		return rec, src, err
	case SourceIPAPI:
		rec, err := parseIPAPIResponse(body, ip, nowNs)
		return rec, src, err
	default:
		rec, err := ParseResponse(body, ip, nowNs)
		if err == nil {
			rec.Sources = []string{src}
		}
		return rec, src, err
	}
}

func parseIPAPIsResponse(body []byte, ip netip.Addr, nowNs int64) (*Record, error) {
	trimmed := strings.TrimSpace(string(body))
	if !strings.HasPrefix(trimmed, "{") {
		return nil, errors.New("invalid_json")
	}
	var resp struct {
		IP           string          `json:"ip"`
		IsDatacenter *bool           `json:"is_datacenter"`
		IsProxy      *bool           `json:"is_proxy"`
		IsVPN        *bool           `json:"is_vpn"`
		IsTor        *bool           `json:"is_tor"`
		IsAbuser     *bool           `json:"is_abuser"`
		IsMobile     *bool           `json:"is_mobile"`
		ASN          json.RawMessage `json:"asn"`
		Company      json.RawMessage `json:"company"`
		Location     *struct {
			CountryCode string `json:"country_code"`
		} `json:"location"`
	}
	if err := json.Unmarshal([]byte(trimmed), &resp); err != nil {
		return nil, errors.New("invalid_json")
	}

	rec := &Record{
		IP:            resolveIP(resp.IP, ip),
		IsProxy:       resp.IsProxy,
		IsVPN:         resp.IsVPN,
		IsTor:         resp.IsTor,
		IsAbuser:      resp.IsAbuser,
		IsMobile:      resp.IsMobile,
		Sources:       []string{SourceIPAPIs},
		CheckedAtNs:   nowNs,
		AttemptedAtNs: nowNs,
	}

	var asnObj struct {
		ASN  uint32 `json:"asn"`
		Org  string `json:"org"`
		Type string `json:"type"`
	}
	var asnType, compType string
	if len(resp.ASN) > 0 && string(resp.ASN) != "null" {
		if err := json.Unmarshal(resp.ASN, &asnObj); err == nil {
			rec.ASN = asnObj.ASN
			rec.ASNOrg = strings.TrimSpace(asnObj.Org)
			asnType = strings.ToLower(strings.TrimSpace(asnObj.Type))
		} else {
			var asnStr string
			if err := json.Unmarshal(resp.ASN, &asnStr); err == nil {
				rec.ASN = parseASNumber(asnStr)
				rec.ASNOrg = strings.TrimSpace(asnStr)
			}
		}
	}
	var compObj struct {
		Name string `json:"name"`
		Type string `json:"type"`
	}
	if len(resp.Company) > 0 && string(resp.Company) != "null" {
		if err := json.Unmarshal(resp.Company, &compObj); err == nil {
			rec.ISP = strings.TrimSpace(compObj.Name)
			compType = strings.ToLower(strings.TrimSpace(compObj.Type))
		} else {
			var compStr string
			if err := json.Unmarshal(resp.Company, &compStr); err == nil {
				rec.ISP = strings.TrimSpace(compStr)
			}
		}
	}
	if resp.Location != nil {
		rec.Country = strings.ToLower(strings.TrimSpace(resp.Location.CountryCode))
	}

	// Derive residential vs datacenter conservatively: non-datacenter alone
	// does not prove a residential ISP (cloud/leased prefixes often report
	// hosting=false).
	switch {
	case (resp.IsDatacenter != nil && *resp.IsDatacenter) || asnType == "hosting" || compType == "hosting":
		f := false
		rec.IsResidential = &f
	case (resp.IsMobile != nil && *resp.IsMobile) || asnType == "isp" || compType == "isp":
		t := true
		rec.IsResidential = &t
	}

	if !rec.HasData() && rec.IsProxy == nil && rec.IsVPN == nil && rec.IsTor == nil && rec.IsAbuser == nil {
		return nil, errors.New("missing_quality_fields")
	}
	return rec, nil
}

func parseIPAPIResponse(body []byte, ip netip.Addr, nowNs int64) (*Record, error) {
	trimmed := strings.TrimSpace(string(body))
	if !strings.HasPrefix(trimmed, "{") {
		return nil, errors.New("invalid_json")
	}
	var resp struct {
		Status      string `json:"status"`
		Message     string `json:"message"`
		Query       string `json:"query"`
		CountryCode string `json:"countryCode"`
		ISP         string `json:"isp"`
		Org         string `json:"org"`
		AS          string `json:"as"`
		Mobile      *bool  `json:"mobile"`
		Proxy       *bool  `json:"proxy"`
		Hosting     *bool  `json:"hosting"`
	}
	if err := json.Unmarshal([]byte(trimmed), &resp); err != nil {
		return nil, errors.New("invalid_json")
	}
	if strings.EqualFold(resp.Status, "fail") {
		msg := strings.TrimSpace(resp.Message)
		if msg == "" {
			msg = "ip_api_fail"
		}
		return nil, errors.New(msg)
	}

	rec := &Record{
		IP:            resolveIP(resp.Query, ip),
		IsProxy:       resp.Proxy,
		IsMobile:      resp.Mobile,
		ISP:           strings.TrimSpace(resp.ISP),
		ASNOrg:        strings.TrimSpace(resp.Org),
		Country:       strings.ToLower(strings.TrimSpace(resp.CountryCode)),
		Sources:       []string{SourceIPAPI},
		CheckedAtNs:   nowNs,
		AttemptedAtNs: nowNs,
	}
	if num := parseASNumber(resp.AS); num != 0 {
		rec.ASN = num
		if rec.ASNOrg == "" {
			rec.ASNOrg = strings.TrimSpace(resp.AS)
		}
	}
	// hosting=true reliably flags datacenter IPs; hosting=false does NOT prove
	// residential (many cloud/VPS and leased prefixes report hosting=false).
	if resp.Hosting != nil && *resp.Hosting {
		f := false
		rec.IsResidential = &f
	} else if resp.Mobile != nil && *resp.Mobile {
		t := true
		rec.IsResidential = &t
	}
	if !rec.HasData() && rec.IsProxy == nil {
		return nil, errors.New("missing_quality_fields")
	}
	return rec, nil
}

func resolveIP(reported string, fallback netip.Addr) string {
	if parsed, err := netip.ParseAddr(strings.TrimSpace(reported)); err == nil && parsed.IsValid() {
		return parsed.Unmap().String()
	}
	if fallback.IsValid() {
		return fallback.Unmap().String()
	}
	return ""
}

func parseASNumber(asField string) uint32 {
	asField = strings.TrimSpace(asField)
	if !strings.HasPrefix(strings.ToUpper(asField), "AS") {
		return 0
	}
	rest := asField[2:]
	if idx := strings.IndexAny(rest, " \t"); idx >= 0 {
		rest = rest[:idx]
	}
	n, err := strconv.ParseUint(rest, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

// mergeRecords merges src into dst with conservative safety semantics suited for
// selecting clean residential IPs:
//   - Risk booleans (IsProxy/IsVPN/IsTor/IsAbuser/IsBroadcast) OR true: any
//     source flagging a risk sticks.
//   - IsResidential AND true: any source identifying datacenter/hosting marks
//     it non-residential.
//   - FraudScore takes the highest (worst) reported score when cross-checking.
//   - Missing metadata fields are filled from secondary sources.
func mergeRecords(dst, src *Record) *Record {
	if dst == nil {
		cp := *src
		cp.Sources = append([]string(nil), src.Sources...)
		return &cp
	}
	if src == nil {
		return dst
	}
	dst.FraudScore = maxIntPtr(dst.FraudScore, src.FraudScore)
	dst.IsBroadcast = orBoolPtr(dst.IsBroadcast, src.IsBroadcast)
	dst.IsResidential = andBoolPtr(dst.IsResidential, src.IsResidential)
	dst.IsProxy = orBoolPtr(dst.IsProxy, src.IsProxy)
	dst.IsVPN = orBoolPtr(dst.IsVPN, src.IsVPN)
	dst.IsTor = orBoolPtr(dst.IsTor, src.IsTor)
	dst.IsAbuser = orBoolPtr(dst.IsAbuser, src.IsAbuser)
	dst.IsMobile = orBoolPtr(dst.IsMobile, src.IsMobile)
	if dst.ASN == 0 && src.ASN != 0 {
		dst.ASN = src.ASN
	}
	if dst.ASNOrg == "" && src.ASNOrg != "" {
		dst.ASNOrg = src.ASNOrg
	}
	if dst.ISP == "" && src.ISP != "" {
		dst.ISP = src.ISP
	}
	if dst.Country == "" && src.Country != "" {
		dst.Country = src.Country
	}
	if src.CheckedAtNs > dst.CheckedAtNs {
		dst.CheckedAtNs = src.CheckedAtNs
	}
	if src.AttemptedAtNs > dst.AttemptedAtNs {
		dst.AttemptedAtNs = src.AttemptedAtNs
	}
	for _, s := range src.Sources {
		if !containsString(dst.Sources, s) {
			dst.Sources = append(dst.Sources, s)
		}
	}
	return dst
}

func maxIntPtr(a, b *int) *int {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	if *b > *a {
		v := *b
		return &v
	}
	v := *a
	return &v
}

func orBoolPtr(a, b *bool) *bool {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	v := *a || *b
	return &v
}

func andBoolPtr(a, b *bool) *bool {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	v := *a && *b
	return &v
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
