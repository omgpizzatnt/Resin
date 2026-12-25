package quality

import (
	"encoding/json"
	"errors"
	"net/netip"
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
		IP           string `json:"ip"`
		IsDatacenter *bool  `json:"is_datacenter"`
		IsProxy      *bool  `json:"is_proxy"`
		IsVPN        *bool  `json:"is_vpn"`
		IsTor        *bool  `json:"is_tor"`
		IsAbuser     *bool  `json:"is_abuser"`
		IsMobile     *bool  `json:"is_mobile"`
		ASN          *struct {
			ASN  uint32 `json:"asn"`
			Org  string `json:"org"`
			Type string `json:"type"`
		} `json:"asn"`
		Company *struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"company"`
		Location *struct {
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

	if resp.ASN != nil {
		rec.ASN = resp.ASN.ASN
		rec.ASNOrg = strings.TrimSpace(resp.ASN.Org)
	}
	if resp.Company != nil {
		rec.ISP = strings.TrimSpace(resp.Company.Name)
	}
	if resp.Location != nil {
		rec.Country = strings.ToLower(strings.TrimSpace(resp.Location.CountryCode))
	}

	// Derive residential vs datacenter conservatively.
	asnType := ""
	if resp.ASN != nil {
		asnType = strings.ToLower(strings.TrimSpace(resp.ASN.Type))
	}
	compType := ""
	if resp.Company != nil {
		compType = strings.ToLower(strings.TrimSpace(resp.Company.Type))
	}
	switch {
	case (resp.IsDatacenter != nil && *resp.IsDatacenter) || asnType == "hosting" || compType == "hosting":
		f := false
		rec.IsResidential = &f
	case (resp.IsMobile != nil && *resp.IsMobile) || asnType == "isp" || compType == "isp" || (resp.IsDatacenter != nil && !*resp.IsDatacenter):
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
	if resp.Hosting != nil {
		res := !*resp.Hosting
		rec.IsResidential = &res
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
