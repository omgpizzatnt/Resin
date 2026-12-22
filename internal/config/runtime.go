package config

import "time"

// RuntimeConfig holds all hot-updatable global settings.
// These are persisted in the database and served via GET /system/config.
type RuntimeConfig struct {
	// Request log
	RequestLogEnabled                  bool `json:"request_log_enabled"`
	ReverseProxyLogDetailEnabled       bool `json:"reverse_proxy_log_detail_enabled"`
	ReverseProxyLogReqHeadersMaxBytes  int  `json:"reverse_proxy_log_req_headers_max_bytes"`
	ReverseProxyLogReqBodyMaxBytes     int  `json:"reverse_proxy_log_req_body_max_bytes"`
	ReverseProxyLogRespHeadersMaxBytes int  `json:"reverse_proxy_log_resp_headers_max_bytes"`
	ReverseProxyLogRespBodyMaxBytes    int  `json:"reverse_proxy_log_resp_body_max_bytes"`

	// Health check
	MaxConsecutiveFailures          int      `json:"max_consecutive_failures"`
	MaxLatencyTestInterval          Duration `json:"max_latency_test_interval"`
	MaxAuthorityLatencyTestInterval Duration `json:"max_authority_latency_test_interval"`
	MaxEgressTestInterval           Duration `json:"max_egress_test_interval"`
	// CircuitNoEgressDisableAfter disables nodes that have stayed
	// circuit-open for at least this long without a known egress IP.
	// Zero disables the auto-disable sweep.
	CircuitNoEgressDisableAfter Duration `json:"circuit_no_egress_disable_after"`

	// Probe
	LatencyTestURL     string   `json:"latency_test_url"`
	LatencyAuthorities []string `json:"latency_authorities"`

	// IP quality
	IPQualityEnabled bool   `json:"ip_quality_enabled"`
	IPQualityURL     string `json:"ip_quality_url"`
	// Alternative ippure-compatible sources tried in order when the primary
	// URL fails for a node.
	IPQualityFallbackURLs []string `json:"ip_quality_fallback_urls"`
	IPQualityTTL          Duration `json:"ip_quality_ttl"`
	IPQualityFailBackoff  Duration `json:"ip_quality_fail_backoff"`
	IPQualityConcurrency  int      `json:"ip_quality_concurrency"`
	IPQualityQPS          float64  `json:"ip_quality_qps"`
	IPQualityTimeout      Duration `json:"ip_quality_timeout"`

	// P2C
	P2CLatencyWindow   Duration `json:"p2c_latency_window"`
	LatencyDecayWindow Duration `json:"latency_decay_window"`

	// Persistence
	CacheFlushInterval       Duration `json:"cache_flush_interval"`
	CacheFlushDirtyThreshold int      `json:"cache_flush_dirty_threshold"`
}

// NewDefaultRuntimeConfig returns a RuntimeConfig populated with the default
// values specified in DESIGN.md §运行时全局设置项.
func NewDefaultRuntimeConfig() *RuntimeConfig {
	return &RuntimeConfig{
		RequestLogEnabled:                  true,
		ReverseProxyLogDetailEnabled:       false,
		ReverseProxyLogReqHeadersMaxBytes:  4096,
		ReverseProxyLogReqBodyMaxBytes:     1024,
		ReverseProxyLogRespHeadersMaxBytes: 1024,
		ReverseProxyLogRespBodyMaxBytes:    1024,

		MaxConsecutiveFailures:          3,
		MaxLatencyTestInterval:          Duration(1 * time.Hour),
		MaxAuthorityLatencyTestInterval: Duration(3 * time.Hour),
		MaxEgressTestInterval:           Duration(24 * time.Hour),
		CircuitNoEgressDisableAfter:     Duration(30 * time.Minute),

		LatencyTestURL:     "https://www.gstatic.com/generate_204",
		LatencyAuthorities: []string{"gstatic.com", "google.com", "cloudflare.com", "github.com"},

		IPQualityEnabled:      true,
		IPQualityURL:          DefaultIPQualityURL,
		IPQualityFallbackURLs: []string{DefaultIPQualityFallbackURL},
		IPQualityTTL:          Duration(7 * 24 * time.Hour),
		IPQualityFailBackoff:  Duration(10 * time.Minute),
		IPQualityConcurrency:  16,
		IPQualityQPS:          5,
		IPQualityTimeout:      Duration(15 * time.Second),

		P2CLatencyWindow:   Duration(10 * time.Minute),
		LatencyDecayWindow: Duration(10 * time.Minute),

		CacheFlushInterval:       Duration(5 * time.Minute),
		CacheFlushDirtyThreshold: 1000,
	}
}

// DefaultIPQualityURL is the built-in ippure-compatible quality source. It
// reports the caller's egress IP, so lookups run through the nodes themselves.
// It is a third-party service and can be replaced in the system settings.
const DefaultIPQualityURL = "https://my.123169.xyz/v1/info"

// DefaultIPQualityFallbackURL is the alternative source tried when the
// primary one fails for a node.
const DefaultIPQualityFallbackURL = "https://my.ippure.com/v1/info"

// FillIPQualityDefaults restores the IP quality defaults of a config persisted
// before those settings existed. It only acts when every numeric setting is
// zero, which no valid config can be.
func FillIPQualityDefaults(cfg *RuntimeConfig) {
	if cfg == nil {
		return
	}
	// nil means the config was persisted before the field existed; an explicit
	// empty list (user cleared the sources) is preserved.
	if cfg.IPQualityFallbackURLs == nil {
		cfg.IPQualityFallbackURLs = append([]string(nil), NewDefaultRuntimeConfig().IPQualityFallbackURLs...)
	}
	if cfg.IPQualityTTL != 0 || cfg.IPQualityConcurrency != 0 || cfg.IPQualityQPS != 0 {
		return
	}
	def := NewDefaultRuntimeConfig()
	cfg.IPQualityEnabled = def.IPQualityEnabled
	if cfg.IPQualityURL == "" {
		cfg.IPQualityURL = def.IPQualityURL
	}
	if len(cfg.IPQualityFallbackURLs) == 0 {
		cfg.IPQualityFallbackURLs = append([]string(nil), def.IPQualityFallbackURLs...)
	}
	cfg.IPQualityTTL = def.IPQualityTTL
	cfg.IPQualityFailBackoff = def.IPQualityFailBackoff
	cfg.IPQualityConcurrency = def.IPQualityConcurrency
	cfg.IPQualityQPS = def.IPQualityQPS
	cfg.IPQualityTimeout = def.IPQualityTimeout
}
