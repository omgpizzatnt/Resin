// Package quality looks up, caches and persists the quality of egress IPs.
// Records are keyed by IP: nodes sharing an egress IP share one record.
package quality

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/Resinat/Resin/internal/node"
	"github.com/Resinat/Resin/internal/scanloop"
	"github.com/puzpuzpuz/xsync/v4"
)

// Status describes how complete the last successful lookup was.
type Status string

const (
	StatusSuccess Status = "success"
	StatusPartial Status = "partial"
	StatusFailed  Status = "failed"
)

const (
	defaultTTL         = 7 * 24 * time.Hour
	defaultFailBackoff = 10 * time.Minute
	defaultConcurrency = 16
	defaultQPS         = 5.0
	defaultFlushEvery  = 5 * time.Second
	defaultQueueCap    = 4096
	// MaxResponseBytes bounds the quality API response; quality payloads are tiny.
	MaxResponseBytes = 8192
)

// Record is the quality of one egress IP. nil data fields mean the source did
// not report that dimension.
type Record struct {
	IP            string   `json:"ip"`
	FraudScore    *int     `json:"fraud_score,omitempty"`
	IsBroadcast   *bool    `json:"is_broadcast,omitempty"`
	IsResidential *bool    `json:"is_residential,omitempty"`
	IsProxy       *bool    `json:"is_proxy,omitempty"`
	IsVPN         *bool    `json:"is_vpn,omitempty"`
	IsTor         *bool    `json:"is_tor,omitempty"`
	IsAbuser      *bool    `json:"is_abuser,omitempty"`
	IsMobile      *bool    `json:"is_mobile,omitempty"`
	ASN           uint32   `json:"asn,omitempty"`
	ASNOrg        string   `json:"asn_org,omitempty"`
	ISP           string   `json:"isp,omitempty"`
	Country       string   `json:"country,omitempty"`
	Sources       []string `json:"sources,omitempty"`
	Status        Status   `json:"status"`
	Reason        string   `json:"reason,omitempty"`
	// CheckedAtNs is the last lookup that returned at least one dimension.
	CheckedAtNs int64 `json:"checked_at_ns"`
	// AttemptedAtNs is updated by every lookup, successful or not.
	AttemptedAtNs int64 `json:"attempted_at_ns"`
}

// HasData reports whether any dimension is known.
func (r *Record) HasData() bool {
	return r != nil && (r.FraudScore != nil || r.IsBroadcast != nil || r.IsResidential != nil ||
		r.IsProxy != nil || r.IsVPN != nil || r.IsTor != nil || r.IsAbuser != nil)
}

// Store persists quality records. A nil Store keeps records in memory only.
type Store interface {
	LoadIPQuality() ([]Record, error)
	PutIPQuality(records []Record) error
}

// Config configures the Manager. Closures read live runtime settings.
type Config struct {
	Enabled     func() bool
	URL         func() string
	TTL         func() time.Duration
	FailBackoff func() time.Duration
	Concurrency func() int
	QPS         func() float64
	// CrossCheck, when true, queries all configured sources (primary +
	// fallbacks) for an egress IP and merges them conservatively. When false,
	// lookups stop after the first source that returns valid data.
	CrossCheck func() bool
	// SkipHosting, when true, skips external quality lookups for egress IPs
	// already classified offline as datacenter/hosting ASNs.
	SkipHosting func(ip netip.Addr) bool
	// RangeEgress visits the egress IP of every pool node together with a
	// node that egresses from it. healthy reports whether that node is
	// currently proven working (outbound ready and not circuit-open); IP
	// quality lookups only run through healthy nodes.
	RangeEgress func(fn func(ip netip.Addr, hash node.Hash, healthy bool) bool) bool
	// Skip, when set and true for an IP, freezes it out of quality
	// lookups (the IP is on the global blocklist).
	Skip func(ip netip.Addr) bool
	// OnChanged fires when the data of an IP's record changes.
	OnChanged func(ip netip.Addr)
	Store     Store
	// Fetch retrieves a quality endpoint through the given node. The URL is
	// used as configured; the endpoint reports the caller's (the node's)
	// egress IP, so no IP parameter is appended.
	Fetch func(hash node.Hash, url string) ([]byte, error)
	// FallbackURLs returns alternative quality sources tried in order when
	// the primary URL fails (or when CrossCheck is enabled).
	FallbackURLs func() []string
}

// Manager schedules rate-limited lookups and serves lock-free reads.
type Manager struct {
	cfg      Config
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
	queue    chan qualityItem
	records  xsync.Map[netip.Addr, *Record]
	pending  xsync.Map[netip.Addr, struct{}]
	dirty    sync.Map // netip.Addr -> struct{}
	rateMu   sync.Mutex
	nextSlot time.Time
	now      func() time.Time
}

// qualityItem pairs an egress IP with a node that can reach the quality
// endpoint from that IP.
type qualityItem struct {
	ip   netip.Addr
	hash node.Hash
}

// NewManager creates a Manager. Call Load, then Start.
func NewManager(cfg Config) *Manager {
	m := &Manager{
		cfg:     cfg,
		stopCh:  make(chan struct{}),
		now:     time.Now,
		queue:   make(chan qualityItem, defaultQueueCap),
		records: *xsync.NewMap[netip.Addr, *Record](),
		pending: *xsync.NewMap[netip.Addr, struct{}](),
	}
	return m
}

// Enabled reports whether lookups can run: the switch is on, at least one
// source URL is configured and a fetcher is wired.
func (m *Manager) Enabled() bool {
	return m.cfg.Enabled != nil && m.cfg.Enabled() && m.cfg.Fetch != nil && len(m.lookupURLs()) > 0
}

// lookupURLs lists the quality sources in try order: primary URL first, then
// the configured fallbacks.
func (m *Manager) lookupURLs() []string {
	var urls []string
	if u := m.currentURL(); u != "" {
		urls = append(urls, u)
	}
	if m.cfg.FallbackURLs != nil {
		for _, u := range m.cfg.FallbackURLs() {
			if u = strings.TrimSpace(u); u != "" {
				urls = append(urls, u)
			}
		}
	}
	return urls
}

func (m *Manager) currentURL() string {
	if m.cfg.URL == nil {
		return ""
	}
	return strings.TrimSpace(m.cfg.URL())
}

// Load restores persisted records.
func (m *Manager) Load() error {
	if m.cfg.Store == nil {
		return nil
	}
	records, err := m.cfg.Store.LoadIPQuality()
	if err != nil {
		return err
	}
	for i := range records {
		if ip, err := netip.ParseAddr(records[i].IP); err == nil {
			rec := records[i]
			// A clean record (no failure reason) must not read as a failed last
			// attempt. Older builds persisted a successful lookup with
			// AttemptedAtNs a few microseconds after CheckedAtNs, which
			// LastAttemptFailed misreads as "the last lookup failed". Clamp it so
			// such records stop counting toward the failure buckets.
			if rec.Reason == "" && rec.AttemptedAtNs > rec.CheckedAtNs {
				rec.AttemptedAtNs = rec.CheckedAtNs
			}
			m.records.Store(ip.Unmap(), &rec)
		}
	}
	return nil
}

// Lookup returns the record of an egress IP, or nil when it has no record.
// A record without data means the lookups so far all failed.
func (m *Manager) Lookup(ip netip.Addr) *Record {
	if rec, ok := m.records.Load(normalizeIP(ip)); ok {
		return rec
	}
	return nil
}

func normalizeIP(ip netip.Addr) netip.Addr {
	if ip.IsValid() {
		return ip.Unmap()
	}
	return ip
}

func (m *Manager) intervals() (ttl, backoff time.Duration) {
	ttl, backoff = defaultTTL, defaultFailBackoff
	if m.cfg.TTL != nil {
		ttl = m.cfg.TTL()
	}
	if m.cfg.FailBackoff != nil {
		backoff = m.cfg.FailBackoff()
	}
	return ttl, backoff
}

// Due reports whether an egress IP needs a lookup: it has no record, its
// last lookup succeeded but the data expired, or its last lookup failed and
// the retry backoff has passed.
func (m *Manager) Due(ip netip.Addr) bool {
	rec := m.Lookup(ip)
	if rec == nil {
		return true
	}
	ttl, backoff := m.intervals()
	now := m.now()
	if rec.AttemptedAtNs > rec.CheckedAtNs {
		// The last lookup failed: retry after the backoff, even if older data
		// is still being served from the record.
		return now.Sub(time.Unix(0, rec.AttemptedAtNs)) >= backoff
	}
	if rec.HasData() {
		return now.Sub(time.Unix(0, rec.CheckedAtNs)) >= ttl
	}
	return now.Sub(time.Unix(0, rec.AttemptedAtNs)) >= backoff
}

// Start launches the scan loop, lookup workers and the persistence flusher.
func (m *Manager) Start() {
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		scanloop.Run(m.stopCh, scanloop.DefaultMinInterval, scanloop.DefaultJitterRange, m.scan)
	}()

	for range m.concurrency() {
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			m.runWorker()
		}()
	}

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.runFlusher()
	}()
}

// Stop waits for in-flight lookups, drops pending ones and flushes records.
func (m *Manager) Stop() {
	m.stopOnce.Do(func() { close(m.stopCh) })
	m.wg.Wait()
	m.flush()
}

// enqueue adds an IP to the lookup queue unless it is already pending.
func (m *Manager) enqueue(item qualityItem) bool {
	ip := normalizeIP(item.ip)
	item.ip = ip
	if _, loaded := m.pending.LoadOrStore(ip, struct{}{}); loaded {
		return false
	}
	select {
	case m.queue <- item:
		return true
	default:
		m.pending.Delete(ip)
		return false
	}
}

// scan enqueues every egress IP that is due for a lookup. An IP shared by
// several nodes is looked up once, through a healthy node; an IP whose nodes
// are all unhealthy is skipped until one of them recovers.
func (m *Manager) scan() {
	if !m.Enabled() || m.cfg.RangeEgress == nil {
		return
	}
	type candidate struct {
		hash    node.Hash
		healthy bool
	}
	candidates := make(map[netip.Addr]candidate)
	m.cfg.RangeEgress(func(ip netip.Addr, hash node.Hash, healthy bool) bool {
		if !ip.IsValid() {
			return true
		}
		ip = normalizeIP(ip)
		cur, seen := candidates[ip]
		if !seen || (!cur.healthy && healthy) {
			candidates[ip] = candidate{hash: hash, healthy: healthy}
		}
		return true
	})
	for ip, c := range candidates {
		if m.cfg.Skip != nil && m.cfg.Skip(ip) {
			continue // frozen on the blocklist: no quality spend
		}
		if m.cfg.SkipHosting != nil && m.cfg.SkipHosting(ip) {
			continue // known datacenter/hosting ASN: save external quality quota
		}
		if c.healthy && m.Due(ip) {
			m.enqueue(qualityItem{ip: ip, hash: c.hash})
		}
	}
}

func (m *Manager) concurrency() int {
	n := defaultConcurrency
	if m.cfg.Concurrency != nil {
		n = m.cfg.Concurrency()
	}
	if n < 1 {
		n = 1
	}
	return n
}

// runWorker consumes the lookup queue, obeying the configured QPS.
func (m *Manager) runWorker() {
	for {
		var item qualityItem
		select {
		case <-m.stopCh:
			return
		case item = <-m.queue:
		}
		if !m.waitRateLimit() {
			return
		}
		m.lookup(item)
		m.pending.Delete(item.ip)
	}
}

// waitRateLimit blocks until the next request slot. The interval is read on
// every call so QPS changes apply without restarting workers. It returns
// false when the manager is stopping.
func (m *Manager) waitRateLimit() bool {
	qps := defaultQPS
	if m.cfg.QPS != nil {
		qps = m.cfg.QPS()
	}
	if qps <= 0 {
		qps = 0.1
	}
	interval := time.Duration(float64(time.Second) / qps)

	m.rateMu.Lock()
	now := time.Now()
	if m.nextSlot.Before(now) {
		m.nextSlot = now
	}
	wait := m.nextSlot.Sub(now)
	m.nextSlot = m.nextSlot.Add(interval)
	m.rateMu.Unlock()

	if wait <= 0 {
		return true
	}
	select {
	case <-m.stopCh:
		return false
	case <-time.After(wait):
		return true
	}
}

// ProbeNow runs a synchronous IP quality lookup for ip through hash, bypassing
// TTL, fail-backoff, and SkipHosting so users can manually retry failed or
// stale entries immediately. Frozen blocklist IPs are still refused.
func (m *Manager) ProbeNow(ip netip.Addr, hash node.Hash) (*Record, error) {
	if !m.Enabled() {
		return nil, errors.New("ip quality detection is disabled")
	}
	ip = normalizeIP(ip)
	if !ip.IsValid() {
		return nil, errors.New("invalid egress IP")
	}
	if m.cfg.Skip != nil && m.cfg.Skip(ip) {
		return nil, errors.New("egress IP is frozen on the blocklist")
	}
	if _, loaded := m.pending.LoadOrStore(ip, struct{}{}); loaded {
		return nil, errors.New("ip quality lookup already in progress for this IP")
	}
	defer m.pending.Delete(ip)
	return m.lookupWithResult(qualityItem{ip: ip, hash: hash})
}

func (m *Manager) lookup(item qualityItem) {
	_, _ = m.lookupWithResult(item)
}

// lookupWithResult fetches one IP through its node. When CrossCheck is enabled,
// it queries each distinct provider family (ippure, ipapi.is, ip-api.com) and
// merges conservatively so proxy/vpn/tor/abuser/hosting flags are caught even
// when a single source misses them.
func (m *Manager) lookupWithResult(item qualityItem) (*Record, error) {
	urls := m.lookupURLs()
	crossCheck := m.cfg.CrossCheck != nil && m.cfg.CrossCheck()
	var merged *Record
	seenFamilies := make(map[string]bool)
	var lastErr error
	var notes []string
	for _, url := range urls {
		family := detectSource(url)
		// In cross-check mode, skip redundant backup URLs for a family that
		// already succeeded (e.g. don't hit both ippure mirrors twice).
		if crossCheck && seenFamilies[family] {
			continue
		}
		reqURL := ResolveQualityURL(url, item.ip)
		body, err := m.cfg.Fetch(item.hash, reqURL)
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", reqURL, err)
			notes = append(notes, lastErr.Error())
			continue
		}
		rec, src, err := ParseProviderResponse(reqURL, body, item.ip, m.now().UnixNano())
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", reqURL, err)
			notes = append(notes, lastErr.Error())
			continue
		}
		if rec.IP != item.ip.String() {
			// The endpoint reported a different IP than the node's egress at
			// scan time (e.g. an IPv4-only source hit by a dual-stack IPv6 node,
			// or split-tunnel routing). Archive the data under the reported IP
			// and keep trying remaining sources that may match item.ip directly.
			if reported, parseErr := netip.ParseAddr(rec.IP); parseErr == nil {
				m.apply(normalizeIP(reported), rec, nil)
				msg := fmt.Sprintf("egress changed during lookup (expected %s, got %s)", item.ip.String(), reported.Unmap().String())
				lastErr = errors.New(msg)
				notes = append(notes, fmt.Sprintf("%s: %s", reqURL, msg))
				continue
			}
		}
		seenFamilies[src] = true
		merged = mergeRecords(merged, rec)
		if !crossCheck {
			if len(notes) > 0 {
				merged.Reason = strings.Join(notes, "; ")
			}
			m.apply(item.ip, merged, nil)
			return m.Lookup(item.ip), nil
		}
	}
	if merged != nil {
		if len(notes) > 0 {
			merged.Reason = strings.Join(notes, "; ")
		}
		m.apply(item.ip, merged, nil)
		return m.Lookup(item.ip), nil
	}
	if lastErr == nil {
		lastErr = errors.New("no quality source configured")
	} else if len(notes) > 1 {
		lastErr = errors.New(strings.Join(notes, "; "))
	}
	m.apply(item.ip, nil, lastErr)
	return m.Lookup(item.ip), lastErr
}

// apply stores a lookup outcome. A failed lookup keeps the last good data and
// only records the attempt, so a flaky source never turns known IPs unknown.
func (m *Manager) apply(ip netip.Addr, fetched *Record, err error) {
	ip = normalizeIP(ip)
	now := m.now().UnixNano()
	prev := m.Lookup(ip)

	next := &Record{IP: ip.String()}
	switch {
	case err != nil:
		// Reason describes the last lookup; Status describes the data served.
		next.Status = StatusFailed
		next.Reason = err.Error()
		next.AttemptedAtNs = now
		if prev.HasData() {
			cp := *prev
			cp.IP = ip.String()
			cp.Reason = err.Error()
			cp.AttemptedAtNs = now
			cp.Sources = append([]string(nil), prev.Sources...)
			next = &cp
		}
	default:
		next.FraudScore = fetched.FraudScore
		next.IsBroadcast = fetched.IsBroadcast
		next.IsResidential = fetched.IsResidential
		next.IsProxy = fetched.IsProxy
		next.IsVPN = fetched.IsVPN
		next.IsTor = fetched.IsTor
		next.IsAbuser = fetched.IsAbuser
		next.IsMobile = fetched.IsMobile
		next.ASN = fetched.ASN
		next.ASNOrg = fetched.ASNOrg
		next.ISP = fetched.ISP
		next.Country = fetched.Country
		next.Sources = append([]string(nil), fetched.Sources...)
		next.Status = StatusPartial
		if next.FraudScore != nil && next.IsBroadcast != nil && next.IsResidential != nil {
			next.Status = StatusSuccess
		} else if fetched.Reason != "" {
			// Retain diagnostic notes on partial records so operators can see
			// why full-score sources failed or mismatched, without marking the
			// attempt as failed in LastAttemptFailed().
			next.Reason = fetched.Reason
		}
		// Both timestamps come from the fetch so a successful attempt never
		// reads as a failed one in LastAttemptFailed.
		next.CheckedAtNs = fetched.CheckedAtNs
		next.AttemptedAtNs = fetched.AttemptedAtNs
	}

	m.records.Store(ip, next)
	m.dirty.Store(ip, struct{}{})
	if m.cfg.OnChanged != nil && !sameData(prev, next) {
		m.cfg.OnChanged(ip)
	}
}

// sameData compares the data dimensions of two records. Records without any
// data carry the same information regardless of status or reason, so failed
// lookups never fire the change hook.
func sameData(a, b *Record) bool {
	if a.HasData() != b.HasData() {
		return false
	}
	if !a.HasData() {
		return true
	}
	eqInt := func(x, y *int) bool {
		if x == nil || y == nil {
			return x == y
		}
		return *x == *y
	}
	eqBool := func(x, y *bool) bool {
		if x == nil || y == nil {
			return x == y
		}
		return *x == *y
	}
	return eqInt(a.FraudScore, b.FraudScore) &&
		eqBool(a.IsBroadcast, b.IsBroadcast) &&
		eqBool(a.IsResidential, b.IsResidential) &&
		eqBool(a.IsProxy, b.IsProxy) &&
		eqBool(a.IsVPN, b.IsVPN) &&
		eqBool(a.IsTor, b.IsTor) &&
		eqBool(a.IsAbuser, b.IsAbuser)
}

// runFlusher periodically writes changed records to the store.
func (m *Manager) runFlusher() {
	ticker := time.NewTicker(defaultFlushEvery)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.flush()
		}
	}
}

// flush writes dirty records to the store. Records that fail to persist stay
// dirty for the next flush.
func (m *Manager) flush() {
	if m.cfg.Store == nil {
		return
	}
	const batchSize = 256
	for {
		batch := make([]Record, 0, batchSize)
		keys := make([]netip.Addr, 0, batchSize)
		m.dirty.Range(func(key, _ any) bool {
			ip := key.(netip.Addr)
			if rec := m.Lookup(ip); rec != nil {
				batch = append(batch, *rec)
				keys = append(keys, ip)
			} else {
				m.dirty.Delete(ip)
			}
			return len(batch) < batchSize
		})
		if len(batch) == 0 {
			return
		}
		if err := m.cfg.Store.PutIPQuality(batch); err != nil {
			log.Printf("[quality] persist %d records: %v", len(batch), err)
			return
		}
		for _, ip := range keys {
			m.dirty.Delete(ip)
		}
		if len(batch) < batchSize {
			return
		}
	}
}

// --- HTTP ---
// ParseResponse decodes an ippure-compatible JSON object:
//
//	{"ip":"1.2.3.4","fraudScore":12,"isBroadcast":false,"isResidential":true}
//
// Missing dimensions stay nil. A response without any dimension is an error.
func ParseResponse(body []byte, ip netip.Addr, nowNs int64) (*Record, error) {
	trimmed := strings.TrimSpace(string(body))
	if !strings.HasPrefix(trimmed, "{") {
		return nil, errors.New("invalid_json")
	}
	var apiResp struct {
		IP             string `json:"ip"`
		FraudScore     *int   `json:"fraudScore"`
		IsBroadcast    *bool  `json:"isBroadcast"`
		IsResidential  *bool  `json:"isResidential"`
		ASN            uint32 `json:"asn"`
		ASOrganization string `json:"asOrganization"`
		CountryCode    string `json:"countryCode"`
	}
	if err := json.Unmarshal([]byte(trimmed), &apiResp); err != nil {
		return nil, errors.New("invalid_json")
	}
	if apiResp.FraudScore == nil && apiResp.IsBroadcast == nil && apiResp.IsResidential == nil {
		return nil, errors.New("missing_quality_fields")
	}
	if apiResp.FraudScore != nil && (*apiResp.FraudScore < 0 || *apiResp.FraudScore > 100) {
		return nil, errors.New("fraud_score out of range")
	}
	recIP := ip.String()
	if parsed, parseErr := netip.ParseAddr(apiResp.IP); parseErr == nil && parsed.IsValid() {
		recIP = parsed.Unmap().String()
	}
	return &Record{
		IP:            recIP,
		FraudScore:    apiResp.FraudScore,
		IsBroadcast:   apiResp.IsBroadcast,
		IsResidential: apiResp.IsResidential,
		ASN:           apiResp.ASN,
		ASNOrg:        strings.TrimSpace(apiResp.ASOrganization),
		Country:       strings.ToLower(strings.TrimSpace(apiResp.CountryCode)),
		CheckedAtNs:   nowNs,
		AttemptedAtNs: nowNs,
	}, nil
}

// Stats summarizes the quality of every egress IP the manager knows about.
type Stats struct {
	Enabled       bool           `json:"enabled"`
	Records       int            `json:"records"`
	WithData      int            `json:"with_data"`
	Success       int            `json:"success"`
	Partial       int            `json:"partial"`
	Failed        int            `json:"failed"`
	Pending       int            `json:"pending"`
	AvgFraudScore *float64       `json:"avg_fraud_score,omitempty"`
	FraudBuckets  map[string]int `json:"fraud_buckets"`
	Native        int            `json:"native"`
	Broadcast     int            `json:"broadcast"`
	Residential   int            `json:"residential"`
	Datacenter    int            `json:"datacenter"`
	ProxyFlagged  int            `json:"proxy_flagged"`
	VPNFlagged    int            `json:"vpn_flagged"`
	TorFlagged    int            `json:"tor_flagged"`
	AbuserFlagged int            `json:"abuser_flagged"`
	// FailureReasons groups the records whose last lookup failed.
	FailureReasons map[string]int `json:"failure_reasons"`
	LastLookupAt   string         `json:"last_lookup_at,omitempty"`
}

// Failure categories shown for records whose last lookup failed.
var FailureReasonKeys = []string{"timeout", "tls", "connection_reset", "egress_changed", "http_status", "other"}

// FailureCategory maps a lookup error to one of FailureReasonKeys.
func FailureCategory(reason string) string {
	switch {
	case strings.Contains(reason, "deadline exceeded") || strings.Contains(reason, "timeout"):
		return "timeout"
	case strings.Contains(reason, "x509:") || strings.Contains(reason, "tls:") || strings.Contains(reason, "certificate"):
		return "tls"
	case strings.Contains(reason, "EOF") || strings.Contains(reason, "connection reset") || strings.Contains(reason, "broken pipe"):
		return "connection_reset"
	case strings.Contains(reason, "egress changed"):
		return "egress_changed"
	case strings.Contains(reason, "unexpected status") || strings.Contains(reason, "status_"):
		return "http_status"
	default:
		return "other"
	}
}

// LastAttemptFailed reports whether the most recent lookup of a record failed.
func (r *Record) LastAttemptFailed() bool {
	return r != nil && r.AttemptedAtNs > r.CheckedAtNs
}

// Fraud score grades, lower being better.
var FraudScoreBuckets = []string{"excellent", "great", "good", "medium", "poor", "very_poor"}

// FraudScoreBucket maps a 0-100 fraud score to its grade.
func FraudScoreBucket(score int) string {
	switch {
	case score <= 10:
		return "excellent"
	case score <= 30:
		return "great"
	case score <= 50:
		return "good"
	case score <= 70:
		return "medium"
	case score <= 89:
		return "poor"
	default:
		return "very_poor"
	}
}

// Snapshot returns the current statistics. When isPoolIP is non-nil, records
// for egress IPs outside the node pool are excluded; they belong to nodes
// that left the pool and are only kept for when those IPs return.
func (m *Manager) Snapshot(isPoolIP func(netip.Addr) bool) Stats {
	out := Stats{Enabled: m.Enabled(), FraudBuckets: make(map[string]int, len(FraudScoreBuckets)), FailureReasons: map[string]int{}}
	for _, b := range FraudScoreBuckets {
		out.FraudBuckets[b] = 0
	}
	for _, k := range FailureReasonKeys {
		out.FailureReasons[k] = 0
	}
	var last, sum int64
	var scored int
	m.records.Range(func(ip netip.Addr, rec *Record) bool {
		if isPoolIP != nil && !isPoolIP(ip) {
			return true
		}
		out.Records++
		if rec.AttemptedAtNs > last {
			last = rec.AttemptedAtNs
		}
		if rec.HasData() {
			out.WithData++
		}
		switch rec.Status {
		case StatusSuccess:
			out.Success++
		case StatusPartial:
			out.Partial++
		}
		if rec.LastAttemptFailed() {
			out.Failed++
			out.FailureReasons[FailureCategory(rec.Reason)]++
		}
		if rec.FraudScore != nil {
			sum += int64(*rec.FraudScore)
			scored++
			out.FraudBuckets[FraudScoreBucket(*rec.FraudScore)]++
		}
		if rec.IsBroadcast != nil {
			if *rec.IsBroadcast {
				out.Broadcast++
			} else {
				out.Native++
			}
		}
		if rec.IsResidential != nil {
			if *rec.IsResidential {
				out.Residential++
			} else {
				out.Datacenter++
			}
		}
		if rec.IsProxy != nil && *rec.IsProxy {
			out.ProxyFlagged++
		}
		if rec.IsVPN != nil && *rec.IsVPN {
			out.VPNFlagged++
		}
		if rec.IsTor != nil && *rec.IsTor {
			out.TorFlagged++
		}
		if rec.IsAbuser != nil && *rec.IsAbuser {
			out.AbuserFlagged++
		}
		return true
	})
	m.pending.Range(func(netip.Addr, struct{}) bool {
		out.Pending++
		return true
	})
	if scored > 0 {
		avg := float64(sum) / float64(scored)
		out.AvgFraudScore = &avg
	}
	if last > 0 {
		out.LastLookupAt = time.Unix(0, last).UTC().Format(time.RFC3339Nano)
	}
	return out
}

// RetryFailed makes every record without data due again, so the next scan
// retries them instead of waiting for the backoff. It returns how many.
func (m *Manager) RetryFailed() int {
	n := 0
	m.records.Range(func(ip netip.Addr, rec *Record) bool {
		if rec.HasData() || rec.AttemptedAtNs == 0 {
			return true
		}
		m.records.Compute(ip, func(current *Record, loaded bool) (*Record, xsync.ComputeOp) {
			if !loaded || current != rec {
				return current, xsync.CancelOp
			}
			reset := *current
			reset.AttemptedAtNs = 0
			return &reset, xsync.UpdateOp
		})
		m.dirty.Store(ip, struct{}{})
		n++
		return true
	})
	return n
}
