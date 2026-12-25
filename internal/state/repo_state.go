package state

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Resinat/Resin/internal/blocklist"
	"github.com/Resinat/Resin/internal/config"
	"github.com/Resinat/Resin/internal/model"
	"github.com/Resinat/Resin/internal/platform"
	"github.com/Resinat/Resin/internal/quality"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// StateRepo wraps state.db and provides transactional CRUD for strong-persist data.
// All writes are serialized by an internal mutex.
type StateRepo struct {
	db *sql.DB
	mu sync.Mutex
}

// newStateRepo creates a StateRepo for the given state.db connection.
func newStateRepo(db *sql.DB) *StateRepo {
	return &StateRepo{db: db}
}

func encodeStringSliceJSON(values []string) (string, error) {
	if values == nil {
		values = []string{}
	}
	data, err := json.Marshal(values)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func decodeStringSliceJSON(raw string) ([]string, error) {
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = []string{}
	}
	return out, nil
}

func encodeIPQualityFilterJSON(f model.IPQualityFilter) (string, error) {
	data, err := json.Marshal(platform.NormalizeIPQualityFilter(f))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func encodeUint32SliceJSON(values []uint32) (string, error) {
	if values == nil {
		values = []uint32{}
	}
	data, err := json.Marshal(values)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func decodeUint32SliceJSON(raw string) ([]uint32, error) {
	var out []uint32
	if strings.TrimSpace(raw) == "" {
		return []uint32{}, nil
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = []uint32{}
	}
	return out, nil
}

func encodeIntSliceJSON(values []int) (string, error) {
	if values == nil {
		values = []int{}
	}
	data, err := json.Marshal(values)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func decodeIntSliceJSON(raw string) ([]int, error) {
	var out []int
	if strings.TrimSpace(raw) == "" {
		return []int{}, nil
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = []int{}
	}
	return out, nil
}

// scanPlatform reads one platform row, including its JSON-encoded filters.
func scanPlatform(row interface{ Scan(dest ...any) error }, p *model.Platform) error {
	var regexFiltersJSON, regionFiltersJSON, ipQualityFilterJSON, asnExcludesJSON, disableStatusJSON string
	var passiveCircuitBreakerDisabled, excludeHosting int
	if err := row.Scan(&p.ID, &p.Name, &p.StickyTTLNs, &regexFiltersJSON,
		&regionFiltersJSON, &p.ReverseProxyMissAction, &p.ReverseProxyEmptyAccountBehavior,
		&p.ReverseProxyFixedAccountHeader, &p.AllocationPolicy, &passiveCircuitBreakerDisabled,
		&ipQualityFilterJSON, &excludeHosting, &asnExcludesJSON, &disableStatusJSON, &p.UpdatedAtNs); err != nil {
		return err
	}
	p.PassiveCircuitBreakerDisabled = passiveCircuitBreakerDisabled != 0
	p.ExcludeHosting = excludeHosting != 0
	regexFilters, err := decodeStringSliceJSON(regexFiltersJSON)
	if err != nil {
		return fmt.Errorf("decode platform %s regex_filters_json: %w", p.ID, err)
	}
	regionFilters, err := decodeStringSliceJSON(regionFiltersJSON)
	if err != nil {
		return fmt.Errorf("decode platform %s region_filters_json: %w", p.ID, err)
	}
	if err := json.Unmarshal([]byte(ipQualityFilterJSON), &p.IPQualityFilter); err != nil {
		return fmt.Errorf("decode platform %s ip_quality_filter_json: %w", p.ID, err)
	}
	if err := platform.ValidateIPQualityFilter(p.IPQualityFilter); err != nil {
		return fmt.Errorf("decode platform %s %w", p.ID, err)
	}
	p.IPQualityFilter = platform.NormalizeIPQualityFilter(p.IPQualityFilter)
	asnExcludes, err := decodeUint32SliceJSON(asnExcludesJSON)
	if err != nil {
		return fmt.Errorf("decode platform %s asn_excludes_json: %w", p.ID, err)
	}
	disableCodes, err := decodeIntSliceJSON(disableStatusJSON)
	if err != nil {
		return fmt.Errorf("decode platform %s disable_on_status_codes_json: %w", p.ID, err)
	}
	p.ASNExcludes = platform.NormalizeASNExcludes(asnExcludes)
	p.DisableOnStatusCodes = platform.NormalizeDisableOnStatusCodes(disableCodes)
	p.RegexFilters = regexFilters
	p.RegionFilters = regionFilters
	return nil
}

// --- system_config ---

// GetSystemConfig loads the runtime config and version from state.db.
// Returns nil config and version 0 if no row exists.
func (r *StateRepo) GetSystemConfig() (*config.RuntimeConfig, int, error) {
	row := r.db.QueryRow("SELECT config_json, version FROM system_config WHERE id = 1")
	var configJSON string
	var version int
	if err := row.Scan(&configJSON, &version); err != nil {
		if err == sql.ErrNoRows {
			return nil, 0, nil
		}
		return nil, 0, fmt.Errorf("scan system_config: %w", err)
	}
	cfg := &config.RuntimeConfig{}
	if err := json.Unmarshal([]byte(configJSON), cfg); err != nil {
		return nil, 0, fmt.Errorf("unmarshal system_config: %w", err)
	}
	return cfg, version, nil
}

// SaveSystemConfig persists the runtime config with the given version.
func (r *StateRepo) SaveSystemConfig(cfg *config.RuntimeConfig, version int, updatedAtNs int64) error {
	data, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal system_config: %w", err)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	_, err = r.db.Exec(`
		INSERT INTO system_config (id, config_json, version, updated_at_ns)
		VALUES (1, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			config_json   = excluded.config_json,
			version       = excluded.version,
			updated_at_ns = excluded.updated_at_ns
	`, string(data), version, updatedAtNs)
	return err
}

// --- platforms ---

// UpsertPlatform inserts or updates a platform by ID.
// If the name collides with a different platform's name, ErrConflict is returned.
func (r *StateRepo) UpsertPlatform(p model.Platform) error {
	p.Name = platform.NormalizePlatformName(p.Name)
	if err := platform.ValidatePlatformName(p.Name); err != nil {
		return fmt.Errorf("platform name: %w", err)
	}

	// Validate strongly-typed filters before persistence.
	if _, err := platform.CompileRegexFilters(p.RegexFilters); err != nil {
		return err
	}
	if err := platform.ValidateRegionFilters(p.RegionFilters); err != nil {
		return err
	}
	if err := platform.ValidateIPQualityFilter(p.IPQualityFilter); err != nil {
		return fmt.Errorf("ip_quality_filter: %w", err)
	}
	p.IPQualityFilter = platform.NormalizeIPQualityFilter(p.IPQualityFilter)
	missAction := platform.NormalizeReverseProxyMissAction(p.ReverseProxyMissAction)
	if missAction == "" {
		return fmt.Errorf("reverse_proxy_miss_action: invalid value %q", p.ReverseProxyMissAction)
	}
	p.ReverseProxyMissAction = string(missAction)
	if !platform.AllocationPolicy(p.AllocationPolicy).IsValid() {
		return fmt.Errorf("allocation_policy: invalid value %q", p.AllocationPolicy)
	}
	behavior := platform.ReverseProxyEmptyAccountBehavior(strings.TrimSpace(p.ReverseProxyEmptyAccountBehavior))
	if behavior == "" {
		behavior = platform.ReverseProxyEmptyAccountBehaviorRandom
	}
	if !behavior.IsValid() {
		return fmt.Errorf("reverse_proxy_empty_account_behavior: invalid value %q", p.ReverseProxyEmptyAccountBehavior)
	}
	p.ReverseProxyEmptyAccountBehavior = string(behavior)
	normalizedFixedHeaders, fixedHeaders, err := platform.NormalizeFixedAccountHeaders(p.ReverseProxyFixedAccountHeader)
	if err != nil {
		return fmt.Errorf("reverse_proxy_fixed_account_header: %w", err)
	}
	p.ReverseProxyFixedAccountHeader = normalizedFixedHeaders
	if behavior == platform.ReverseProxyEmptyAccountBehaviorFixedHeader && len(fixedHeaders) == 0 {
		return fmt.Errorf(
			"reverse_proxy_fixed_account_header: required when reverse_proxy_empty_account_behavior is %s",
			platform.ReverseProxyEmptyAccountBehaviorFixedHeader,
		)
	}
	regexFiltersJSON, err := encodeStringSliceJSON(p.RegexFilters)
	if err != nil {
		return fmt.Errorf("encode platform %s regex_filters: %w", p.ID, err)
	}
	regionFiltersJSON, err := encodeStringSliceJSON(p.RegionFilters)
	if err != nil {
		return fmt.Errorf("encode platform %s region_filters: %w", p.ID, err)
	}
	ipQualityFilterJSON, err := encodeIPQualityFilterJSON(p.IPQualityFilter)
	if err != nil {
		return fmt.Errorf("encode platform %s ip_quality_filter: %w", p.ID, err)
	}
	if err := platform.ValidateASNExcludes(p.ASNExcludes); err != nil {
		return err
	}
	p.ASNExcludes = platform.NormalizeASNExcludes(p.ASNExcludes)
	asnExcludesJSON, err := encodeUint32SliceJSON(p.ASNExcludes)
	if err != nil {
		return fmt.Errorf("encode platform %s asn_excludes: %w", p.ID, err)
	}
	if err := platform.ValidateDisableOnStatusCodes(p.DisableOnStatusCodes); err != nil {
		return err
	}
	p.DisableOnStatusCodes = platform.NormalizeDisableOnStatusCodes(p.DisableOnStatusCodes)
	disableStatusJSON, err := encodeIntSliceJSON(p.DisableOnStatusCodes)
	if err != nil {
		return fmt.Errorf("encode platform %s disable_on_status_codes: %w", p.ID, err)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	_, err = r.db.Exec(`
		INSERT INTO platforms (id, name, sticky_ttl_ns, regex_filters_json, region_filters_json,
		                       reverse_proxy_miss_action, reverse_proxy_empty_account_behavior,
		                       reverse_proxy_fixed_account_header, allocation_policy,
		                       passive_circuit_breaker_disabled, ip_quality_filter_json,
		                       exclude_hosting, asn_excludes_json, disable_on_status_codes_json, updated_at_ns)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name                     = excluded.name,
			sticky_ttl_ns            = excluded.sticky_ttl_ns,
			regex_filters_json       = excluded.regex_filters_json,
			region_filters_json      = excluded.region_filters_json,
			reverse_proxy_miss_action = excluded.reverse_proxy_miss_action,
			reverse_proxy_empty_account_behavior = excluded.reverse_proxy_empty_account_behavior,
			reverse_proxy_fixed_account_header   = excluded.reverse_proxy_fixed_account_header,
			allocation_policy        = excluded.allocation_policy,
			passive_circuit_breaker_disabled = excluded.passive_circuit_breaker_disabled,
			ip_quality_filter_json   = excluded.ip_quality_filter_json,
			exclude_hosting          = excluded.exclude_hosting,
			asn_excludes_json        = excluded.asn_excludes_json,
			disable_on_status_codes_json = excluded.disable_on_status_codes_json,
			updated_at_ns            = excluded.updated_at_ns
		`, p.ID, p.Name, p.StickyTTLNs, regexFiltersJSON, regionFiltersJSON,
		p.ReverseProxyMissAction, p.ReverseProxyEmptyAccountBehavior, p.ReverseProxyFixedAccountHeader,
		p.AllocationPolicy, p.PassiveCircuitBreakerDisabled, ipQualityFilterJSON,
		p.ExcludeHosting, asnExcludesJSON, disableStatusJSON, p.UpdatedAtNs)
	if err != nil {
		if isSQLiteUniqueConstraint(err) {
			return fmt.Errorf("%w: platform name already exists", ErrConflict)
		}
		return err
	}
	return err
}

func isSQLiteUniqueConstraint(err error) bool {
	var sqlErr *sqlite.Error
	if !errors.As(err, &sqlErr) {
		return false
	}
	switch sqlErr.Code() {
	case sqlite3.SQLITE_CONSTRAINT_UNIQUE:
		return true
	}
	return false
}

// DeletePlatform removes a platform by ID.
func (r *StateRepo) DeletePlatform(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	result, err := r.db.Exec("DELETE FROM platforms WHERE id = ?", id)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetPlatformName returns platform name by ID without decoding filter columns.
func (r *StateRepo) GetPlatformName(id string) (string, error) {
	row := r.db.QueryRow(`SELECT name FROM platforms WHERE id = ?`, id)
	var name string
	if err := row.Scan(&name); err != nil {
		if err == sql.ErrNoRows {
			return "", ErrNotFound
		}
		return "", err
	}
	return name, nil
}

// GetPlatform returns one platform by ID.
func (r *StateRepo) GetPlatform(id string) (*model.Platform, error) {
	row := r.db.QueryRow(`SELECT id, name, sticky_ttl_ns, regex_filters_json, region_filters_json,
		reverse_proxy_miss_action, reverse_proxy_empty_account_behavior,
		reverse_proxy_fixed_account_header, allocation_policy,
		passive_circuit_breaker_disabled, ip_quality_filter_json,
		exclude_hosting, asn_excludes_json, disable_on_status_codes_json, updated_at_ns
		FROM platforms WHERE id = ?`, id)

	var p model.Platform
	if err := scanPlatform(row, &p); err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &p, nil
}

// ListPlatforms returns all platforms.
func (r *StateRepo) ListPlatforms() ([]model.Platform, error) {
	rows, err := r.db.Query("SELECT id, name, sticky_ttl_ns, regex_filters_json, region_filters_json, reverse_proxy_miss_action, reverse_proxy_empty_account_behavior, reverse_proxy_fixed_account_header, allocation_policy, passive_circuit_breaker_disabled, ip_quality_filter_json, exclude_hosting, asn_excludes_json, disable_on_status_codes_json, updated_at_ns FROM platforms")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []model.Platform
	for rows.Next() {
		var p model.Platform
		if err := scanPlatform(rows, &p); err != nil {
			return nil, err
		}
		result = append(result, p)
	}
	return result, rows.Err()
}

// --- subscriptions ---

// UpsertSubscription inserts or updates a subscription by ID.
// On update, created_at_ns is preserved (not overwritten).
func (r *StateRepo) UpsertSubscription(s model.Subscription) error {
	if s.ChainProxy && s.ChainRelay {
		return fmt.Errorf("chain_proxy and chain_relay are mutually exclusive")
	}
	// Validate minimum update interval (30 seconds).
	const minInterval = int64(30 * time.Second)
	if s.UpdateIntervalNs < minInterval {
		return fmt.Errorf("update_interval_ns: must be >= %d (30s), got %d", minInterval, s.UpdateIntervalNs)
	}
	if s.SourceType == "" {
		s.SourceType = "remote"
	}
	if s.SourceType != "remote" && s.SourceType != "local" {
		return fmt.Errorf("source_type: must be remote or local, got %q", s.SourceType)
	}
	switch s.DedupMode {
	case "":
		s.DedupMode = model.DedupModeNone
	case model.DedupModeNone, model.DedupModeStrictEndpoint, model.DedupModeEndpoint:
	default:
		return fmt.Errorf("dedup_mode: invalid value %q", s.DedupMode)
	}
	switch s.QualityIPMode {
	case "", model.QualityIPModeAuto:
		s.QualityIPMode = model.QualityIPModeAuto
	case model.QualityIPModePreferV4, model.QualityIPModePreferV6, model.QualityIPModeOnlyV4, model.QualityIPModeOnlyV6:
	default:
		return fmt.Errorf("quality_ip_mode: invalid value %q", s.QualityIPMode)
	}
	if s.DedupMaxPerEndpoint <= 0 {
		s.DedupMaxPerEndpoint = 1
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	_, err := r.db.Exec(`
			INSERT INTO subscriptions (id, name, source_type, url, content, update_interval_ns, enabled,
			                           ephemeral, incremental_alive_nodes, ephemeral_node_evict_delay_ns, created_at_ns, updated_at_ns, chain_proxy, chain_relay, default_routing_disabled,
			                           dedup_mode, dedup_max_per_endpoint, active_probe_disabled, quality_ip_mode)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				name               = excluded.name,
				source_type        = excluded.source_type,
				url                = excluded.url,
				content            = excluded.content,
				update_interval_ns = excluded.update_interval_ns,
				enabled            = excluded.enabled,
				ephemeral          = excluded.ephemeral,
				incremental_alive_nodes = excluded.incremental_alive_nodes,
				chain_proxy = excluded.chain_proxy,
				chain_relay = excluded.chain_relay,
				default_routing_disabled = excluded.default_routing_disabled,
				dedup_mode = excluded.dedup_mode,
				dedup_max_per_endpoint = excluded.dedup_max_per_endpoint,
				active_probe_disabled = excluded.active_probe_disabled,
				quality_ip_mode = excluded.quality_ip_mode,
				ephemeral_node_evict_delay_ns = excluded.ephemeral_node_evict_delay_ns,
				updated_at_ns      = excluded.updated_at_ns
		`, s.ID, s.Name, s.SourceType, s.URL, s.Content, s.UpdateIntervalNs, s.Enabled,
		s.Ephemeral, s.IncrementalAliveNodes, s.EphemeralNodeEvictDelayNs, s.CreatedAtNs, s.UpdatedAtNs, s.ChainProxy, s.ChainRelay, s.DefaultRoutingDisabled,
		s.DedupMode, s.DedupMaxPerEndpoint, s.ActiveProbeDisabled, s.QualityIPMode)
	return err
}

// DeleteSubscription removes a subscription by ID.
func (r *StateRepo) DeleteSubscription(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	result, err := r.db.Exec("DELETE FROM subscriptions WHERE id = ?", id)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListSubscriptions returns all subscriptions.
func (r *StateRepo) ListSubscriptions() ([]model.Subscription, error) {
	rows, err := r.db.Query(`SELECT id, name, source_type, url, content, update_interval_ns, enabled,
		ephemeral, incremental_alive_nodes, ephemeral_node_evict_delay_ns, created_at_ns, updated_at_ns, chain_proxy, chain_relay, default_routing_disabled,
		dedup_mode, dedup_max_per_endpoint, active_probe_disabled, quality_ip_mode FROM subscriptions`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []model.Subscription
	for rows.Next() {
		var s model.Subscription
		if err := rows.Scan(&s.ID, &s.Name, &s.SourceType, &s.URL, &s.Content, &s.UpdateIntervalNs, &s.Enabled,
			&s.Ephemeral, &s.IncrementalAliveNodes, &s.EphemeralNodeEvictDelayNs, &s.CreatedAtNs, &s.UpdatedAtNs, &s.ChainProxy, &s.ChainRelay, &s.DefaultRoutingDisabled,
			&s.DedupMode, &s.DedupMaxPerEndpoint, &s.ActiveProbeDisabled, &s.QualityIPMode); err != nil {
			return nil, err
		}
		if s.SourceType == "" {
			s.SourceType = "remote"
		}
		if s.DedupMode == "" {
			s.DedupMode = model.DedupModeNone
		}
		if s.QualityIPMode == "" {
			s.QualityIPMode = model.QualityIPModeAuto
		}
		if s.DedupMaxPerEndpoint <= 0 {
			s.DedupMaxPerEndpoint = 1
		}
		result = append(result, s)
	}
	return result, rows.Err()
}

// --- endpoints ---

// InsertEndpoint persists a new custom endpoint.
func (r *StateRepo) InsertEndpoint(endpoint model.Endpoint) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	_, err := r.db.Exec(`
		INSERT INTO endpoints (
			id, port, enabled, allow_management, allow_proxy, require_proxy_auth_info,
			allow_http_forward, allow_http_reverse, allow_socks5, created_at_ns, updated_at_ns
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, endpoint.ID, endpoint.Port, endpoint.Enabled, endpoint.AllowManagement, endpoint.AllowProxy,
		endpoint.RequireProxyAuthInfo, endpoint.AllowHTTPForward, endpoint.AllowHTTPReverse,
		endpoint.AllowSOCKS5, endpoint.CreatedAtNs, endpoint.UpdatedAtNs)
	if isSQLiteUniqueConstraint(err) {
		return fmt.Errorf("%w: endpoint id or port already exists", ErrConflict)
	}
	return err
}

// UpdateEndpoint replaces the mutable fields of an existing custom endpoint.
func (r *StateRepo) UpdateEndpoint(endpoint model.Endpoint) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	result, err := r.db.Exec(`
		UPDATE endpoints SET
			port = ?,
			enabled = ?,
			allow_management = ?,
			allow_proxy = ?,
			require_proxy_auth_info = ?,
			allow_http_forward = ?,
			allow_http_reverse = ?,
			allow_socks5 = ?,
			updated_at_ns = ?
		WHERE id = ?
	`, endpoint.Port, endpoint.Enabled, endpoint.AllowManagement, endpoint.AllowProxy,
		endpoint.RequireProxyAuthInfo, endpoint.AllowHTTPForward, endpoint.AllowHTTPReverse,
		endpoint.AllowSOCKS5, endpoint.UpdatedAtNs, endpoint.ID)
	if isSQLiteUniqueConstraint(err) {
		return fmt.Errorf("%w: endpoint port already exists", ErrConflict)
	}
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteEndpoint removes a custom endpoint by ID.
func (r *StateRepo) DeleteEndpoint(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	result, err := r.db.Exec("DELETE FROM endpoints WHERE id = ?", id)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetEndpoint returns one persisted custom endpoint.
func (r *StateRepo) GetEndpoint(id string) (*model.Endpoint, error) {
	row := r.db.QueryRow(`
		SELECT id, port, enabled, allow_management, allow_proxy, require_proxy_auth_info,
		       allow_http_forward, allow_http_reverse, allow_socks5, created_at_ns, updated_at_ns
		FROM endpoints WHERE id = ?
	`, id)
	endpoint, err := scanEndpoint(row.Scan)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &endpoint, nil
}

// ListEndpoints returns all persisted custom endpoints ordered by port.
func (r *StateRepo) ListEndpoints() ([]model.Endpoint, error) {
	rows, err := r.db.Query(`
		SELECT id, port, enabled, allow_management, allow_proxy, require_proxy_auth_info,
		       allow_http_forward, allow_http_reverse, allow_socks5, created_at_ns, updated_at_ns
		FROM endpoints ORDER BY port ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := make([]model.Endpoint, 0)
	for rows.Next() {
		endpoint, scanErr := scanEndpoint(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		result = append(result, endpoint)
	}
	return result, rows.Err()
}

type endpointScanner func(dest ...any) error

func scanEndpoint(scan endpointScanner) (model.Endpoint, error) {
	var endpoint model.Endpoint
	var enabled, allowManagement, allowProxy, requireProxyAuthInfo int
	var allowHTTPForward, allowHTTPReverse, allowSOCKS5 int
	err := scan(
		&endpoint.ID,
		&endpoint.Port,
		&enabled,
		&allowManagement,
		&allowProxy,
		&requireProxyAuthInfo,
		&allowHTTPForward,
		&allowHTTPReverse,
		&allowSOCKS5,
		&endpoint.CreatedAtNs,
		&endpoint.UpdatedAtNs,
	)
	if err != nil {
		return model.Endpoint{}, err
	}
	endpoint.Enabled = enabled != 0
	endpoint.AllowManagement = allowManagement != 0
	endpoint.AllowProxy = allowProxy != 0
	endpoint.RequireProxyAuthInfo = requireProxyAuthInfo != 0
	endpoint.AllowHTTPForward = allowHTTPForward != 0
	endpoint.AllowHTTPReverse = allowHTTPReverse != 0
	endpoint.AllowSOCKS5 = allowSOCKS5 != 0
	return endpoint, nil
}

// --- account_header_rules ---

// EnsureAccountHeaderRule inserts a rule by url_prefix only when it does not
// already exist and reports whether the row was newly created.
func (r *StateRepo) EnsureAccountHeaderRule(rule model.AccountHeaderRule) (bool, error) {
	headersJSON, err := encodeStringSliceJSON(rule.Headers)
	if err != nil {
		return false, fmt.Errorf("encode account header rule %q headers: %w", rule.URLPrefix, err)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	result, err := r.db.Exec(`
		INSERT INTO account_header_rules (url_prefix, headers_json, updated_at_ns)
		VALUES (?, ?, ?)
		ON CONFLICT(url_prefix) DO NOTHING
	`, rule.URLPrefix, headersJSON, rule.UpdatedAtNs)
	if err != nil {
		return false, err
	}
	n, _ := result.RowsAffected()
	return n > 0, nil
}

// UpsertAccountHeaderRuleWithCreated inserts or updates a rule by url_prefix and
// reports whether the row was newly created.
func (r *StateRepo) UpsertAccountHeaderRuleWithCreated(rule model.AccountHeaderRule) (bool, error) {
	headersJSON, err := encodeStringSliceJSON(rule.Headers)
	if err != nil {
		return false, fmt.Errorf("encode account header rule %q headers: %w", rule.URLPrefix, err)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	tx, err := r.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	insertRes, err := tx.Exec(`
		INSERT INTO account_header_rules (url_prefix, headers_json, updated_at_ns)
		VALUES (?, ?, ?)
		ON CONFLICT(url_prefix) DO NOTHING
	`, rule.URLPrefix, headersJSON, rule.UpdatedAtNs)
	if err != nil {
		return false, err
	}

	inserted := false
	if n, _ := insertRes.RowsAffected(); n > 0 {
		inserted = true
	} else {
		// Existing row: apply update path.
		if _, err := tx.Exec(`
				UPDATE account_header_rules
				SET headers_json = ?, updated_at_ns = ?
				WHERE url_prefix = ?
			`, headersJSON, rule.UpdatedAtNs, rule.URLPrefix); err != nil {
			return false, err
		}
	}

	if err := tx.Commit(); err != nil {
		return false, err
	}
	return inserted, nil
}

// DeleteAccountHeaderRule removes a rule by url_prefix.
func (r *StateRepo) DeleteAccountHeaderRule(prefix string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	result, err := r.db.Exec("DELETE FROM account_header_rules WHERE url_prefix = ?", prefix)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListAccountHeaderRules returns all rules.
func (r *StateRepo) ListAccountHeaderRules() ([]model.AccountHeaderRule, error) {
	rows, err := r.db.Query("SELECT url_prefix, headers_json, updated_at_ns FROM account_header_rules")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []model.AccountHeaderRule
	for rows.Next() {
		var rule model.AccountHeaderRule
		var headersJSON string
		if err := rows.Scan(&rule.URLPrefix, &headersJSON, &rule.UpdatedAtNs); err != nil {
			return nil, err
		}
		headers, err := decodeStringSliceJSON(headersJSON)
		if err != nil {
			return nil, fmt.Errorf("decode account header rule %q headers_json: %w", rule.URLPrefix, err)
		}
		rule.Headers = headers
		result = append(result, rule)
	}
	return result, rows.Err()
}

// --- ip_quality ---

// LoadIPQuality reads every persisted IP quality record. Malformed rows are
// skipped; their IPs are looked up again.
func (r *StateRepo) LoadIPQuality() ([]quality.Record, error) {
	rows, err := r.db.Query("SELECT record_json FROM ip_quality")
	if err != nil {
		return nil, fmt.Errorf("load ip_quality: %w", err)
	}
	defer rows.Close()
	var out []quality.Record
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("scan ip_quality: %w", err)
		}
		var rec quality.Record
		if err := json.Unmarshal([]byte(raw), &rec); err != nil {
			continue
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// --- ip_blocklist ---

// LoadIPBlocklist reads every blocked egress IP.
func (r *StateRepo) LoadIPBlocklist() ([]blocklist.Entry, error) {
	rows, err := r.db.Query("SELECT ip, source, blocked_at_ns FROM ip_blocklist")
	if err != nil {
		return nil, fmt.Errorf("load ip_blocklist: %w", err)
	}
	defer rows.Close()
	var out []blocklist.Entry
	for rows.Next() {
		var row blocklist.Entry
		if err := rows.Scan(&row.IP, &row.Source, &row.BlockedAtNs); err != nil {
			return nil, fmt.Errorf("scan ip_blocklist: %w", err)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// PutIPBlocklist upserts blocked IPs; pre-existing rows keep their original
// source and timestamp.
func (r *StateRepo) PutIPBlocklist(entries []blocklist.Entry) error {
	if len(entries) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	tx, err := r.db.Begin()
	if err != nil {
		return fmt.Errorf("put ip_blocklist: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare(`INSERT INTO ip_blocklist (ip, source, blocked_at_ns) VALUES (?, ?, ?)
		ON CONFLICT(ip) DO NOTHING`)
	if err != nil {
		return fmt.Errorf("put ip_blocklist: %w", err)
	}
	defer stmt.Close()
	for i := range entries {
		if _, err := stmt.Exec(entries[i].IP, entries[i].Source, entries[i].BlockedAtNs); err != nil {
			return fmt.Errorf("put ip_blocklist: %w", err)
		}
	}
	return tx.Commit()
}

// DeleteIPBlocklist removes blocked IPs and reports how many were removed.
func (r *StateRepo) DeleteIPBlocklist(ips []string) (int, error) {
	if len(ips) == 0 {
		return 0, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	tx, err := r.db.Begin()
	if err != nil {
		return 0, fmt.Errorf("delete ip_blocklist: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare("DELETE FROM ip_blocklist WHERE ip = ?")
	if err != nil {
		return 0, fmt.Errorf("delete ip_blocklist: %w", err)
	}
	defer stmt.Close()
	removed := 0
	for _, ip := range ips {
		res, err := stmt.Exec(ip)
		if err != nil {
			return 0, fmt.Errorf("delete ip_blocklist: %w", err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			removed += int(n)
		}
	}
	return removed, tx.Commit()
}

// PutIPQuality upserts a batch of IP quality records.
func (r *StateRepo) PutIPQuality(records []quality.Record) error {
	if len(records) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	tx, err := r.db.Begin()
	if err != nil {
		return fmt.Errorf("put ip_quality: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare(`INSERT INTO ip_quality (ip, record_json, updated_at_ns) VALUES (?, ?, ?)
		ON CONFLICT(ip) DO UPDATE SET record_json = excluded.record_json, updated_at_ns = excluded.updated_at_ns`)
	if err != nil {
		return fmt.Errorf("put ip_quality: %w", err)
	}
	defer stmt.Close()
	now := time.Now().UnixNano()
	for i := range records {
		data, err := json.Marshal(records[i])
		if err != nil {
			return fmt.Errorf("put ip_quality: %w", err)
		}
		if _, err := stmt.Exec(records[i].IP, string(data), now); err != nil {
			return fmt.Errorf("put ip_quality: %w", err)
		}
	}
	return tx.Commit()
}
