package api

import (
	"cmp"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Resinat/Resin/internal/model"
	"github.com/Resinat/Resin/internal/service"
)

func nodeTagSortKey(n service.NodeSummary) string {
	if n.DisplayTag != "" {
		return n.DisplayTag
	}
	if len(n.Tags) == 0 {
		return ""
	}
	bestCreated := int64(math.MaxInt64)
	bestTag := ""
	for _, t := range n.Tags {
		if t.SubscriptionCreatedAtNs < bestCreated {
			bestCreated = t.SubscriptionCreatedAtNs
			bestTag = t.Tag
			continue
		}
		if t.SubscriptionCreatedAtNs == bestCreated && (bestTag == "" || t.Tag < bestTag) {
			bestTag = t.Tag
		}
	}
	return bestTag
}

func compareNodeSummaries(sortBy string, a, b service.NodeSummary) int {
	order := 0
	switch sortBy {
	case "created_at":
		order = strings.Compare(a.CreatedAt, b.CreatedAt)
	case "failure_count":
		order = cmp.Compare(a.FailureCount, b.FailureCount)
	case "region":
		order = strings.Compare(a.Region, b.Region)
	default:
		order = strings.Compare(nodeTagSortKey(a), nodeTagSortKey(b))
	}
	if order != 0 {
		return order
	}
	return strings.Compare(a.NodeHash, b.NodeHash)
}

func sortNodeSummaries(nodes []service.NodeSummary, sorting Sorting) {
	slices.SortStableFunc(nodes, func(a, b service.NodeSummary) int {
		return applySortOrder(compareNodeSummaries(sorting.SortBy, a, b), sorting.SortOrder)
	})
}

type nodeListPageResponse struct {
	Items                  []service.NodeSummary `json:"items"`
	Total                  int                   `json:"total"`
	Limit                  int                   `json:"limit"`
	Offset                 int                   `json:"offset"`
	UniqueEgressIPs        int                   `json:"unique_egress_ips"`
	UniqueHealthyEgressIPs int                   `json:"unique_healthy_egress_ips"`
	CollapsedDuplicates    int                   `json:"collapsed_duplicates,omitempty"`
}

func isFiniteLatency(v *float64) bool {
	return v != nil && !math.IsNaN(*v) && !math.IsInf(*v, 0)
}

func isBetterEgressRepresentative(candidate, current service.NodeSummary) bool {
	cHealthy := candidate.IsHealthyAndEnabled()
	curHealthy := current.IsHealthyAndEnabled()
	if cHealthy != curHealthy {
		return cHealthy
	}
	cHasLat := isFiniteLatency(candidate.ReferenceLatencyMs)
	curHasLat := isFiniteLatency(current.ReferenceLatencyMs)
	if cHasLat != curHasLat {
		return cHasLat
	}
	if cHasLat && curHasLat && *candidate.ReferenceLatencyMs != *current.ReferenceLatencyMs {
		return *candidate.ReferenceLatencyMs < *current.ReferenceLatencyMs
	}
	if candidate.FailureCount != current.FailureCount {
		return candidate.FailureCount < current.FailureCount
	}
	if tagCmp := strings.Compare(nodeTagSortKey(candidate), nodeTagSortKey(current)); tagCmp != 0 {
		return tagCmp < 0
	}
	return candidate.NodeHash < current.NodeHash
}

// dedupNodesByFastestEgressIP collapses nodes sharing the same non-empty
// measured egress IP, keeping only the healthiest and lowest-latency node.
// Nodes with an empty egress IP are preserved as-is.
func dedupNodesByFastestEgressIP(nodes []service.NodeSummary) ([]service.NodeSummary, int) {
	if len(nodes) == 0 {
		return nodes, 0
	}
	bestIdxByIP := make(map[string]int, len(nodes))
	countByIP := make(map[string]int, len(nodes))
	out := make([]service.NodeSummary, 0, len(nodes))
	collapsed := 0

	for _, n := range nodes {
		if n.EgressIP == "" {
			out = append(out, n)
			continue
		}
		countByIP[n.EgressIP]++
		idx, seen := bestIdxByIP[n.EgressIP]
		if !seen {
			bestIdxByIP[n.EgressIP] = len(out)
			out = append(out, n)
			continue
		}
		collapsed++
		if isBetterEgressRepresentative(n, out[idx]) {
			out[idx] = n
		}
	}

	for ip, count := range countByIP {
		if count > 1 {
			out[bestIdxByIP[ip]].SameEgressCount = count
		}
	}
	return out, collapsed
}

func countUniqueEgressIPs(nodes []service.NodeSummary) int {
	seen := make(map[string]struct{})
	for _, n := range nodes {
		if n.EgressIP == "" {
			continue
		}
		seen[n.EgressIP] = struct{}{}
	}
	return len(seen)
}

func countUniqueHealthyAndEnabledEgressIPs(nodes []service.NodeSummary) int {
	seen := make(map[string]struct{})
	for _, n := range nodes {
		if n.EgressIP == "" {
			continue
		}
		if !n.IsHealthyAndEnabled() {
			continue
		}
		seen[n.EgressIP] = struct{}{}
	}
	return len(seen)
}

// HandleListNodes returns a handler for GET /api/v1/nodes.
func HandleListNodes(cp *service.ControlPlaneService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		filters := service.NodeFilters{}

		platformID, ok := parseOptionalUUIDQuery(w, r, "platform_id", "platform_id")
		if !ok {
			return
		}
		filters.PlatformID = platformID

		subscriptionID, ok := parseOptionalUUIDQuery(w, r, "subscription_id", "subscription_id")
		if !ok {
			return
		}
		filters.SubscriptionID = subscriptionID

		if v := q.Get("region"); v != "" {
			filters.Region = &v
		}
		if v := q.Get("egress_ip"); v != "" {
			filters.EgressIP = &v
		}
		if v := strings.TrimSpace(q.Get("tag_keyword")); v != "" {
			filters.TagKeyword = &v
		}

		circuitOpen, ok := parseBoolQueryOrWriteInvalid(w, r, "circuit_open")
		if !ok {
			return
		}
		filters.CircuitOpen = circuitOpen

		hasOutbound, ok := parseBoolQueryOrWriteInvalid(w, r, "has_outbound")
		if !ok {
			return
		}
		filters.HasOutbound = hasOutbound

		enabled, ok := parseBoolQueryOrWriteInvalid(w, r, "enabled")
		if !ok {
			return
		}
		filters.Enabled = enabled

		if v := q.Get("probed_since"); v != "" {
			t, err := time.Parse(time.RFC3339Nano, v)
			if err != nil {
				writeInvalidArgument(w, "probed_since: invalid RFC3339 timestamp")
				return
			}
			filters.ProbedSince = &t
		}

		if v, ok := parseBoolQueryOrWriteInvalid(w, r, "ip_quality_checked"); ok {
			filters.IPQualityChecked = v
		} else {
			return
		}
		if v, ok := parseBoolQueryOrWriteInvalid(w, r, "ip_blocked"); ok {
			filters.IPBlocked = v
		} else {
			return
		}

		// IP quality multi-dimension filter: any ip_quality_* parameter
		// enables it; omitted dimensions stay ANY.
		if q.Has("ip_quality_max_fraud_score") || q.Has("ip_quality_ip_type") || q.Has("ip_quality_residential") || q.Has("ip_quality_allow_unknown") {
			qualityFilter := model.IPQualityFilter{
				IPType:      model.IPQualityAny,
				Residential: model.IPQualityAny,
			}
			if v := q.Get("ip_quality_max_fraud_score"); v != "" {
				n, err := strconv.Atoi(v)
				if err != nil || n < 0 || n > 100 {
					writeInvalidArgument(w, "ip_quality_max_fraud_score: integer 0-100 required")
					return
				}
				qualityFilter.MaxFraudScore = n
			}
			if v := q.Get("ip_quality_ip_type"); v != "" {
				switch strings.ToUpper(v) {
				case "ANY":
				case "NATIVE":
					qualityFilter.IPType = model.IPQualityNative
				case "BROADCAST":
					qualityFilter.IPType = model.IPQualityBroadcast
				default:
					writeInvalidArgument(w, "ip_quality_ip_type: must be ANY, NATIVE or BROADCAST")
					return
				}
			}
			if v := q.Get("ip_quality_residential"); v != "" {
				switch strings.ToUpper(v) {
				case "ANY":
				case "RESIDENTIAL":
					qualityFilter.Residential = model.IPQualityResidential
				case "DATACENTER":
					qualityFilter.Residential = model.IPQualityDatacenter
				default:
					writeInvalidArgument(w, "ip_quality_residential: must be ANY, RESIDENTIAL or DATACENTER")
					return
				}
			}
			if v, ok := parseBoolQueryOrWriteInvalid(w, r, "ip_quality_allow_unknown"); ok && v != nil {
				qualityFilter.AllowUnknown = *v
			} else if !ok {
				return
			}
			filters.IPQualityFilter = &qualityFilter
		}

		dedupEgressIP, ok := parseBoolQueryOrWriteInvalid(w, r, "dedup_egress_ip")
		if !ok {
			return
		}

		nodes, err := cp.ListNodes(filters)
		if err != nil {
			writeServiceError(w, err)
			return
		}

		collapsedDuplicates := 0
		if dedupEgressIP != nil && *dedupEgressIP {
			nodes, collapsedDuplicates = dedupNodesByFastestEgressIP(nodes)
		}

		sorting, ok := parseSortingOrWriteInvalid(w, r, []string{"tag", "created_at", "failure_count", "region"}, "tag", "asc")
		if !ok {
			return
		}
		sortNodeSummaries(nodes, sorting)

		pg, ok := parsePaginationOrWriteInvalid(w, r)
		if !ok {
			return
		}
		WriteJSON(w, http.StatusOK, nodeListPageResponse{
			Items:                  PaginateSlice(nodes, pg),
			Total:                  len(nodes),
			Limit:                  pg.Limit,
			Offset:                 pg.Offset,
			UniqueEgressIPs:        countUniqueEgressIPs(nodes),
			UniqueHealthyEgressIPs: countUniqueHealthyAndEnabledEgressIPs(nodes),
			CollapsedDuplicates:    collapsedDuplicates,
		})
	}
}

// HandleGetNode returns a handler for GET /api/v1/nodes/{hash}.
func HandleGetNode(cp *service.ControlPlaneService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hash := PathParam(r, "hash")
		n, err := cp.GetNode(hash)
		if err != nil {
			writeServiceError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, n)
	}
}

// HandleProbeEgress returns a handler for POST /api/v1/nodes/{hash}/actions/probe-egress.
func HandleProbeEgress(cp *service.ControlPlaneService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hash := PathParam(r, "hash")
		result, err := cp.ProbeEgress(hash)
		if err != nil {
			writeServiceError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, result)
	}
}

// HandleProbeQuality returns a handler for POST /api/v1/nodes/{hash}/actions/probe-quality.
func HandleProbeQuality(cp *service.ControlPlaneService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hash := PathParam(r, "hash")
		rec, err := cp.ProbeNodeQuality(hash)
		if err != nil {
			writeServiceError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, rec)
	}
}

// HandleProbeLatency returns a handler for POST /api/v1/nodes/{hash}/actions/probe-latency.
func HandleProbeLatency(cp *service.ControlPlaneService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hash := PathParam(r, "hash")
		result, err := cp.ProbeLatency(hash)
		if err != nil {
			writeServiceError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, result)
	}
}
