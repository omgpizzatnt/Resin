package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/Resinat/Resin/internal/service"
)

// parseIPBlocklistFilters reads the blocklist filter query parameters.
// Every parameter is optional; omitted parameters leave the dimension open.
func parseIPBlocklistFilters(w http.ResponseWriter, r *http.Request) (service.IPBlocklistFilters, bool) {
	q := r.URL.Query()
	var filters service.IPBlocklistFilters
	if v := q.Get("subscription_id"); v != "" {
		filters.SubscriptionID = v
	}
	if v := q.Get("region"); v != "" {
		filters.Region = strings.ToUpper(strings.TrimSpace(v))
		if len(filters.Region) != 2 {
			writeInvalidArgument(w, "region: two-letter country code required")
			return filters, false
		}
	}
	for _, key := range []string{"fraud_score_min", "fraud_score_max"} {
		v := q.Get(key)
		if v == "" {
			continue
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 100 {
			writeInvalidArgument(w, key+": integer 0-100 required")
			return filters, false
		}
		if key == "fraud_score_min" {
			filters.FraudScoreMin = &n
		} else {
			filters.FraudScoreMax = &n
		}
	}
	if v := q.Get("status"); v != "" {
		filters.Status = v
	}
	if v := q.Get("ip_type"); v != "" {
		filters.IPType = strings.ToUpper(v)
	}
	if v := q.Get("residential"); v != "" {
		filters.Residential = strings.ToUpper(v)
	}
	return filters, true
}

// HandleListIPBlocklist handles GET /api/v1/ip-blocklist.
// Optional filters: subscription_id, region, fraud_score_min, fraud_score_max,
// status, ip_type, residential.
func HandleListIPBlocklist(cp *service.ControlPlaneService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filters, ok := parseIPBlocklistFilters(w, r)
		if !ok {
			return
		}
		items, err := cp.ListIPBlocklistFiltered(filters)
		if err != nil {
			writeServiceError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]any{
			"items": items,
			"total": len(items),
		})
	}
}

// blockIPsRequest is the body of POST /api/v1/ip-blocklist:bulk.
// Every dimension is opt-in: a zero-value request blocks nothing.
type blockIPsRequest struct {
	Timeouts      *bool    `json:"timeouts"`
	CircuitOpen   *bool    `json:"circuit_open"`
	BadQuality    *bool    `json:"bad_quality"`
	MinFraudScore int      `json:"min_fraud_score"`
	Untested      *bool    `json:"untested"`
	ManualIPs     []string `json:"manual_ips"`
}

func (req blockIPsRequest) criteria() service.BlockIPCriteria {
	criteria := service.BlockIPCriteria{
		MinFraudScore: req.MinFraudScore,
		ManualIPs:     req.ManualIPs,
	}
	if req.Timeouts != nil {
		criteria.Timeouts = *req.Timeouts
	}
	if req.CircuitOpen != nil {
		criteria.CircuitOpen = *req.CircuitOpen
	}
	if req.BadQuality != nil {
		criteria.BadQuality = *req.BadQuality
	}
	if req.Untested != nil {
		criteria.Untested = *req.Untested
	}
	return criteria
}

// HandleBlockIPs handles POST /api/v1/ip-blocklist:bulk.
func HandleBlockIPs(cp *service.ControlPlaneService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req blockIPsRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeDecodeBodyError(w, err)
			return
		}
		result, err := cp.BlockIPs(req.criteria())
		if err != nil {
			writeServiceError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, result)
	}
}

// HandleUnblockIPs handles POST /api/v1/ip-blocklist:unblock.
func HandleUnblockIPs(cp *service.ControlPlaneService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			IPs []string `json:"ips"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err.Error() != "EOF" {
			writeDecodeBodyError(w, err)
			return
		}
		removed, err := cp.UnblockIPs(req.IPs)
		if err != nil {
			writeServiceError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"removed": removed,
		})
	}
}
