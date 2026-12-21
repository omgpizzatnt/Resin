package api

import (
	"net/http"
	"time"

	"github.com/Resinat/Resin/internal/service"
)

// HandleRetryIPQuality handles POST /api/v1/quality/actions/retry-failed.
// It requeues every failed quality lookup immediately.
func HandleRetryIPQuality(cp *service.ControlPlaneService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]any{
			"status":   "ok",
			"requeued": cp.RetryFailedIPQuality(),
		})
	}
}

// HandleSnapshotIPQuality handles GET /api/v1/metrics/snapshots/ip-quality.
// It summarizes every egress IP known to the IP quality lookups.
func HandleSnapshotIPQuality(cp *service.ControlPlaneService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		stats, poolEgressIPs := cp.IPQualityOverview()
		resp := map[string]any{
			"generated_at":    formatTimestamp(time.Now()),
			"ip_quality":      stats,
			"pool_egress_ips": poolEgressIPs,
		}
		if cfg := cp.RuntimeCfg.Load(); cfg != nil {
			resp["source_url"] = cfg.IPQualityURL
			resp["ttl"] = time.Duration(cfg.IPQualityTTL).String()
			resp["qps"] = cfg.IPQualityQPS
		}
		WriteJSON(w, http.StatusOK, resp)
	}
}
