package api

import (
	"net/http"

	"github.com/Resinat/Resin/internal/service"
)

// HandleListPlatformDisabledNodes lists nodes auto-disabled on one platform by
// upstream HTTP status codes.
func HandleListPlatformDisabledNodes(cp *service.ControlPlaneService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		platformID := r.PathValue("id")
		records, err := cp.ListPlatformDisabledNodes(platformID)
		if err != nil {
			writeServiceError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]any{"items": records})
	}
}

// HandleEnablePlatformDisabledNode removes a node from one platform's
// status-code auto-disabled set and re-evaluates platform membership.
func HandleEnablePlatformDisabledNode(cp *service.ControlPlaneService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		platformID := r.PathValue("id")
		nodeHash := r.PathValue("hash")
		if err := cp.EnablePlatformDisabledNode(platformID, nodeHash); err != nil {
			writeServiceError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// HandleProbeSavings returns egress-IP leader election probe-suppression stats.
func HandleProbeSavings(cp *service.ControlPlaneService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cp.ProbeMgr == nil {
			WriteJSON(w, http.StatusOK, map[string]int{
				"unique_egress_ips":    0,
				"leaders":              0,
				"suppressed_followers": 0,
			})
			return
		}
		WriteJSON(w, http.StatusOK, cp.ProbeMgr.EgressLeaderStats())
	}
}
