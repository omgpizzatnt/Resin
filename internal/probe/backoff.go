package probe

import (
	"strings"
	"time"

	"github.com/Resinat/Resin/internal/node"
)

const (
	defaultBackoffMaxFailures = 3
	maxBackoffMultiplier      = 64
	maxBackoffCeiling         = 7 * 24 * time.Hour
)

// isPermanentProbeError reports errors that retrying shortly will not fix
// (invalid config, unsupported protocol, auth failure, bad credentials).
func isPermanentProbeError(msg string) bool {
	if msg == "" {
		return false
	}
	lower := strings.ToLower(msg)
	for _, needle := range []string{
		"invalid ",
		"unsupported ",
		"unknown protocol",
		"missing ",
		"malformed ",
		"authentication failed",
		"bad password",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// backoffProbeInterval scales base up exponentially once a node exceeds the
// failure threshold, capping dead nodes at min(base*64, 7d) so junk nodes stop
// hammering probe workers (adapted from jackronrau/Resin and wxh6667/Resin).
func backoffProbeInterval(base time.Duration, entry *node.NodeEntry, maxFailures int) time.Duration {
	if base <= 0 || entry == nil {
		return base
	}
	if maxFailures <= 0 {
		maxFailures = defaultBackoffMaxFailures
	}
	failures := int(entry.FailureCount.Load())
	if failures < maxFailures {
		return base
	}
	ceiling := base * maxBackoffMultiplier
	if base > maxBackoffCeiling/maxBackoffMultiplier {
		ceiling = maxBackoffCeiling
	}
	if ceiling > maxBackoffCeiling {
		ceiling = maxBackoffCeiling
	}
	if isPermanentProbeError(entry.GetLastError()) {
		return ceiling
	}
	shift := failures - maxFailures
	if shift >= 6 {
		return ceiling
	}
	scaled := base
	for i := 0; i < shift; i++ {
		if scaled >= ceiling/2 {
			return ceiling
		}
		scaled *= 2
	}
	if scaled > ceiling {
		return ceiling
	}
	return scaled
}
