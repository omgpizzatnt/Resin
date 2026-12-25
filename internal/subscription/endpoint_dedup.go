package subscription

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Resinat/Resin/internal/model"
)

// NormalizeDedupMode normalizes empty or unknown modes to DedupModeNone.
func NormalizeDedupMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case model.DedupModeStrictEndpoint:
		return model.DedupModeStrictEndpoint
	case model.DedupModeEndpoint:
		return model.DedupModeEndpoint
	default:
		return model.DedupModeNone
	}
}

// ValidateDedupMode checks whether mode is a supported endpoint dedup mode.
func ValidateDedupMode(mode string) error {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", model.DedupModeNone, model.DedupModeStrictEndpoint, model.DedupModeEndpoint:
		return nil
	default:
		return fmt.Errorf("dedup_mode: invalid value %q (allowed: none, strict_endpoint, endpoint)", mode)
	}
}

// DedupByEndpoint collapses parsed subscription nodes that share the same
// backend endpoint fingerprint, keeping at most maxPerEndpoint entries per
// fingerprint. It returns the kept slice (preserving original order) and the
// count of dropped duplicate entries.
//
// Modes:
//   - "none": no endpoint deduplication (upstream behavior).
//   - "strict_endpoint": collapses nodes with identical (type, server, port,
//     auth credentials, transport.type, transport.path), ignoring TLS/SNI/Host/
//     ALPN/uTLS/reality short_id/remarks tweaks.
//   - "endpoint": collapses nodes with identical (type, server, port, auth
//     credentials), ignoring all transport and TLS disguise parameters.
func DedupByEndpoint(nodes []ParsedNode, mode string, maxPerEndpoint int) ([]ParsedNode, int) {
	mode = NormalizeDedupMode(mode)
	if mode == model.DedupModeNone || len(nodes) == 0 {
		return nodes, 0
	}
	if maxPerEndpoint <= 0 {
		maxPerEndpoint = 1
	}

	counts := make(map[string]int, len(nodes))
	kept := make([]ParsedNode, 0, len(nodes))
	dropped := 0

	for _, n := range nodes {
		fp, ok := EndpointFingerprint(n.RawOptions, mode)
		if !ok {
			kept = append(kept, n)
			continue
		}
		if counts[fp] >= maxPerEndpoint {
			dropped++
			continue
		}
		counts[fp]++
		kept = append(kept, n)
	}
	return kept, dropped
}

// EndpointFingerprint computes a deterministic fingerprint ignoring pure
// camouflage/disguise fields. Returns ok=false if the raw JSON cannot be
// parsed or lacks server/type fields (so unparseable entries are never dropped).
func EndpointFingerprint(raw []byte, mode string) (string, bool) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", false
	}

	typ := lowerString(m["type"])
	server := lowerString(m["server"])
	port := fmt.Sprint(m["server_port"])
	if typ == "" || server == "" || port == "" || port == "<nil>" {
		// WireGuard and similar configs use peers/local_address rather than server/port.
		return "", false
	}

	parts := []string{
		"t=" + typ,
		"s=" + server,
		"p=" + port,
	}

	// Include identity/credential fields so distinct accounts on the same
	// shared gateway server are never conflated.
	for _, key := range []string{"uuid", "password", "method", "username", "auth_str", "auth", "alter_id", "security", "up_mbps", "down_mbps"} {
		if v, exists := m[key]; exists && v != nil {
			s := strings.TrimSpace(fmt.Sprint(v))
			if s != "" && s != "0" {
				parts = append(parts, key+"="+s)
			}
		}
	}

	if mode == model.DedupModeStrictEndpoint {
		if tr, ok := m["transport"].(map[string]any); ok {
			if trType := lowerString(tr["type"]); trType != "" {
				parts = append(parts, "tr="+trType)
			}
			if trPath := strings.TrimSpace(asString(tr["path"])); trPath != "" {
				parts = append(parts, "path="+trPath)
			}
			if svc := strings.TrimSpace(asString(tr["service_name"])); svc != "" {
				parts = append(parts, "svc="+svc)
			}
		}
		if netName := lowerString(m["network"]); netName != "" {
			parts = append(parts, "net="+netName)
		}
	}

	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return fmt.Sprintf("%x", sum[:16]), true
}

func lowerString(v any) string {
	return strings.ToLower(strings.TrimSpace(asString(v)))
}

func asString(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}
