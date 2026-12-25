package platform

// AllocationPolicy controls how routing picks a node among routable candidates.
type AllocationPolicy string

const (
	AllocationPolicyBalanced         AllocationPolicy = "BALANCED"
	AllocationPolicyPreferLowLatency AllocationPolicy = "PREFER_LOW_LATENCY"
	AllocationPolicyPreferIdleIP     AllocationPolicy = "PREFER_IDLE_IP"
	// Unique-egress-IP policies (ported from wangzheuser/Resin): select one
	// distinct egress IP bucket first so duplicate disguised nodes sharing an
	// exit IP never gain extra lottery weight, then pick the fastest node inside
	// that bucket.
	AllocationPolicyPreferUnusedIP   AllocationPolicy = "PREFER_UNUSED_IP"
	AllocationPolicyRoundRobinIP     AllocationPolicy = "ROUND_ROBIN_IP"
	AllocationPolicyRandomIP         AllocationPolicy = "RANDOM_IP"
	AllocationPolicyLeastConnections AllocationPolicy = "LEAST_CONNECTIONS"
)

// ParseAllocationPolicy parses a policy string, falling back to BALANCED.
func ParseAllocationPolicy(raw string) AllocationPolicy {
	p := AllocationPolicy(raw)
	if p.IsValid() {
		return p
	}
	return AllocationPolicyBalanced
}

// IsValid reports whether p is a recognized allocation policy.
func (p AllocationPolicy) IsValid() bool {
	switch p {
	case AllocationPolicyBalanced,
		AllocationPolicyPreferLowLatency,
		AllocationPolicyPreferIdleIP,
		AllocationPolicyPreferUnusedIP,
		AllocationPolicyRoundRobinIP,
		AllocationPolicyRandomIP,
		AllocationPolicyLeastConnections:
		return true
	default:
		return false
	}
}

// ByIP reports whether p selects an independent egress IP bucket before
// choosing a node path inside that bucket.
func (p AllocationPolicy) ByIP() bool {
	switch p {
	case AllocationPolicyPreferUnusedIP,
		AllocationPolicyRoundRobinIP,
		AllocationPolicyRandomIP,
		AllocationPolicyLeastConnections:
		return true
	default:
		return false
	}
}
