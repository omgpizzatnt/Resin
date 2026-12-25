export type NodeTag = {
  subscription_id: string;
  subscription_name: string;
  tag: string;
};

export type NodeSummary = {
  node_hash: string;
  created_at: string;
  enabled: boolean;
  display_tag?: string;
  chain_proxy: boolean;
  relay_node_hash?: string;
  relay_node_tag?: string;
  has_outbound: boolean;
  last_error?: string;
  circuit_open_since?: string;
  failure_count: number;
  egress_ip?: string;
  egress_asn?: number;
  egress_asn_org?: string;
  egress_is_hosting?: boolean;
  reference_latency_ms?: number;
  region?: string;
  last_egress_update?: string;
  last_latency_probe_attempt?: string;
  last_authority_latency_probe_attempt?: string;
  last_egress_update_attempt?: string;
  fraud_score?: number;
  is_broadcast?: boolean;
  is_residential?: boolean;
  is_proxy?: boolean;
  is_vpn?: boolean;
  is_tor?: boolean;
  is_abuser?: boolean;
  is_mobile?: boolean;
  quality_sources?: string[];
  ip_quality_status?: string;
  ip_quality_checked_at?: string;
  ip_quality_failure_reason?: string;
  ip_egress_blocked?: boolean;
  same_egress_count?: number;
  tags: NodeTag[];
};

export type PageResponse<T> = {
  items: T[];
  total: number;
  limit: number;
  offset: number;
  unique_egress_ips: number;
  unique_healthy_egress_ips: number;
  collapsed_duplicates?: number;
};

export type NodeSortBy = "tag" | "created_at" | "failure_count" | "region";
export type SortOrder = "asc" | "desc";

export type NodeListFilters = {
  platform_id?: string;
  subscription_id?: string;
  tag_keyword?: string;
  region?: string;
  egress_ip?: string;
  probed_since?: string;
  enabled?: boolean;
  circuit_open?: boolean;
  has_outbound?: boolean;
  // IP quality multi-dimension filters (any set restricts the list).
  ip_quality_checked?: boolean;
  ip_quality_max_fraud_score?: number;
  ip_quality_ip_type?: "ANY" | "NATIVE" | "BROADCAST";
  ip_quality_residential?: "ANY" | "RESIDENTIAL" | "DATACENTER";
  ip_quality_allow_unknown?: boolean;
  // Frozen egress IP filter (global blocklist membership).
  ip_blocked?: boolean;
  // Collapse nodes sharing the same measured egress IP, keeping the fastest one.
  dedup_egress_ip?: boolean;
};

export type NodeListQuery = NodeListFilters & {
  sort_by?: NodeSortBy;
  sort_order?: SortOrder;
  limit?: number;
  offset?: number;
};

export type EgressProbeResult = {
  egress_ip: string;
  region?: string;
  latency_ewma_ms: number;
};

export type LatencyProbeResult = {
  latency_ewma_ms: number;
};

export type QualityProbeResult = {
  ip: string;
  fraud_score?: number;
  is_broadcast?: boolean;
  is_residential?: boolean;
  is_proxy?: boolean;
  is_vpn?: boolean;
  is_tor?: boolean;
  is_abuser?: boolean;
  sources?: string[];
  status: string;
  reason?: string;
};
