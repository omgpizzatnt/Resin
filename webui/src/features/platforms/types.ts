export type PlatformMissAction = "TREAT_AS_EMPTY" | "REJECT";
export type PlatformEmptyAccountBehavior = "RANDOM" | "FIXED_HEADER" | "ACCOUNT_HEADER_RULE";
export type PlatformAllocationPolicy =
  | "BALANCED"
  | "PREFER_LOW_LATENCY"
  | "PREFER_IDLE_IP"
  | "PREFER_UNUSED_IP"
  | "ROUND_ROBIN_IP"
  | "RANDOM_IP"
  | "LEAST_CONNECTIONS";
export type IPQualityIPType = "ANY" | "NATIVE" | "BROADCAST";
export type IPQualityResidential = "ANY" | "RESIDENTIAL" | "DATACENTER";

// Restricts a platform to egress IPs whose quality satisfies every dimension.
export type IPQualityFilter = {
  enabled: boolean;
  max_fraud_score: number; // 0 = unlimited
  ip_type: IPQualityIPType;
  residential: IPQualityResidential;
  block_proxy?: boolean;
  block_vpn?: boolean;
  block_tor?: boolean;
  block_abuser?: boolean;
  allow_unknown: boolean;
};

export type Platform = {
  id: string;
  name: string;
  sticky_ttl: string;
  regex_filters: string[];
  region_filters: string[];
  routable_node_count: number;
  reverse_proxy_miss_action: PlatformMissAction;
  reverse_proxy_empty_account_behavior: PlatformEmptyAccountBehavior;
  reverse_proxy_fixed_account_header: string;
  allocation_policy: PlatformAllocationPolicy;
  passive_circuit_breaker_disabled: boolean;
  ip_quality_filter: IPQualityFilter;
  exclude_hosting?: boolean;
  asn_excludes?: number[];
  disable_on_status_codes?: number[];
  updated_at: string;
};

export type PageResponse<T> = {
  items: T[];
  total: number;
  limit: number;
  offset: number;
};

export type PlatformCreateInput = {
  name: string;
  sticky_ttl?: string;
  regex_filters?: string[];
  region_filters?: string[];
  reverse_proxy_miss_action?: PlatformMissAction;
  reverse_proxy_empty_account_behavior?: PlatformEmptyAccountBehavior;
  reverse_proxy_fixed_account_header?: string;
  allocation_policy?: PlatformAllocationPolicy;
  passive_circuit_breaker_disabled?: boolean;
  ip_quality_filter?: IPQualityFilter;
  exclude_hosting?: boolean;
  asn_excludes?: number[];
  disable_on_status_codes?: number[];
};

export type PlatformUpdateInput = {
  name?: string;
  sticky_ttl?: string;
  regex_filters?: string[];
  region_filters?: string[];
  reverse_proxy_miss_action?: PlatformMissAction;
  reverse_proxy_empty_account_behavior?: PlatformEmptyAccountBehavior;
  reverse_proxy_fixed_account_header?: string;
  allocation_policy?: PlatformAllocationPolicy;
  passive_circuit_breaker_disabled?: boolean;
  ip_quality_filter?: IPQualityFilter;
  exclude_hosting?: boolean;
  asn_excludes?: number[];
  disable_on_status_codes?: number[];
};

export type PlatformLease = {
  platform_id: string;
  account: string;
  node_hash: string;
  node_tag: string;
  egress_ip: string;
  expiry: string;
  last_accessed: string;
};

export type PlatformLeaseSortBy = "account" | "expiry" | "last_accessed";
export type SortOrder = "asc" | "desc";

export type ListPlatformLeasesInput = {
  limit?: number;
  offset?: number;
  account?: string;
  fuzzy?: boolean;
  sort_by?: PlatformLeaseSortBy;
  sort_order?: SortOrder;
};
