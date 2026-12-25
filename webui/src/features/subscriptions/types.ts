export type SubscriptionDedupMode = "none" | "strict_endpoint" | "endpoint";
export type SubscriptionQualityIPMode = "auto" | "prefer_v4" | "prefer_v6" | "only_v4" | "only_v6";

export type Subscription = {
  id: string;
  name: string;
  source_type: "remote" | "local";
  url: string;
  content: string;
  update_interval: string;
  node_count: number;
  healthy_node_count: number;
  ephemeral: boolean;
  incremental_alive_nodes: boolean;
  chain_proxy: boolean;
  chain_relay: boolean;
  dedup_mode?: SubscriptionDedupMode;
  dedup_max_per_endpoint?: number;
  dedup_dropped?: number;
  active_probe_disabled?: boolean;
  quality_ip_mode?: SubscriptionQualityIPMode;
  ephemeral_node_evict_delay: string;
  enabled: boolean;
  default_routing_disabled: boolean;
  created_at: string;
  last_checked?: string;
  last_updated?: string;
  last_error?: string;
};

export type PageResponse<T> = {
  items: T[];
  total: number;
  limit: number;
  offset: number;
};

export type SubscriptionCreateInput = {
  name: string;
  source_type?: "remote" | "local";
  url?: string;
  content?: string;
  update_interval?: string;
  enabled?: boolean;
  default_routing_disabled?: boolean;
  ephemeral?: boolean;
  incremental_alive_nodes?: boolean;
  chain_proxy?: boolean;
  chain_relay?: boolean;
  dedup_mode?: SubscriptionDedupMode;
  dedup_max_per_endpoint?: number;
  active_probe_disabled?: boolean;
  quality_ip_mode?: SubscriptionQualityIPMode;
  ephemeral_node_evict_delay?: string;
};

export type SubscriptionUpdateInput = {
  name?: string;
  url?: string;
  content?: string;
  update_interval?: string;
  enabled?: boolean;
  default_routing_disabled?: boolean;
  ephemeral?: boolean;
  incremental_alive_nodes?: boolean;
  chain_proxy?: boolean;
  chain_relay?: boolean;
  dedup_mode?: SubscriptionDedupMode;
  dedup_max_per_endpoint?: number;
  active_probe_disabled?: boolean;
  quality_ip_mode?: SubscriptionQualityIPMode;
  ephemeral_node_evict_delay?: string;
};
