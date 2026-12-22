import { apiRequest } from "../../lib/api-client";

export type IPBlocklistEntry = {
  ip: string;
  source: string;
  blocked_at_ns: number;
};

// A blocklist row enriched with the live dimensions the listing can filter on.
export type IPBlocklistItem = {
  ip: string;
  source: string;
  blocked_at_ns: number;
  region?: string;
  fraud_score?: number | null;
  is_broadcast?: boolean | null;
  is_residential?: boolean | null;
  statuses: string[];
  subscriptions?: string[];
};

export type IPBlocklistFilters = {
  subscription_id?: string;
  region?: string;
  fraud_score_min?: number;
  fraud_score_max?: number;
  status?: "healthy" | "circuit_open" | "pending_test" | "error" | "disabled";
  ip_type?: "NATIVE" | "BROADCAST";
  residential?: "RESIDENTIAL" | "DATACENTER";
};

export type IPBlocklistBulkCriteria = {
  timeouts?: boolean;
  circuit_open?: boolean;
  bad_quality?: boolean;
  min_fraud_score?: number;
  untested?: boolean;
  manual_ips?: string[];
};

export type IPBlocklistBulkResult = {
  blocked: number;
  new_blocked: number;
  matched: number;
  leases_released: number;
  entries: IPBlocklistEntry[];
};

export async function listIPBlocklist(filters: IPBlocklistFilters = {}): Promise<IPBlocklistItem[]> {
  const query = new URLSearchParams();
  if (filters.subscription_id) query.set("subscription_id", filters.subscription_id);
  if (filters.region) query.set("region", filters.region);
  if (filters.fraud_score_min !== undefined) query.set("fraud_score_min", String(filters.fraud_score_min));
  if (filters.fraud_score_max !== undefined) query.set("fraud_score_max", String(filters.fraud_score_max));
  if (filters.status) query.set("status", filters.status);
  if (filters.ip_type) query.set("ip_type", filters.ip_type);
  if (filters.residential) query.set("residential", filters.residential);
  const suffix = query.toString() ? `?${query.toString()}` : "";
  const raw = await apiRequest<{ items?: IPBlocklistItem[] }>(`/api/v1/ip-blocklist${suffix}`);
  return raw.items ?? [];
}

export async function blockIPs(criteria: IPBlocklistBulkCriteria): Promise<IPBlocklistBulkResult> {
  const raw = await apiRequest<IPBlocklistBulkResult>(`/api/v1/ip-blocklist:bulk`, {
    method: "POST",
    body: criteria,
  });
  return raw;
}

export async function unblockIPs(ips: string[]): Promise<number> {
  const raw = await apiRequest<{ removed?: number | null }>(`/api/v1/ip-blocklist:unblock`, {
    method: "POST",
    body: { ips },
  });
  return Number(raw.removed ?? 0);
}
