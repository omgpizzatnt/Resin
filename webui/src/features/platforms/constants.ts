import type {
  IPQualityFilter,
  IPQualityIPType,
  IPQualityResidential,
  PlatformAllocationPolicy,
  PlatformEmptyAccountBehavior,
  PlatformMissAction,
} from "./types";

export const allocationPolicies: PlatformAllocationPolicy[] = [
  "BALANCED",
  "PREFER_LOW_LATENCY",
  "PREFER_IDLE_IP",
  "PREFER_UNUSED_IP",
  "ROUND_ROBIN_IP",
  "RANDOM_IP",
  "LEAST_CONNECTIONS",
];

export const ipQualityIPTypes: IPQualityIPType[] = ["ANY", "NATIVE", "BROADCAST"];
export const ipQualityResidentials: IPQualityResidential[] = ["ANY", "RESIDENTIAL", "DATACENTER"];

export const ipQualityIPTypeLabel: Record<IPQualityIPType, string> = {
  ANY: "不限",
  NATIVE: "仅原生 IP",
  BROADCAST: "仅广播 IP",
};

export const ipQualityResidentialLabel: Record<IPQualityResidential, string> = {
  ANY: "不限",
  RESIDENTIAL: "仅住宅 IP",
  DATACENTER: "仅机房 IP",
};

export const missActions: PlatformMissAction[] = ["TREAT_AS_EMPTY", "REJECT"];

export const emptyAccountBehaviors: PlatformEmptyAccountBehavior[] = [
  "RANDOM",
  "FIXED_HEADER",
  "ACCOUNT_HEADER_RULE",
];

export const allocationPolicyLabel: Record<PlatformAllocationPolicy, string> = {
  BALANCED: "均衡",
  PREFER_LOW_LATENCY: "优先低延迟",
  PREFER_IDLE_IP: "优先空闲出口 IP",
  PREFER_UNUSED_IP: "优先未分配出口 IP (按独立 IP)",
  ROUND_ROBIN_IP: "出口 IP 轮询 (按独立 IP)",
  RANDOM_IP: "随机独立出口 IP (防假节点偏权重)",
  LEAST_CONNECTIONS: "最少连接 (按独立 IP)",
};

export const missActionLabel: Record<PlatformMissAction, string> = {
  TREAT_AS_EMPTY: "按空账号处理",
  REJECT: "拒绝代理请求",
};

export const emptyAccountBehaviorLabel: Record<PlatformEmptyAccountBehavior, string> = {
  RANDOM: "随机路由",
  FIXED_HEADER: "提取指定请求头作为 Account",
  ACCOUNT_HEADER_RULE: "按照全局请求头规则提取 Account",
};

// Summarizes a filter for compact display, e.g. "评分≤30 · 原生 · 住宅".
export function describeIPQualityFilter(
  filter: IPQualityFilter,
  t: (text: string, options?: Record<string, unknown>) => string,
): string {
  if (!filter.enabled) {
    return t("未启用");
  }
  const parts: string[] = [];
  parts.push(filter.max_fraud_score > 0 ? t("评分≤{{score}}", { score: filter.max_fraud_score }) : t("评分不限"));
  if (filter.ip_type !== "ANY") {
    parts.push(t(ipQualityIPTypeLabel[filter.ip_type]));
  }
  if (filter.residential !== "ANY") {
    parts.push(t(ipQualityResidentialLabel[filter.residential]));
  }
  if (filter.block_proxy) parts.push(t("禁代理"));
  if (filter.block_vpn) parts.push(t("禁VPN"));
  if (filter.block_tor) parts.push(t("禁Tor"));
  if (filter.block_abuser) parts.push(t("禁滥用"));
  if (filter.allow_unknown) {
    parts.push(t("放行未知"));
  }
  return parts.join(" · ");
}
