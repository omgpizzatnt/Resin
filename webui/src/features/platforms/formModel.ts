import { z } from "zod";
import {
  allocationPolicies,
  emptyAccountBehaviors,
  ipQualityIPTypes,
  ipQualityResidentials,
  missActions,
} from "./constants";
import { parseHeaderLines, parseLinesToList } from "./formParsers";
import type { Platform, PlatformCreateInput, PlatformUpdateInput } from "./types";

const platformNameForbiddenChars = ".:|/\\@?#%~";
const platformNameForbiddenSpacing = " \t\r\n";
const platformNameReserved = "api";

function containsAny(source: string, chars: string): boolean {
  for (const ch of chars) {
    if (source.includes(ch)) {
      return true;
    }
  }
  return false;
}

export const platformNameRuleHint = "平台名不能包含 .:|/\\@?#%~、空格、Tab、换行、回车，也不能为保留字。";

export const platformFormSchema = z.object({
  name: z.string().trim()
    .min(1, "平台名称不能为空")
    .refine((value) => !containsAny(value, platformNameForbiddenChars), {
      message: "平台名称不能包含字符 .:|/\\@?#%~",
    })
    .refine((value) => !containsAny(value, platformNameForbiddenSpacing), {
      message: "平台名称不能包含空格、Tab、换行、回车",
    })
    .refine((value) => value.toLowerCase() !== platformNameReserved, {
      message: "平台名称不能为保留字",
    }),
  sticky_ttl: z.string().optional(),
  regex_filters_text: z.string().optional(),
  region_filters_text: z.string().optional(),
  reverse_proxy_miss_action: z.enum(missActions),
  reverse_proxy_empty_account_behavior: z.enum(emptyAccountBehaviors),
  reverse_proxy_fixed_account_header: z.string().optional(),
  allocation_policy: z.enum(allocationPolicies),
  passive_circuit_breaker_disabled: z.boolean(),
  ip_quality_enabled: z.boolean(),
  ip_quality_max_fraud_score: z.string().optional(),
  ip_quality_ip_type: z.enum(ipQualityIPTypes),
  ip_quality_residential: z.enum(ipQualityResidentials),
  ip_quality_block_proxy: z.boolean(),
  ip_quality_block_vpn: z.boolean(),
  ip_quality_block_tor: z.boolean(),
  ip_quality_block_abuser: z.boolean(),
  ip_quality_allow_unknown: z.boolean(),
  exclude_hosting: z.boolean(),
  asn_excludes_text: z.string().optional(),
  disable_on_status_codes_text: z.string().optional(),
}).superRefine((value, ctx) => {
  const maxScore = value.ip_quality_max_fraud_score?.trim() ?? "";
  if (maxScore !== "" && !/^\d{1,3}$/.test(maxScore)) {
    ctx.addIssue({
      code: "custom",
      path: ["ip_quality_max_fraud_score"],
      message: "欺诈评分上限须为 0-100 的整数",
    });
  } else if (maxScore !== "" && Number(maxScore) > 100) {
    ctx.addIssue({
      code: "custom",
      path: ["ip_quality_max_fraud_score"],
      message: "欺诈评分上限不能超过 100",
    });
  }
  if (
    value.reverse_proxy_empty_account_behavior === "FIXED_HEADER" &&
    parseHeaderLines(value.reverse_proxy_fixed_account_header).length === 0
  ) {
    ctx.addIssue({
      code: "custom",
      path: ["reverse_proxy_fixed_account_header"],
      message: "用于提取 Account 的 Headers 不能为空",
    });
  }
});

export type PlatformFormValues = z.infer<typeof platformFormSchema>;

export const defaultPlatformFormValues: PlatformFormValues = {
  name: "",
  sticky_ttl: "",
  regex_filters_text: "",
  region_filters_text: "",
  reverse_proxy_miss_action: "TREAT_AS_EMPTY",
  reverse_proxy_empty_account_behavior: "RANDOM",
  reverse_proxy_fixed_account_header: "Authorization",
  allocation_policy: "BALANCED",
  passive_circuit_breaker_disabled: false,
  ip_quality_enabled: false,
  ip_quality_max_fraud_score: "",
  ip_quality_ip_type: "ANY",
  ip_quality_residential: "ANY",
  ip_quality_block_proxy: false,
  ip_quality_block_vpn: false,
  ip_quality_block_tor: false,
  ip_quality_block_abuser: false,
  ip_quality_allow_unknown: false,
  exclude_hosting: false,
  asn_excludes_text: "",
  disable_on_status_codes_text: "",
};

function parsePositiveIntList(raw?: string): number[] {
  if (!raw) return [];
  return raw
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter((s) => /^\d+$/.test(s))
    .map((s) => Number(s))
    .filter((n) => Number.isInteger(n) && n > 0);
}

export function platformToFormValues(platform: Platform): PlatformFormValues {
  const regexFilters = Array.isArray(platform.regex_filters) ? platform.regex_filters : [];
  const regionFilters = Array.isArray(platform.region_filters) ? platform.region_filters : [];
  const filter = platform.ip_quality_filter;

  return {
    name: platform.name,
    sticky_ttl: platform.sticky_ttl,
    regex_filters_text: regexFilters.join("\n"),
    region_filters_text: regionFilters.join("\n"),
    reverse_proxy_miss_action: platform.reverse_proxy_miss_action,
    reverse_proxy_empty_account_behavior: platform.reverse_proxy_empty_account_behavior,
    reverse_proxy_fixed_account_header: platform.reverse_proxy_fixed_account_header,
    allocation_policy: platform.allocation_policy,
    passive_circuit_breaker_disabled: platform.passive_circuit_breaker_disabled,
    ip_quality_enabled: filter.enabled,
    ip_quality_max_fraud_score: filter.max_fraud_score > 0 ? String(filter.max_fraud_score) : "",
    ip_quality_ip_type: filter.ip_type,
    ip_quality_residential: filter.residential,
    ip_quality_block_proxy: Boolean(filter.block_proxy),
    ip_quality_block_vpn: Boolean(filter.block_vpn),
    ip_quality_block_tor: Boolean(filter.block_tor),
    ip_quality_block_abuser: Boolean(filter.block_abuser),
    ip_quality_allow_unknown: filter.allow_unknown,
    exclude_hosting: Boolean(platform.exclude_hosting),
    asn_excludes_text: (platform.asn_excludes ?? []).join(", "),
    disable_on_status_codes_text: (platform.disable_on_status_codes ?? []).join(", "),
  };
}

function toPlatformPayloadBase(values: PlatformFormValues) {
  return {
    name: values.name.trim(),
    regex_filters: parseLinesToList(values.regex_filters_text),
    region_filters: parseLinesToList(values.region_filters_text, (value) => value.toLowerCase()),
    reverse_proxy_miss_action: values.reverse_proxy_miss_action,
    reverse_proxy_empty_account_behavior: values.reverse_proxy_empty_account_behavior,
    reverse_proxy_fixed_account_header: parseHeaderLines(values.reverse_proxy_fixed_account_header).join("\n"),
    allocation_policy: values.allocation_policy,
    passive_circuit_breaker_disabled: values.passive_circuit_breaker_disabled,
    ip_quality_filter: {
      enabled: values.ip_quality_enabled,
      max_fraud_score: Number(values.ip_quality_max_fraud_score?.trim() || 0),
      ip_type: values.ip_quality_ip_type,
      residential: values.ip_quality_residential,
      block_proxy: values.ip_quality_block_proxy,
      block_vpn: values.ip_quality_block_vpn,
      block_tor: values.ip_quality_block_tor,
      block_abuser: values.ip_quality_block_abuser,
      allow_unknown: values.ip_quality_allow_unknown,
    },
    exclude_hosting: values.exclude_hosting,
    asn_excludes: parsePositiveIntList(values.asn_excludes_text),
    disable_on_status_codes: parsePositiveIntList(values.disable_on_status_codes_text).filter(
      (n) => n >= 100 && n <= 599,
    ),
  };
}

export function toPlatformCreateInput(values: PlatformFormValues): PlatformCreateInput {
  return {
    ...toPlatformPayloadBase(values),
    sticky_ttl: values.sticky_ttl?.trim() || undefined,
  };
}

export function toPlatformUpdateInput(values: PlatformFormValues): PlatformUpdateInput {
  return {
    ...toPlatformPayloadBase(values),
    sticky_ttl: values.sticky_ttl?.trim() || "",
  };
}
