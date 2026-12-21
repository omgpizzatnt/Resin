import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Gauge, RefreshCw } from "lucide-react";
import { Card } from "../../components/ui/Card";
import { useI18n } from "../../i18n";
import { getSnapshotIPQuality, retryFailedIPQuality } from "./api";
import type { IPQualityFraudBucketKey, SnapshotIPQuality } from "./types";

const REFRESH_MS = 5000;

const BUCKET_ORDER: IPQualityFraudBucketKey[] = ["excellent", "great", "good", "medium", "poor", "very_poor"];

const BUCKET_STYLE: Record<IPQualityFraudBucketKey, { label: string; range: string; color: string }> = {
  excellent: { label: "极佳", range: "0-10", color: "#12a56f" },
  great: { label: "优秀", range: "11-30", color: "#58c27d" },
  good: { label: "良好", range: "31-50", color: "#b5cf2b" },
  medium: { label: "中等", range: "51-70", color: "#f0a01b" },
  poor: { label: "差", range: "71-89", color: "#ef6c2b" },
  very_poor: { label: "极差", range: "90+", color: "#e23b3b" },
};

function formatPercent(count: number, total: number): string {
  if (total <= 0) {
    return "0%";
  }
  return `${((count / total) * 100).toFixed(1)}%`;
}

function formatHost(url: string): string {
  try {
    return new URL(url).host || url;
  } catch {
    return url;
  }
}

type SplitProps = {
  title: string;
  known: number;
  unknown: number;
  unknownLabel: string;
  values: { label: string; count: number; color: string }[];
  t: (text: string, options?: Record<string, unknown>) => string;
};

function IPQualitySplit({ title, known, unknown, unknownLabel, values, t }: SplitProps) {
  const split = { known, unknown };
  const total = split.known + split.unknown;
  return (
    <div className="dashboard-quality-split">
      <div className="dashboard-quality-split-head">
        <span>{t(title)}</span>
        <span className="muted">{t("已知 {{known}} / 未知 {{unknown}}", { known: split.known, unknown: split.unknown })}</span>
      </div>
      <div className="dashboard-quality-bar" role="img" aria-label={t(title)}>
        {total > 0
          ? [
              ...values.map((item) => ({ ...item, width: (item.count / total) * 100 })),
              { label: t(unknownLabel), count: split.unknown, color: "#8a94a6", width: (split.unknown / total) * 100 },
            ].map((item) =>
              item.count > 0 ? (
                <i key={item.label} title={`${item.label} ${item.count}`} style={{ width: `${item.width}%`, background: item.color }} />
              ) : null,
            )
          : null}
      </div>
      <div className="dashboard-legend">
        {values.map((item) => (
          <span key={item.label}>
            <i style={{ background: item.color }} />
            {t(item.label)} {item.count}
          </span>
        ))}
        <span>
          <i style={{ background: "#8a94a6" }} />
          {t(unknownLabel)} {split.unknown}
        </span>
      </div>
    </div>
  );
}

// Shows the quality of every egress IP in the node pool, by fraud score grade,
// IP type and residential attribute.
const FAILURE_REASON_KEYS = ["timeout", "tls", "connection_reset", "egress_changed", "http_status", "other"] as const;

const FAILURE_REASON_LABELS: Record<(typeof FAILURE_REASON_KEYS)[number], string> = {
  timeout: "超时",
  tls: "TLS 异常",
  connection_reset: "连接重置",
  egress_changed: "出口漂移",
  http_status: "HTTP 错误",
  other: "其他",
};

export function IPQualityPanel() {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const retry = useMutation({
    mutationFn: retryFailedIPQuality,
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["dashboard-ip-quality"] }),
  });
  const query = useQuery({
    queryKey: ["dashboard-ip-quality"],
    queryFn: getSnapshotIPQuality,
    refetchInterval: REFRESH_MS,
    placeholderData: (prev) => prev,
  });
  const data: SnapshotIPQuality | undefined = query.data;

  const notChecked = Math.max(0, (data?.pool_egress_ips ?? 0) - (data?.records ?? 0));
  const scored = data ? BUCKET_ORDER.reduce((sum, key) => sum + (data.fraud_buckets[key] ?? 0), 0) : 0;

  return (
    <Card className="dashboard-panel span-2">
      <div className="dashboard-panel-header">
        <h3>{t("IP 质量")}</h3>
        <p>{t("节点池出口 IP 的纯净度。欺诈评分越低越纯净，评分越低的节点会被质量筛选平台优先选用。")}</p>
      </div>

      {query.isError ? (
        <div className="callout callout-error">
          <span>{t("IP 质量数据加载失败")}</span>
        </div>
      ) : null}

      {data && !data.enabled ? (
        <div className="callout callout-warning">
          <Gauge size={14} />
          <span>{t("IP 质量检测未启用。请在系统配置中开启并填写质量检测接口地址。")}</span>
        </div>
      ) : null}

      <div className="dashboard-quality-kpis">
        <div>
          <span className="dashboard-kpi-label">{t("出口 IP 总数")}</span>
          <strong className="dashboard-kpi-value">{data?.pool_egress_ips ?? "-"}</strong>
          <span className="dashboard-kpi-sub">{t("节点池内去重后的出口 IP")}</span>
        </div>
        <div>
          <span className="dashboard-kpi-label">{t("已检测")}</span>
          <strong className="dashboard-kpi-value">{data?.with_data ?? "-"}</strong>
          <span className="dashboard-kpi-sub">
            {t("占 {{percent}}", { percent: formatPercent(data?.with_data ?? 0, data?.pool_egress_ips ?? 0) })}
          </span>
        </div>
        <div>
          <span className="dashboard-kpi-label">{t("平均欺诈评分")}</span>
          <strong className="dashboard-kpi-value">
            {data?.avg_fraud_score != null ? data.avg_fraud_score.toFixed(1) : "-"}
          </strong>
          <span className="dashboard-kpi-sub">{t("仅统计有评分的 IP")}</span>
        </div>
        <div>
          <span className="dashboard-kpi-label">{t("优质占比")}</span>
          <strong className="dashboard-kpi-value">{formatPercent((data?.fraud_buckets.excellent ?? 0) + (data?.fraud_buckets.great ?? 0), scored)}</strong>
          <span className="dashboard-kpi-sub">{t("评分 ≤ 30 的 IP")}</span>
        </div>
        <div>
          <span className="dashboard-kpi-label">{t("待处理")}</span>
          <strong className="dashboard-kpi-value">{notChecked + (data?.failed ?? 0) + (data?.pending ?? 0)}</strong>
          <span className="dashboard-kpi-sub">
            {t("未检测 {{notChecked}} · 失败 {{failed}} · 排队 {{pending}}", {
              notChecked,
              failed: data?.failed ?? 0,
              pending: data?.pending ?? 0,
            })}
          </span>
        </div>
      </div>

      <IPQualitySplit
        title="欺诈评分分布"
        t={t}
        known={scored}
        unknown={Math.max(0, (data?.with_data ?? 0) - scored)}
        unknownLabel="无评分"
        values={BUCKET_ORDER.map((key) => ({ label: BUCKET_STYLE[key].label, count: data?.fraud_buckets[key] ?? 0, color: BUCKET_STYLE[key].color }))}
      />
      <div className="dashboard-quality-grades">
        {BUCKET_ORDER.map((key) => (
          <span key={key}>
            <i style={{ background: BUCKET_STYLE[key].color }} />
            {t(BUCKET_STYLE[key].label)} {BUCKET_STYLE[key].range}
            <strong>{formatPercent(data?.fraud_buckets[key] ?? 0, scored)}</strong>
          </span>
        ))}
      </div>

      <div className="dashboard-quality-splits">
        <IPQualitySplit
          title="IP 类型"
          t={t}
          known={(data?.native ?? 0) + (data?.broadcast ?? 0)}
          unknown={Math.max(0, (data?.pool_egress_ips ?? 0) - (data?.native ?? 0) - (data?.broadcast ?? 0))}
          unknownLabel="未知"
          values={[
            { label: "原生 IP", count: data?.native ?? 0, color: "#1076ff" },
            { label: "广播 IP", count: data?.broadcast ?? 0, color: "#ef6c2b" },
          ]}
        />
        <IPQualitySplit
          title="住宅属性"
          t={t}
          known={(data?.residential ?? 0) + (data?.datacenter ?? 0)}
          unknown={Math.max(0, (data?.pool_egress_ips ?? 0) - (data?.residential ?? 0) - (data?.datacenter ?? 0))}
          unknownLabel="未知"
          values={[
            { label: "住宅 IP", count: data?.residential ?? 0, color: "#12a56f" },
            { label: "机房 IP", count: data?.datacenter ?? 0, color: "#8a6cf0" },
          ]}
        />
      </div>

      {data && data.failed > 0 ? (
        <div className="dashboard-quality-foot">
          <span>{t("失败原因")}</span>
          {FAILURE_REASON_KEYS.map((key) =>
            data.failure_reasons[key] > 0 ? (
              <span key={key}>
                {t(FAILURE_REASON_LABELS[key])} <strong>{data.failure_reasons[key]}</strong>
              </span>
            ) : null,
          )}
          <button
            type="button"
            className="table-sort-btn"
            disabled={retry.isPending}
            onClick={() => retry.mutate()}
            title={t("立即重试所有失败的 IP 质量查询，无需等待退避")}
          >
            <RefreshCw size={12} />
            {retry.isPending ? t("重试中...") : t("重试失败项")}
          </button>
        </div>
      ) : null}

      {data?.enabled ? (
        <div className="dashboard-quality-foot">
          <span>
            {t("数据完整 {{success}} · 数据不全 {{partial}}", { success: data.success, partial: data.partial })}
          </span>
          <span>{t("有效期 {{ttl}}", { ttl: data.ttl || "-" })}</span>
          <span>{t("数据源 {{source}}", { source: formatHost(data.source_url) || "-" })}</span>
          <span>{t("最近检测 {{time}}", { time: data.last_lookup_at || "-" })}</span>
        </div>
      ) : null}
    </Card>
  );
}
