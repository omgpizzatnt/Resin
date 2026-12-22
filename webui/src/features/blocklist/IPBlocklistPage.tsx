import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Ban, CircuitBoard, Plus, ShieldOff, X } from "lucide-react";
import { useEffect, useState, type ChangeEvent } from "react";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card } from "../../components/ui/Card";
import { Input } from "../../components/ui/Input";
import { Select } from "../../components/ui/Select";
import { ToastContainer } from "../../components/ui/Toast";
import { useToast } from "../../hooks/useToast";
import { useI18n } from "../../i18n";
import { formatDateTime } from "../../lib/time";
import { getAllRegions, getRegionName } from "../nodes/regions";
import { listSubscriptions } from "../subscriptions/api";
import {
  blockIPs,
  listIPBlocklist,
  unblockIPs,
  type IPBlocklistFilters,
  type IPBlocklistItem,
} from "./api";

const REFRESH_MS = 10_000;
const SOURCE_LABELS: Record<string, string> = {
  manual: "手动",
  timeout: "超时",
  circuit_open: "熔断",
  bad_quality: "质量差",
  untested: "未检测",
};
const SOURCE_VARIANTS: Record<string, "info" | "warning" | "danger" | "muted"> = {
  manual: "info",
  timeout: "warning",
  circuit_open: "danger",
  bad_quality: "danger",
  untested: "muted",
};
const STATUS_LABELS: Record<string, string> = {
  healthy: "健康",
  circuit_open: "熔断",
  pending_test: "待测",
  error: "错误",
  disabled: "已禁用",
};
const STATUS_VARIANTS: Record<string, "info" | "warning" | "danger" | "success" | "muted"> = {
  healthy: "success",
  circuit_open: "danger",
  pending_test: "muted",
  error: "warning",
  disabled: "muted",
};

type BlocklistFilterDraft = {
  subscription_id: string;
  region: string;
  fraud_score_min: string; // "" | 0-100 as string
  status: string; // "" | healthy | circuit_open | pending_test | error | disabled
  ip_type: string; // "" | NATIVE | BROADCAST
  residential: string; // "" | RESIDENTIAL | DATACENTER
};

const EMPTY_FILTER_DRAFT: BlocklistFilterDraft = {
  subscription_id: "",
  region: "",
  fraud_score_min: "",
  status: "",
  ip_type: "",
  residential: "",
};

function draftToFilters(draft: BlocklistFilterDraft): IPBlocklistFilters {
  const filters: IPBlocklistFilters = {};
  if (draft.subscription_id) {
    filters.subscription_id = draft.subscription_id;
  }
  if (draft.region) {
    filters.region = draft.region;
  }
  const min = draft.fraud_score_min.trim();
  if (min !== "") {
    const parsed = Number(min);
    if (Number.isFinite(parsed)) {
      filters.fraud_score_min = parsed;
    }
  }
  if (draft.status) {
    filters.status = draft.status as IPBlocklistFilters["status"];
  }
  if (draft.ip_type) {
    filters.ip_type = draft.ip_type as IPBlocklistFilters["ip_type"];
  }
  if (draft.residential) {
    filters.residential = draft.residential as IPBlocklistFilters["residential"];
  }
  return filters;
}

function hasActiveFilters(filters: IPBlocklistFilters): boolean {
  return Object.keys(filters).length > 0;
}

// IPBlocklistPage manages the frozen egress-IP blocklist: bulk-freeze by
// criteria (circuit-open, timeout, poor quality, untested, manual IPs), and
// unfreezing by picking entries or by any combination of filters
// (subscription, country, fraud score, node status, IP type, residential).
export function IPBlocklistPage() {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const { toasts, showToast, dismissToast } = useToast();
  const [manualDraft, setManualDraft] = useState("");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [draft, setDraft] = useState<BlocklistFilterDraft>(EMPTY_FILTER_DRAFT);
  const [active, setActive] = useState<IPBlocklistFilters>({});

  const refresh = () => void queryClient.invalidateQueries({ queryKey: ["ip-blocklist"] });
  const list = useQuery({
    queryKey: ["ip-blocklist", active],
    queryFn: () => listIPBlocklist(active),
    refetchInterval: REFRESH_MS,
    placeholderData: (prev) => prev,
  });
  const subscriptionsQuery = useQuery({
    queryKey: ["subscriptions", 200],
    queryFn: () => listSubscriptions({ limit: 200 }),
    staleTime: 60_000,
  });
  const regions = getAllRegions();
  const bulk = useMutation({
    mutationFn: blockIPs,
    onSuccess: (result) => {
      if (result.new_blocked > 0) {
        showToast("success", t("已冻结 {{new}} 个 IP（匹配 {{matched}}），释放 {{leases}} 条租约", { new: result.new_blocked, matched: result.matched, leases: result.leases_released }));
      } else if (result.matched > 0) {
        showToast("success", t("匹配 {{matched}} 个 IP，均已在冻结列表中", { matched: result.matched }));
      } else {
        showToast("success", t("没有符合条件的 IP"));
      }
      refresh();
    },
    onError: (err) => showToast("error", t("冻结失败：{{message}}", { message: err instanceof Error ? err.message : String(err) })),
  });
  const unblock = useMutation({
    mutationFn: unblockIPs,
    onSuccess: (removed) => {
      showToast("success", t("已解冻 {{removed}} 个 IP", { removed }));
      setSelected(new Set());
      refresh();
    },
    onError: (err) => showToast("error", t("解冻失败：{{message}}", { message: err instanceof Error ? err.message : String(err) })),
  });
  const entries: IPBlocklistItem[] = list.data ?? [];
  // Drop selection for IPs that no longer exist (e.g. after unblock or a
  // filter change that hides them).
  useEffect(() => {
    setSelected((prev) => {
      const alive = new Set(entries.map((e) => e.ip));
      const next = new Set([...prev].filter((ip) => alive.has(ip)));
      return next.size === prev.size ? prev : next;
    });
  }, [entries]);
  const toggle = (ip: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(ip)) {
        next.delete(ip);
      } else {
        next.add(ip);
      }
      return next;
    });
  };
  const applyFilters = () => setActive(draftToFilters(draft));
  const setField = (field: keyof BlocklistFilterDraft) => (event: ChangeEvent<HTMLSelectElement>) => {
    const next = { ...draft, [field]: event.target.value };
    setDraft(next);
    // Select changes apply immediately; the fraud-score input waits for Enter/blur.
    if (field !== "fraud_score_min") {
      setActive(draftToFilters(next));
    }
  };
  const applyFraudScore = () => {
    const trimmed = draft.fraud_score_min.trim();
    if (trimmed === "") {
      const next = { ...draft, fraud_score_min: "" };
      setDraft(next);
      setActive(draftToFilters(next));
      return;
    }
    const parsed = Number(trimmed);
    if (!Number.isInteger(parsed) || parsed < 0 || parsed > 100) {
      showToast("error", t("欺诈评分须为 0-100 的整数"));
      return;
    }
    const next = { ...draft, fraud_score_min: String(parsed) };
    setDraft(next);
    setActive(draftToFilters(next));
  };
  const resetFilters = () => {
    setDraft(EMPTY_FILTER_DRAFT);
    setActive({});
  };
  const submitManual = () => {
    const ips = manualDraft
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (ips.length === 0) {
      return;
    }
    bulk.mutate({ manual_ips: ips }, { onSuccess: () => setManualDraft("") });
  };
  const allSelected = entries.length > 0 && selected.size === entries.length;
  const filtered = hasActiveFilters(active);
  return (
    <section className="platform-page">
      <header className="module-header">
        <div>
          <h2>{t("IP 屏蔽")}</h2>
          <p className="module-description">
            {t("冻结的出口 IP 不再被探测、不进入任何平台路由，并立即释放其粘性租约。解冻仅手动。")}
          </p>
        </div>
      </header>
      <ToastContainer toasts={toasts} onDismiss={dismissToast} />
      <Card className="dashboard-panel">
        <div className="dashboard-panel-header">
          <h3>{t("IP 屏蔽列表")}</h3>
          <p>{t("按维度一键批量冻结；冻结后该 IP 立即退出探测与路由。")}</p>
        </div>
        {list.isError ? (
          <div className="callout callout-error">
            <span>{t("屏蔽列表加载失败")}</span>
          </div>
        ) : null}
        <div className="dashboard-quality-foot" style={{ flexWrap: "wrap", gap: "8px 12px" }}>
          <button
            type="button"
            className="table-sort-btn"
            disabled={bulk.isPending}
            onClick={() => bulk.mutate({ circuit_open: true })}
            title={t("冻结当前熔断状态节点的出口 IP")}
          >
            <CircuitBoard size={12} />
            {t("冻结熔断 IP")}
          </button>
          <button
            type="button"
            className="table-sort-btn"
            disabled={bulk.isPending}
            onClick={() => bulk.mutate({ timeouts: true })}
            title={t("冻结无探测数据的节点 IP")}
          >
            <Ban size={12} />
            {t("冻结超时节点 IP")}
          </button>
          <button
            type="button"
            className="table-sort-btn"
            disabled={bulk.isPending}
            onClick={() => bulk.mutate({ bad_quality: true, min_fraud_score: 70 })}
            title={t("冻结欺诈评分 ≥ 70 的 IP")}
          >
            <Ban size={12} />
            {t("冻结极差 IP（≥70）")}
          </button>
          <button
            type="button"
            className="table-sort-btn"
            disabled={bulk.isPending}
            onClick={() => bulk.mutate({ untested: true })}
            title={t("冻结从未成功检测出质量数据的 IP")}
          >
            <Ban size={12} />
            {t("冻结未检测 IP")}
          </button>
        </div>
        <div style={{ display: "flex", gap: "8px", alignItems: "center", marginTop: "8px" }}>
          <Input
            value={manualDraft}
            onChange={(e) => setManualDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                submitManual();
              }
            }}
            placeholder={t("手动输入 IP（逗号 / 空格 分隔）")}
            style={{ flex: "1 1 260px" }}
          />
          <Button size="sm" onClick={submitManual} disabled={bulk.isPending || manualDraft.trim() === ""}>
            <Plus size={12} />
            {t("冻结")}
          </Button>
        </div>
        {/* Multi-dimension filter bar: subscription / country / fraud score /
            node status / IP type / residential. */}
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            gap: "8px",
            alignItems: "center",
            marginTop: "12px",
            paddingTop: "10px",
            borderTop: "1px solid var(--border, rgba(127,127,127,0.18))",
          }}
        >
          <Select aria-label={t("订阅")} style={{ maxWidth: 220 }} value={draft.subscription_id} onChange={setField("subscription_id")}>
            <option value="">{t("全部订阅")}</option>
            {(subscriptionsQuery.data?.items ?? []).map((sub) => (
              <option key={sub.id} value={sub.id}>
                {sub.name}
              </option>
            ))}
          </Select>
          <Select aria-label={t("国家/地区")} style={{ maxWidth: 180 }} value={draft.region} onChange={setField("region")}>
            <option value="">{t("全部国家")}</option>
            {regions.map((region) => (
              <option key={region.code} value={region.code}>
                {region.name}
              </option>
            ))}
          </Select>
          <Input
            aria-label={t("欺诈评分 ≥")}
            type="number"
            min={0}
            max={100}
            style={{ width: 130 }}
            value={draft.fraud_score_min}
            onChange={(e) => setDraft((prev) => ({ ...prev, fraud_score_min: e.target.value }))}
            onBlur={applyFraudScore}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                applyFraudScore();
              }
            }}
            placeholder={t("欺诈评分 ≥")}
          />
          <Select aria-label={t("状态")} style={{ maxWidth: 150 }} value={draft.status} onChange={setField("status")}>
            <option value="">{t("全部状态")}</option>
            {Object.entries(STATUS_LABELS).map(([value, label]) => (
              <option key={value} value={value}>
                {t(label)}
              </option>
            ))}
          </Select>
          <Select aria-label={t("IP 类型")} style={{ maxWidth: 150 }} value={draft.ip_type} onChange={setField("ip_type")}>
            <option value="">{t("全部 IP 类型")}</option>
            <option value="NATIVE">{t("原生 IP")}</option>
            <option value="BROADCAST">{t("广播 IP")}</option>
          </Select>
          <Select aria-label={t("住宅属性")} style={{ maxWidth: 150 }} value={draft.residential} onChange={setField("residential")}>
            <option value="">{t("全部住宅属性")}</option>
            <option value="RESIDENTIAL">{t("住宅 IP")}</option>
            <option value="DATACENTER">{t("机房 IP")}</option>
          </Select>
          <Button size="sm" variant="secondary" onClick={applyFilters}>
            {t("筛选")}
          </Button>
          <Button size="sm" variant="ghost" onClick={resetFilters} disabled={!hasActiveFilters(draftToFilters(draft))}>
            {t("重置")}
          </Button>
        </div>
        <div style={{ marginTop: "8px" }}>
          {entries.length === 0 ? (
            <p className="muted">{filtered ? t("当前筛选条件下没有匹配的 IP") : t("暂无被冻结的 IP")}</p>
          ) : (
            <div>
              <p className="muted" style={{ marginBottom: "6px" }}>
                {t("共 {{total}} 个被冻结 IP", { total: entries.length })}
                {filtered ? t("（按当前筛选条件）") : null}
              </p>
              <div style={{ display: "flex", gap: "8px", marginBottom: "6px", flexWrap: "wrap" }}>
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={unblock.isPending || selected.size === 0}
                  onClick={() => unblock.mutate([...selected])}
                >
                  <ShieldOff size={12} />
                  {t("解冻所选（{{count}}）", { count: selected.size })}
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={unblock.isPending || entries.length === 0}
                  onClick={() => unblock.mutate(entries.map((e) => e.ip))}
                  title={t("解冻当前列表中全部 IP（含筛选结果）")}
                >
                  <ShieldOff size={12} />
                  {t("解冻全部（{{count}}）", { count: entries.length })}
                </Button>
              </div>
              <table className="data-table" style={{ width: "100%" }}>
                <thead>
                  <tr>
                    <th style={{ width: 32 }}>
                      <input
                        type="checkbox"
                        checked={allSelected}
                        onChange={() => setSelected(allSelected ? new Set() : new Set(entries.map((e) => e.ip)))}
                      />
                    </th>
                    <th>{t("IP")}</th>
                    <th>{t("来源")}</th>
                    <th>{t("国家/地区")}</th>
                    <th>{t("欺诈评分")}</th>
                    <th>{t("状态")}</th>
                    <th>{t("订阅")}</th>
                    <th>{t("冻结时间")}</th>
                    <th style={{ width: 80 }} />
                  </tr>
                </thead>
                <tbody>
                  {entries.map((entry) => (
                    <tr key={entry.ip}>
                      <td>
                        <input type="checkbox" checked={selected.has(entry.ip)} onChange={() => toggle(entry.ip)} />
                      </td>
                      <td>
                        {entry.ip}
                      </td>
                      <td>
                        <Badge variant={SOURCE_VARIANTS[entry.source] ?? "muted"}>
                          {SOURCE_LABELS[entry.source] ?? entry.source}
                        </Badge>
                      </td>
                      <td>
                        {entry.region ? (
                          <span>
                            {entry.region}
                            {getRegionName(entry.region) ? ` (${getRegionName(entry.region)})` : ""}
                          </span>
                        ) : (
                          <span className="muted">-</span>
                        )}
                      </td>
                      <td>
                        {entry.fraud_score != null ? (
                          <Badge variant={entry.fraud_score >= 70 ? "danger" : entry.fraud_score >= 40 ? "warning" : "muted"}>
                            {entry.fraud_score}
                          </Badge>
                        ) : (
                          <span className="muted">-</span>
                        )}
                      </td>
                      <td>
                        {entry.statuses.length > 0 ? (
                          entry.statuses.map((status) => (
                            <Badge key={status} variant={STATUS_VARIANTS[status] ?? "muted"}>
                              {t(STATUS_LABELS[status] ?? status)}
                            </Badge>
                          ))
                        ) : (
                          <span className="muted">-</span>
                        )}
                      </td>
                      <td>
                        {entry.subscriptions && entry.subscriptions.length > 0 ? (
                          <span title={entry.subscriptions.join("、")}>
                            {entry.subscriptions.length > 2 ? `${entry.subscriptions.slice(0, 2).join("、")}…` : entry.subscriptions.join("、")}
                          </span>
                        ) : (
                          <span className="muted">-</span>
                        )}
                      </td>
                      <td>{entry.blocked_at_ns > 0 ? formatDateTime(new Date(entry.blocked_at_ns / 1e6).toISOString()) : "-"}</td>
                      <td>
                        <button type="button" className="table-sort-btn" onClick={() => unblock.mutate([entry.ip])} title={t("解冻该 IP")}>
                          <X size={12} />
                          {t("解冻")}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </Card>
    </section>
  );
}
