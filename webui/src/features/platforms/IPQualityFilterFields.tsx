import type { UseFormReturn } from "react-hook-form";
import { Info } from "lucide-react";
import { Input } from "../../components/ui/Input";
import { Select } from "../../components/ui/Select";
import { Switch } from "../../components/ui/Switch";
import { useI18n } from "../../i18n";
import { ipQualityIPTypeLabel, ipQualityIPTypes, ipQualityResidentialLabel, ipQualityResidentials } from "./constants";
import type { PlatformFormValues } from "./formModel";

type Props = {
  form: UseFormReturn<PlatformFormValues>;
  idPrefix: string;
};

// Edits the multi-dimension IP quality filter of a platform. Dimensions only
// show once the filter is enabled, so an untouched platform keeps its form.
export function IPQualityFilterFields({ form, idPrefix }: Props) {
  const { t } = useI18n();
  const enabled = form.watch("ip_quality_enabled");
  const maxScoreError = form.formState.errors.ip_quality_max_fraud_score?.message;

  return (
    <div className="field-group">
      <div className="subscription-switch-item">
        <label className="subscription-switch-label" htmlFor={`${idPrefix}-ip-quality-enabled`}>
          <span>{t("IP 质量筛选")}</span>
          <span
            className="subscription-info-icon"
            title={t(
              "开启后，出口 IP 不满足以下条件的节点会被自动跳过；满足条件的节点按质量从高到低优先选用。未检测到质量的 IP 默认视为不合格。",
            )}
            aria-label={t(
              "开启后，出口 IP 不满足以下条件的节点会被自动跳过；满足条件的节点按质量从高到低优先选用。未检测到质量的 IP 默认视为不合格。",
            )}
            tabIndex={0}
          >
            <Info size={13} />
          </span>
        </label>
        <Switch id={`${idPrefix}-ip-quality-enabled`} {...form.register("ip_quality_enabled")} />
      </div>

      {enabled ? (
        <div
          className="account-headers-collapse account-headers-collapse-open"
          style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(160px, 1fr))", gap: 12, marginTop: 8 }}
        >
          <div className="field-group">
            <label className="field-label" htmlFor={`${idPrefix}-ip-quality-max-fraud`}>
              {t("欺诈评分上限")}
            </label>
            <Input
              id={`${idPrefix}-ip-quality-max-fraud`}
              inputMode="numeric"
              placeholder={t("留空或 0 表示不限，例如 30")}
              invalid={Boolean(maxScoreError)}
              {...form.register("ip_quality_max_fraud_score")}
            />
            {maxScoreError ? <p className="field-error">{t(maxScoreError)}</p> : null}
            <p className="muted" style={{ marginTop: 4, fontSize: 12 }}>
              {t("0-100，越低越纯净。≤10 极佳，11-30 优秀，31-50 良好，51-70 中等，71-89 差，90+ 极差。")}
            </p>
          </div>

          <div className="field-group">
            <label className="field-label" htmlFor={`${idPrefix}-ip-quality-ip-type`}>
              {t("IP 类型")}
            </label>
            <Select id={`${idPrefix}-ip-quality-ip-type`} {...form.register("ip_quality_ip_type")}>
              {ipQualityIPTypes.map((item) => (
                <option key={item} value={item}>
                  {t(ipQualityIPTypeLabel[item])}
                </option>
              ))}
            </Select>
          </div>

          <div className="field-group">
            <label className="field-label" htmlFor={`${idPrefix}-ip-quality-residential`}>
              {t("住宅属性")}
            </label>
            <Select id={`${idPrefix}-ip-quality-residential`} {...form.register("ip_quality_residential")}>
              {ipQualityResidentials.map((item) => (
                <option key={item} value={item}>
                  {t(ipQualityResidentialLabel[item])}
                </option>
              ))}
            </Select>
          </div>

          <div className="field-group" style={{ alignSelf: "end" }}>
            <div className="subscription-switch-item">
              <label className="subscription-switch-label" htmlFor={`${idPrefix}-ip-quality-allow-unknown`}>
                <span>{t("放行未知 IP")}</span>
              </label>
              <Switch id={`${idPrefix}-ip-quality-allow-unknown`} {...form.register("ip_quality_allow_unknown")} />
            </div>
            <p className="muted" style={{ marginTop: 4, fontSize: 12 }}>
              {t("放行未检测、检测失败或数据不全的出口 IP。")}
            </p>
          </div>

          <div className="field-group" style={{ gridColumn: "1 / -1" }}>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))", gap: 10 }}>
              <div className="subscription-switch-item">
                <label className="subscription-switch-label" htmlFor={`${idPrefix}-ip-quality-block-proxy`}>
                  <span>{t("禁用代理标记")}</span>
                </label>
                <Switch id={`${idPrefix}-ip-quality-block-proxy`} {...form.register("ip_quality_block_proxy")} />
              </div>
              <div className="subscription-switch-item">
                <label className="subscription-switch-label" htmlFor={`${idPrefix}-ip-quality-block-vpn`}>
                  <span>{t("禁用 VPN 标记")}</span>
                </label>
                <Switch id={`${idPrefix}-ip-quality-block-vpn`} {...form.register("ip_quality_block_vpn")} />
              </div>
              <div className="subscription-switch-item">
                <label className="subscription-switch-label" htmlFor={`${idPrefix}-ip-quality-block-tor`}>
                  <span>{t("禁用 Tor 标记")}</span>
                </label>
                <Switch id={`${idPrefix}-ip-quality-block-tor`} {...form.register("ip_quality_block_tor")} />
              </div>
              <div className="subscription-switch-item">
                <label className="subscription-switch-label" htmlFor={`${idPrefix}-ip-quality-block-abuser`}>
                  <span>{t("禁用滥用标记")}</span>
                </label>
                <Switch id={`${idPrefix}-ip-quality-block-abuser`} {...form.register("ip_quality_block_abuser")} />
              </div>
            </div>
          </div>
        </div>
      ) : null}

      <div
        className="account-headers-collapse account-headers-collapse-open"
        style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 12, marginTop: 10 }}
      >
        <div className="field-group" style={{ alignSelf: "end" }}>
          <div className="subscription-switch-item">
            <label className="subscription-switch-label" htmlFor={`${idPrefix}-exclude-hosting`}>
              <span>{t("离线排除机房 ASN")}</span>
            </label>
            <Switch id={`${idPrefix}-exclude-hosting`} {...form.register("exclude_hosting")} />
          </div>
          <p className="muted" style={{ marginTop: 4, fontSize: 12 }}>
            {t("基于本地 GeoLite2-ASN 与云厂名单排除机房出口。")}
          </p>
        </div>

        <div className="field-group">
          <label className="field-label" htmlFor={`${idPrefix}-asn-excludes`}>
            {t("排除 ASN 列表")}
          </label>
          <Input
            id={`${idPrefix}-asn-excludes`}
            placeholder={t("例如 16509, 24940")}
            {...form.register("asn_excludes_text")}
          />
        </div>

        <div className="field-group">
          <label className="field-label" htmlFor={`${idPrefix}-disable-status-codes`}>
            {t("上游状态码自动禁用")}
          </label>
          <Input
            id={`${idPrefix}-disable-status-codes`}
            placeholder={t("例如 403, 429")}
            {...form.register("disable_on_status_codes_text")}
          />
          <p className="muted" style={{ marginTop: 4, fontSize: 12 }}>
            {t("仅在当前平台禁用命中状态码的节点，不影响其他平台。")}
          </p>
        </div>
      </div>
    </div>
  );
}
