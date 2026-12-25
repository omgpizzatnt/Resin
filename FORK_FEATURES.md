# Resin — Safe Residential IP Edition (`omgpizzatnt/Resin`)

基于上游 [Resinat/Resin](https://github.com/Resinat/Resin) (`806e9f6d`) 整合打造的**安全家宽专精版**，聚焦两个核心目标：

1. **防伪装重复节点耗尽探测性能**（订阅入库前端点去重 + 实测出口 IP Leader/Follower 探测 + 退避与限速）
2. **精准筛选低风控、干净的真家宽**（离线 ASN 机房预筛 + 多源免费 IP 情报交叉验证 + 冻结黑名单 + 上游状态码自动禁用 + 按独立出口 IP 公平分配）

## 核心特性与来源

### 1. 防伪装重复节点 & 探测性能优化（本项目原创 + 社区思路）
- **订阅级端点指纹去重**（`dedup_mode` / `dedup_max_per_endpoint`）：
  - `none`：上游默认行为（仅完全相同节点去重）。
  - `strict_endpoint`：按 `(协议, server, server_port, 认证信息, transport.type, transport.path)` 折叠，忽略 `tag`/`SNI`/`Host`/`ALPN`/`uTLS`/`short_id` 等纯伪装参数。
  - `endpoint`：按 `(协议, server, server_port, 认证信息)` 折叠，忽略全部传输与 TLS 伪装参数。
  - 在入池前执行，**零 outbound 构建、零探测开销**，并在 API 中返回 `dedup_dropped` 计数。
- **实测出口 IP Leader/Follower 探测调度**（`egress_probe_leaders_per_ip`，默认 `2`，`0` 表示全探）：
  - 同一 `egress_ip` 仅选举最多 N 个最健康/最低延迟的 **Leader** 执行周期延迟与出口探测；其余 **Follower** 休眠待命，Leader 熔断时自动晋升。
  - 通过 `GET /api/v1/probe-savings` 查看独立出口 IP 数、Leader 数、抑制的 Follower 数。
- **指数探测退避**（参考 [jackronrau/Resin](https://github.com/jackronrau/Resin)）：连续失败节点按 `2^n` 指数拉长探测间隔（上限 7 天），永久性配置/认证错误直接拉满退避。
- **全局探测限速**（`probe_max_rps`，默认 `0` 不限，参考 [wxh6667/Resin](https://github.com/wxh6667/Resin)）：防止大订阅探测风暴导致半开连接堆积。
- **单订阅禁周期主动探测**（`active_probe_disabled`，参考 [yangbin1322/Resin](https://github.com/yangbin1322/Resin)）：适合按流量计费的家宽订阅，首探获取出口 IP 后跳过周期探测。

### 2. 安全家宽识别、风控过滤与公平分配
- **离线 GeoLite2-ASN + 内置云厂商/机房名单预筛**（参考 [wxh6667/Resin](https://github.com/wxh6667/Resin)）：
  - 通过环境变量 `RESIN_ASN_DB_PATH` 加载本地 `GeoLite2-ASN.mmdb`（缺失自动降级，不影响启动）。
  - 通过 `RESIN_HOSTING_ASN` 以逗号分隔追加自定义机房 ASN。
  - 平台支持 `exclude_hosting` 与 `asn_excludes`；默认开启 `ip_quality_skip_hosting`，跳过已知机房 ASN 的外部质量 API 查询，把配额留给疑似家宽 IP。
- **IP 质量检测 + 质量优先 P2C + 出口冻结黑名单 + CONNECT 重路由**（基于 [yinyuncan/Resin](https://github.com/yinyuncan/Resin/tree/feat/ip-quality-detection)）：
  - 严格按 `egress_ip` 缓存持久化质量记录（100 个同出口节点只查 1 次）。
  - 一键扫描冻结劣质/未测/熔断/超时出口 IP，冻结后自动跳过探测与平台视图。
  - 修复原分支 WebUI `NodesPage` 中「原生 / 广播」显示反转的问题。
- **多源免费无 Key 交叉验证**（整合 [wuzhidexiaoming/Resin](https://github.com/wuzhidexiaoming/Resin/tree/ming) 的 `ipapi.is` / `ip-api.com` 解析器）：
  - 默认开启 `ip_quality_cross_check`，按 provider 家族（`ippure`、`ipapi.is`、`ip-api.com`）各查一次并**保守合并**（欺诈分取最高、任一源判机房则非住宅、任一源标 `proxy`/`vpn`/`tor`/`abuser`/`broadcast` 即保留风险标记）。
  - 平台 `ip_quality_filter` 新增：`block_proxy`、`block_vpn`、`block_tor`、`block_abuser`。
- **按上游 HTTP 状态码平台级自动禁用**（参考 [oneadms/Resin](https://github.com/oneadms/Resin)）：
  - 平台配置 `disable_on_status_codes`（例如 `[403, 429]`）。HTTP 正向代理与反向代理收到目标上游匹配状态码时，仅在**当前平台**立即禁用该节点并持久化到 `cache.db`（不影响全局和其他平台）。
  - 管理接口：`GET /api/v1/platforms/{id}/disabled-nodes`、`DELETE /api/v1/platforms/{id}/disabled-nodes/{hash}`。
- **按独立出口 IP 公平分配**（参考 [wangzheuser/Resin](https://github.com/wangzheuser/Resin/tree/dev)）：
  - 新增 4 种分配策略：`PREFER_UNUSED_IP`、`ROUND_ROBIN_IP`、`RANDOM_IP`、`LEAST_CONNECTIONS`。
  - 先按唯一 `egress_ip` 建桶选出口（彻底消除“同 IP 改 100 个假节点霸占流量”的采样偏差），再在桶内挑延迟最低的路径。

## 新增环境变量与配置项

| 位置 | 字段 | 默认值 | 说明 |
| --- | --- | --- | --- |
| Env | `RESIN_ASN_DB_PATH` | `""` | 本地 `GeoLite2-ASN.mmdb` 路径（可选） |
| Env | `RESIN_HOSTING_ASN` | `""` | 额外机房 ASN 列表，逗号分隔（如 `12345,67890`） |
| Runtime | `ip_quality_cross_check` | `true` | 多源交叉验证并保守合并 |
| Runtime | `ip_quality_skip_hosting` | `true` | 跳过已知机房 ASN 的外部质量查询 |
| Runtime | `egress_probe_leaders_per_ip` | `2` | 同出口 IP 参与周期探测的 Leader 数量（`0` 不限制） |
| Runtime | `probe_max_rps` | `0` | 全局每秒探测上限（`0` 不限制） |
| Subscription | `dedup_mode` | `"none"` | `none` / `strict_endpoint` / `endpoint` |
| Subscription | `dedup_max_per_endpoint` | `1` | 每个端点指纹最多保留节点数（`1..10`） |
| Subscription | `active_probe_disabled` | `false` | 禁用周期主动探测（仅首探拿出口 IP） |
| Platform | `exclude_hosting` | `false` | 排除已知机房/云厂商 ASN |
| Platform | `asn_excludes` | `[]` | 自定义排除的 ASN 列表 |
| Platform | `disable_on_status_codes` | `[]` | 上游返回这些状态码时仅在本平台自动禁用节点 |
| Platform | `ip_quality_filter.block_*` | `false` | `block_proxy` / `block_vpn` / `block_tor` / `block_abuser` |
| Platform | `allocation_policy` | `"BALANCED"` | 新增 `PREFER_UNUSED_IP` / `ROUND_ROBIN_IP` / `RANDOM_IP` / `LEAST_CONNECTIONS` |

## 推荐家宽筛选配置

1. **注水严重的订阅**：设 `dedup_mode: "strict_endpoint"`（或 `"endpoint"`），`dedup_max_per_endpoint: 1` 或 `2`。
2. **安全家宽平台**：
   - `allocation_policy`: `"PREFER_UNUSED_IP"` 或 `"RANDOM_IP"`
   - `exclude_hosting`: `true`
   - `ip_quality_filter`: `enabled: true, max_fraud_score: 20, ip_type: "NATIVE", residential: "RESIDENTIAL", block_proxy: true, block_vpn: true, block_tor: true, block_abuser: true, allow_unknown: false`
   - `disable_on_status_codes`: `[403, 429]`

## 从官方 `Resinat/Resin` 迁移注意事项

1. **先备份数据目录（单向升级，不可直接回滚）**：
   - 启动时会自动执行增量迁移：`state.db` (`000011` → `000015`)、`cache.db` (`000003` → `000005`)，原有订阅、平台、节点与 lease 都会保留。
   - 升级后的数据库目录**不能**直接切回官方镜像，切换前请先备份 `RESIN_STATE_DIR`（`/var/lib/resin`）和 `RESIN_CACHE_DIR`（`/var/cache/resin`）。
2. **旧库 `system_config` 的默认行为变化（重点）**：
   - `GetSystemConfig` 会把旧的 `system_config` JSON 反序列化到空结构体：
     - **IP 质量检测会自动开启**：`FillIPQualityDefaults` 会将 `ip_quality_enabled`、`ip_quality_cross_check`、`ip_quality_skip_hosting` 全部置为 `true`，并填入默认源（`my.123169.xyz`、`my.ippure.com`、`api.ipapi.is`、`ip-api.com`）。启动后会立即经节点发起质量探测；若节点池很大或按流量计费，建议先调低 `ip_quality_qps` / `ip_quality_concurrency`，或关闭多源交叉验证。
     - **`egress_probe_leaders_per_ip` 会读成 `0`（不限）**：旧库缺失该字段时**不会**自动回填为新装默认的 `2`（不像 `circuit_no_egress_disable_after` 会自动回填为 `30m`）。升级后请到 WebUI **系统设置**手动设为 `2`（或 `1`）并保存一次，Leader/Follower 省探测才会生效。
3. **原有订阅与平台行为默认不变**：
   - 订阅：`dedup_mode` 默认 `none`、`dedup_max_per_endpoint` 默认 `1`、`active_probe_disabled` 默认 `false`。需要折叠伪装重节点时再手动改为 `strict_endpoint` 或 `endpoint`。
   - 平台：`exclude_hosting` 默认 `false`、`asn_excludes` / `disable_on_status_codes` 默认 `[]`、`ip_quality_filter` 默认关闭、`allocation_policy` 保持原值。
4. **环境变量与 `GeoLite2-ASN.mmdb`**：
   - 原有环境变量完全兼容（`RESIN_ADMIN_TOKEN`、`RESIN_PROXY_TOKEN` 仍需显式定义）。
   - 离线机房 ASN 预筛需自行挂载 `GeoLite2-ASN.mmdb` 并设置 `RESIN_ASN_DB_PATH`，可选通过 `RESIN_HOSTING_ASN`（逗号分隔）追加自定义机房 ASN。未设置或文件不存在时会自动降级为无操作（不报错）；**若文件存在但损坏或无权限，启动会直接失败**。
5. **WebUI 缓存**：升级后请在浏览器做一次硬刷新（`Ctrl/Cmd+Shift+R`），避免加载旧版静态资源。

## GHCR 镜像

- **镜像地址**：`ghcr.io/omgpizzatnt/resin:latest`（同时推送 `:master`、`:sha-<short>`，支持 `linux/amd64` 与 `linux/arm64`）。
- **触发规则**（见 `.github/workflows/ghcr.yml`）：仅在推送到 `master`/`main`（忽略 `**.md`、`doc/**` 及 `.github/workflows/close-inactive-issues.yml`）或手动 `workflow_dispatch` 时构建（可选 `platforms` 和自定义 `tag`）。
- **可见性提示**：个人账号首次创建的 GHCR Package 默认为 Private；若需免登录拉取，请在 GitHub **Packages → resin → Package settings → Change visibility** 中改为 Public，否则宿主机需先 `docker login ghcr.io`。

