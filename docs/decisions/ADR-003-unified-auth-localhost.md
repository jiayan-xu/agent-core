# ADR-003: 统一鉴权与本机默认（Unified Auth + Localhost Default）

## Status
Accepted

## Date
2026-07-11

## Context
W1（P0）之前，agent-core 的鉴权分散在各 handler，且默认监听可能暴露到非本机网络；桌面壳（Jan/PFAiX）与直接 API 调用方对身份的获取方式不一致，容易出现「旧客户端全 401」或「误暴露端口」两类问题。

需要一套统一、可文档化、向后兼容的鉴权与暴露面策略。

## Decision
1. **统一鉴权中间件** `auth_middleware` 覆盖所有 API（除 onboarding / 静态壳），从请求头解析身份：
   - `x-user-tag` 模式：安装实例自动注册短期身份，agent_key 回退到 `MEMORIA_ADMIN_KEY`（**兼容旧壳与本地联调**）。
   - `x-agent-id` + `x-agent-key` 模式：已向 Memoria 预注册身份的 Agent，用 key 反查 `allowed_ns`。
2. **本机默认**：`host` 默认 `127.0.0.1`；CORS 默认仅放行 `127.0.0.1` / `localhost`：`<port>`；非本机 host 才额外放行对应 origin。
3. **身份反查**：解析出的 `agent_id` 向 Memoria 反查命名空间授权（`get_allowed_ns`），结果短 TTL 缓存（60s）平衡性能与权限即时生效。
4. **密钥不留存内存明文**：鉴权缓存只存 `(badge_token, expires_at)`，不在内存留存用户 key。

## Design
- 中间件在 `main.rs` 以 `from_fn_with_state` 挂到受保护路由；`AuthContext { agent_id, allowed_ns }` 注入 `extensions`，下游 handler 直接取。
- `AppState.ns_cache` / `auth_cache` 为 `tokio::sync::Mutex<HashMap<...>>`，带 TTL 过期。
- 401 统一结构：`{"error":"unauthorized","message":...}`。

## Alternatives Considered
- **每 handler 各自鉴权**：已有痛点，重复且易遗漏 → 否决。
- **仅 x-agent-id 模式**：旧壳无预注册 key 会全 401 → 保留 `x-user-tag` legacy 兼容。

## Consequences
- **正面**：一处鉴权、全 API 覆盖；本机默认杜绝误暴露；旧壳平滑兼容。
- **代价**：新增 Memoria 反查调用（用短 TTL 缓存缓解）。
- **风险**：Memoria 不可用时鉴权链断裂 → 由 P1-5 降级状态机兜底（鉴权失败计入 unhealthy，最终收缩到 MemoriaReadonlyChat）。

## Future Work
- 可选 mTLS / OIDC 接入企业 IdP。
- 审计事件 `AuthFail` 统一上报（见 P2-2）。

## 本地引导通道（2026-12-16）

Memoria 不可达时，鉴权链路此前把 `get_allowed_ns` 的传输失败与明确拒绝一律判 401，
导致托盘无法经 agent-core 重启 Memoria（`POST /api/services/mem/restart` 401）。
现仅在以下条件**全部**成立时放行本地引导通道，返回空 `allowed_ns`：

1. `get_allowed_ns` 失败分类为 `Transport`（连接失败 / 超时 / 读响应失败 / HTTP 5xx）；
2. 对端是回环地址（`ConnectInfo<SocketAddr>` 的 IP `is_loopback()`）；
3. 身份来自 HTTP 头（`auth_middleware` 从 query 注入的 `agent_id` / `agent_key` 不参与引导，避免密钥进 URL 与访问日志），且 `x-agent-id` 严格等于 `tray-local`；
4. `x-agent-key` 与环境变量 `TRAY_AGENT_KEY` 常量时间相等；`TRAY_AGENT_KEY` 未配置或为空时通道整体停用（fail-closed）；
5. 请求路径属于服务编排受保护路由：`/api/services/detail`、`/api/services/tick`、`/api/services/{key}/start|stop|restart`。

- **判定时间预算（2026-12-16 追加）**：仅对引导候选请求（以上 2–5 条本地条件先全部成立）给 Memoria 鉴权查询 `authenticate_with` 的 `get_allowed_ns` 这一个查询加 5 秒预算（`TRAY_BOOTSTRAP_LOOKUP_BUDGET`；参数 `lookup_budget: Option<Duration>`，`None` 不限时）。有预算的候选查询只尝试一次（`McpClient::call_json_typed_once`，无重试与退避），4xx / 畸形响应等明确答复当场按其分类处理，不会在三次尝试加重试退避（合计 1 秒）里耗尽预算被改写成不可达。Memoria 在预算内答复则以其结论为准（明确拒绝仍 401）；超过预算未答复（如进程挂住、端口在听但不应答）按传输不可达（`Unavailable`）处理并进入本地引导分支。**超时只作用于查询本身**：查询之后的审计、`ns_cache` 写入与返回逻辑都在超时之外执行，不会被取消改写；因此超时路径也会如实写入不可达的 `auth_fail` 审计，随后由引导分支的 WARN 与 `auth_bootstrap` 审计记录本次放行。**候选路径上的审计一律不阻塞响应**：`lookup_budget = Some` 时的 `auth_fail`（含明确拒绝 `Denied`）走 `auth_fail_detached`（本地落盘 + 后台上报，不等待远程 `memory_observe`），避免 memoria 给出拒绝后在上报阶段挂住拖慢 401；`lookup_budget = None` 的非候选路径保持原样（`Denied` 仍同步等待远程上报），也不过上加超时（仍走 `call_json_typed` 三次重试）。**2026-12-21 起审计仅本地落盘，见 ADR-006。**
- 回环判定用 `IpAddr::to_canonical().is_loopback()`，兼容 IPv4 映射地址 `::ffff:127.0.0.1`。
- Memoria 明确拒绝（空授予、JSON-RPC 错误如 -32001、身份不存在或被吊销）仍 401，绝不触发引导。
- 引导放行不写 `ns_cache`（不形成可缓存的空授予/冒充身份）；每次放行打 WARN（path、agent_id、原因「memoria 不可达」）并记 `auth_bootstrap` 审计。memoria 不可达触发的 `auth_fail` 与 `auth_bootstrap` 审计本地落盘后远程上报在后台进行（失败丢弃），不阻塞响应；各审计站点（无身份 / 鉴权失败 / 引导放行）均先 clone `st.agent` 锁内 Option 再在锁外执行，不跨 await 持有全局锁。**2026-12-21 起审计仅本地落盘，见 ADR-006。**
- 该通道只影响 `auth_middleware` 路径（`authorize_request`）；handler 内直接调用 `authenticate` 的路径行为不变。
- 主服务默认只绑 127.0.0.1；局域网 updates-only 路由不含服务编排路由。
