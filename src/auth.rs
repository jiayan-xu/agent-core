//! 鉴权层（从 src/main.rs 拆出，P3 重构）。
//!
//! 承载：`authenticate`（X-Agent-Id/X-Agent-Key → Memoria 反查 allowed_ns）、
//! `auth_middleware`（统一鉴权中间件 + 豁免路径）、`AuthContext`（extension 身份）。
//! 纯搬移 + `pub(crate)` 可见性，零行为变更。

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::IntoResponse;

use agent_core::audit::AuditLogger;
use agent_core::mcp_client::{McpCallError, McpClient};

use crate::config::{env_memoria_admin_key, extract_register_badge, memoria_proxy_client};
use crate::state::{AppState, NsCacheEntry};

/// 构造 401 未授权响应
pub(crate) fn unauthorized(message: &str) -> axum::response::Response {
    (
        axum::http::StatusCode::UNAUTHORIZED,
        axum::Json(serde_json::json!({"error": "unauthorized", "message": message})),
    )
        .into_response()
}

/// 鉴权失败原因（2026-12-16）。现状 `Err(Response)` 藏住原因，中间件无法区分
/// 「Memoria 不可达」与「Memoria 明确拒绝」——用最小枚举把原因透出。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthFailure {
    /// 无身份标识（x-agent-id 与 x-user-tag 均未提供）
    NoIdentity,
    /// Memoria 明确拒绝（空授予 / JSON-RPC 错误 / 身份不存在或已吊销）
    Denied,
    /// Memoria 不可达（传输失败 / 超时 / HTTP 5xx），身份未得到判定
    Unavailable,
}

/// 内部鉴权错误：失败分类 + 对外 401 响应（文案保持原样，不暴露内部细节）。
struct AuthError {
    failure: AuthFailure,
    response: axum::response::Response,
}

/// 身份认证：从 header 取 X-Agent-Id + X-Agent-Key，向 Memoria 反查调用者命名空间授权。
/// 成功返回 (agent_id, allowed_ns)；失败返回 401 Response（由调用方 ? 直接返回）。
/// PFAiX toAsciiHeaderValue 的 percent-encode 解码：还原含中文的 agent_id。
/// 仅解码 `%XX`（UTF-8 字节），保留其余字符原样（agent_id 本是 ASCII 安全集）。
pub(crate) fn percent_decode_agent_id(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = &s[i + 1..i + 3];
            if let Ok(b) = u8::from_str_radix(hex, 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 呈现 key 的进程内指纹（仅 ns_cache 命中判定用）。
///
/// 缓存随进程重启清空，只需同进程内稳定；不落盘、不回传。
/// P0 修复（2026-11-23）：旧 `ns_cache` 按 agent_id 单键且命中即返回，
/// 从未校验本次请求的 key——真实 badge 暖一次缓存后，TTL 内任意 key
/// 冒充该身份可过全部受保护端点（生产因果实锤：real→garbage=200，
/// 冷缓存 garbage=401）。
fn agent_key_fingerprint(key: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut h);
    h.finish()
}

/// ns_cache 可用判定：未过期 **且** 指纹与本次请求一致。
///
/// 不一致 → 返回 false → 走 Memoria `get_allowed_ns` 用本次 key 实测验证。
/// 正确 key 的缓存快路径与「Memoria 短暂不可用时的韧性」均保留（指纹
/// 匹配即免 RPC）；错误 key 必付一次 RPC 后 401（fail-closed）。
fn ns_cache_usable(entry: &NsCacheEntry, key_fp: u64, ttl: Duration) -> bool {
    entry.ts.elapsed() < ttl && entry.key_fp == key_fp
}

/// 过渡开关：仅带 x-user-tag 的安装态请求是否必须携带有效 x-agent-key。
///
/// 缺省为开。读 `XTAG_REQUIRE_KEY`，去首尾空白后等于 `0` 才返回假，
/// 变量不存在或读取失败一律返回真。置 `0` 会把「凭 tag 取回既有身份
/// 凭据」的洞整体恢复，仅作短期紧急回滚，不可久留；启用时打一次
/// warn 留痕。
fn xtag_require_key() -> bool {
    match std::env::var("XTAG_REQUIRE_KEY") {
        Ok(v) if v.trim() == "0" => {
            static WARNED: std::sync::Once = std::sync::Once::new();
            WARNED.call_once(|| {
                tracing::warn!("XTAG_REQUIRE_KEY=0 已启用：安装态 x-user-tag 退回自动开户并回传既有身份凭据，此为紧急回滚通道，不得长期开启");
            });
            false
        }
        Ok(_) => true,
        Err(_) => true,
    }
}

/// 鉴权 key 选取（纯函数，无 IO、不读写缓存）。
///
/// 登录态或开关开启时一律取请求头里的 key；只有安装态且开关关闭时
/// 才退回 auth_cache 里的 badge，没有缓存给空串（旧回滚通道）。
fn select_agent_key(
    from_usertag: bool,
    header_key: &str,
    cached_badge: Option<&str>,
    require_key: bool,
) -> String {
    if !from_usertag || require_key {
        header_key.to_string()
    } else if let Some(b) = cached_badge {
        b.to_string()
    } else {
        String::new()
    }
}

pub(crate) async fn authenticate(
    headers: &axum::http::HeaderMap,
    st: &Arc<AppState>,
) -> Result<(String, Vec<String>, bool), axum::response::Response> {
    authenticate_with(headers, st, xtag_require_key())
        .await
        .map_err(|e| e.response)
}

/// 旧签名薄委托：参照 [`authenticate_with_lookup_budget`]，`lookup_budget = None`（不限时）。
async fn authenticate_with(
    headers: &axum::http::HeaderMap,
    st: &Arc<AppState>,
    require_key: bool,
) -> Result<(String, Vec<String>, bool), AuthError> {
    authenticate_with_lookup_budget(headers, st, require_key, None).await
}

/// 鉴权失败审计落点：`Unavailable` 与有查询预算的引导候选路径（`lookup_budget.is_some()`）
/// 无论失败分类（含 `Denied`）一律走 detached 入口，避免审计拖慢 401。
/// 无预算的非候选路径走同步入口。（2026-12-21 起审计仅本地落盘，见 ADR-006。）
async fn audit_auth_fail(
    logger: &AuditLogger,
    lookup_budget: Option<Duration>,
    failure: AuthFailure,
    agent_id: &str,
    detail: &str,
) {
    if failure == AuthFailure::Unavailable || lookup_budget.is_some() {
        logger.auth_fail_detached(agent_id, detail).await;
    } else {
        logger.auth_fail(agent_id, detail).await;
    }
}

/// 同 [`authenticate_with`]，但 `get_allowed_ns` 查询可受 `lookup_budget` 限时：
/// `None` 不限时；`Some(budget)` 只对 `mcp.call_json_typed_once("get_allowed_ns", ...)`
/// 这一个单次尝试查询套超时，超时按传输不可达（`Unavailable`）处理。查询得出明确
/// 拒绝之后的所有逻辑（回滚通道、审计、缓存、返回）都在超时之外执行，不会被取消改写。
async fn authenticate_with_lookup_budget(
    headers: &axum::http::HeaderMap,
    st: &Arc<AppState>,
    require_key: bool,
    lookup_budget: Option<Duration>,
) -> Result<(String, Vec<String>, bool), AuthError> {
    // 身份：优先 x-agent-id；否则回退 x-user-tag（默认仍须有效 x-agent-key，仅回滚开关置 0 时走旧自动开户）。
    let raw_agent_id = headers
        .get("x-agent-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    // PFAiX 对含中文的 agent_id 做 percent-encode，此处解码还原真实 agent_id。
    let raw_agent_id = percent_decode_agent_id(&raw_agent_id);
    let user_tag = headers
        .get("x-user-tag")
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.chars()
                .filter(|c| c.is_alphanumeric() || *c == '_' || *c == '-')
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_default();
    let (agent_id, from_usertag) = if !raw_agent_id.is_empty() {
        (raw_agent_id, false)
    } else if !user_tag.is_empty() {
        (user_tag, true)
    } else {
        // P2-2：鉴权失败审计（无身份）；先 clone 锁内 Option 再锁外审计，不跨 await 持锁
        let agent = st.agent.lock().await.clone();
        if let Some(a) = agent {
            a.audit_logger
                .auth_fail("", "缺少身份标识（x-agent-id / x-user-tag 均未提供）")
                .await;
        }
        return Err(AuthError {
            failure: AuthFailure::NoIdentity,
            response: unauthorized("请先通过 /api/register 注册身份"),
        });
    };

    let cfg_admin = st.config.lock().await.memoria_admin_key.clone();
    let admin_key = env_memoria_admin_key(&cfg_admin);
    let cached_badge = {
        let cache = st.auth_cache.lock().await;
        cache.get(&agent_id).map(|(b, _)| b.clone())
    };
    // 鉴权 key 一律由 select_agent_key 决定：登录态或开关开启取请求头
    // x-agent-key；安装态且开关关闭才退回 auth_cache（旧回滚通道）。
    let header_key = headers
        .get("x-agent-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let agent_key =
        select_agent_key(from_usertag, &header_key, cached_badge.as_deref(), require_key);
    let server = {
        let cfg = st.config.lock().await;
        cfg.server.clone()
    };
    let key_fp = agent_key_fingerprint(&agent_key);
    let mut allowed_ns: Vec<String> = {
        let cache = st.ns_cache.lock().await;
        // P0（2026-11-23）：命中仍须 key 指纹一致，否则任意 key 可冒充已缓存身份。
        match cache.get(&agent_id) {
            Some(e) if ns_cache_usable(e, key_fp, Duration::from_secs(60)) => {
                e.enriched_ns.clone()
            }
            _ => Vec::new(),
        }
    };
    if allowed_ns.is_empty() {
        let mut ns_failure: Option<AuthFailure> = None;
        let mcp = McpClient::new(&server, &agent_id, &agent_key);
        let query_args = serde_json::json!({});
        let query_result = match lookup_budget {
            Some(budget) => {
                // 有预算的引导候选查询只尝试一次（无重试与退避）：预算超时只表示
                // 这一次答复没能在预算内到达，4xx / 畸形响应当场按其答复分类。
                match tokio::time::timeout(
                    budget,
                    mcp.call_json_typed_once("get_allowed_ns", &query_args),
                )
                .await
                {
                    Ok(r) => r,
                    Err(_) => Err(McpCallError::Transport(
                        "get_allowed_ns 查询超过引导预算".to_string(),
                    )),
                }
            }
            None => mcp.call_json_typed("get_allowed_ns", &query_args).await,
        };
        match query_result {
            Ok(v) => {
                allowed_ns = v
                    .get("allowed_ns")
                    .and_then(|a| a.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
            }
            // 传输不可达与对端明确拒绝（JSON-RPC 错误/4xx/畸形响应）必须分开：
            // 前者身份未得到判定（Unavailable），后者就是拒绝（Denied）。
            Err(McpCallError::Transport(_)) => ns_failure = Some(AuthFailure::Unavailable),
            Err(McpCallError::Rpc(_)) => ns_failure = Some(AuthFailure::Denied),
        }
        // 过渡开关回滚通道：仅当 XTAG_REQUIRE_KEY=0（require_key 为假）时，
        // 安装实例（x-user-tag）才允许用管理密钥自动开户；缺省（开关为真）时
        // 安装态必须携带有效 x-agent-key，本服务不再代取凭据、不再代开户。
        // 置 0 会恢复「凭 tag 取回既有身份凭据」的洞，不得长期开启。
        // 保留原因：pfaix-desktop 壳的会议页与设置页目前只发安装标识。待这两处
        // 改走带凭据的通道后，本分支连同 XTAG_REQUIRE_KEY 开关一起删除。
        // 登录模式（x-agent-id 已带 user_id）若身份不存在，必须走 Memoria
        // `register_user` 建号（带口令），禁止此处用 admin key 无口令自动建号。
        if allowed_ns.is_empty() && !admin_key.is_empty() && from_usertag && !require_key {
            // B2（选项2）：每个 PFAiX 安装实例分配独立 `agent/{install_id}` ns，
            // 使安装间身份彼此隔离；同时保留组织级 ns `org/cs-pufa-2nd-thermal`，
            // 以维持 dashboard 等共享工具的可见性（其 mcp_source 位于 org/… 子树，
            // 工具门控依赖 allowed_ns 覆盖该子树，见 agent.toml）。两 ns 以逗号写入
            // 同一 namespace 字段，Memoria `get_allowed_ns` 会按逗号拆分回传，从而
            // 后续请求（缓存失效后重查）仍同时持有这两个 ns，不会因回读而丢失 dashboard。
            let install_ns = format!("agent/{},org/cs-pufa-2nd-thermal", agent_id);
            // 身份 = jarvis/admin 配对客户端；admin_key 仅作 register 参数
            let reg = memoria_proxy_client(&server, &cfg_admin);
            if let Ok(text) = reg
                .call_json(
                    "register_agent",
                    &serde_json::json!({
                        "agent_id": &agent_id,
                        "display_name": &agent_id,
                        "admin_key": &admin_key,
                        "namespace": &install_ns
                    }),
                )
                .await
            {
                if let Some(b) = extract_register_badge(&text) {
                    st.auth_cache
                        .lock()
                        .await
                        .insert(agent_id.clone(), (b, std::time::Instant::now()));
                }
            }
            allowed_ns = vec![
                format!("agent/{}", agent_id),
                "org/cs-pufa-2nd-thermal".to_string(),
            ];
        }
        // SECFIX 2026-11-21：移除了「登录态 badge 失效自愈」块。
        // 原实现允许仅凭自称的 x-agent-id（无有效 x-agent-key）经 admin key
        // 自动重新注册并授予授权命名空间 —— 等于任意伪造 agent_id 即可冒充
        // 任意同事身份（渗透测试实证）。现要求登录态身份必须携带有效 badge
        // （x-agent-key），失效时客户端按正常登录流程重新取 badge。
        if allowed_ns.is_empty() {
            let failure = ns_failure.unwrap_or(AuthFailure::Denied);
            // P2-2：鉴权失败审计（身份校验未通过）
            // 文案与实际原因一致：传输不可达 ≠ Memoria 未返回命名空间，否则同一请求
            // 随后经本地引导放行时，审计里会同时出现互相矛盾的 auth_fail/auth_bootstrap。
            let detail = match failure {
                AuthFailure::Unavailable => "Memoria 不可达，未能校验身份",
                _ => "身份校验未通过（Memoria 未返回授权命名空间）",
            };
            let agent = st.agent.lock().await.clone();
            if let Some(a) = agent {
                audit_auth_fail(&a.audit_logger, lookup_budget, failure, &agent_id, detail).await;
            }
            // 不向外部暴露内部错误细节（R6）
            return Err(AuthError {
                failure,
                response: unauthorized("身份校验失败，请稍后重试"),
            });
        }
        // P0：固废本部门工具包 ns  enrichment，保证 dashboard 技能可见。
        // P1-1b：缓存同时保留 Memoria 原始授予——enrich 仅为读/技能可见性，
        // 写闸（feedback 等）须用原始授予，否则任意认证 agent 可借 org ns
        // 越权写共享库（Memoria badge 并未授予该 ns）。
        let raw_ns = allowed_ns.clone();
        agent_core::dept_ops::enrich_allowed_ns(&mut allowed_ns);
        st.ns_cache.lock().await.insert(
            agent_id.clone(),
            NsCacheEntry {
                key_fp,
                raw_ns,
                enriched_ns: allowed_ns.clone(),
                ts: std::time::Instant::now(),
            },
        );
    }
    Ok((agent_id, allowed_ns, from_usertag))
}

#[derive(Clone)]
pub(crate) struct AuthContext {
    pub(crate) agent_id: String,
    pub(crate) allowed_ns: Vec<String>,
    /// D0-NS（D4）：仅 x-user-tag（无 x-agent-id）的 legacy 安装身份
    pub(crate) from_usertag: bool,
}

/// 请求级鉴权入口（auth_middleware 唯一调用点；测试可直接调用）。
///
/// 本地引导通道（2026-12-16）：当且仅当 Memoria 传输不可达（Unavailable）且
/// 身份来自 HTTP 头（非 query 注入）/ 对端回环 / x-agent-id=tray-local /
/// x-agent-key 等于 TRAY_AGENT_KEY / 路径为服务编排受保护路由全部成立时放行，
/// allowed_ns 为空且不写 ns_cache。Memoria 明确拒绝（Denied）绝不触发引导。
pub(crate) async fn authorize_request(
    headers: &axum::http::HeaderMap,
    st: &Arc<AppState>,
    path: &str,
    peer: Option<std::net::IpAddr>,
    identity_from_query: bool,
) -> Result<(String, Vec<String>, bool), axum::response::Response> {
    authorize_request_with_budget(
        headers,
        st,
        path,
        peer,
        identity_from_query,
        TRAY_BOOTSTRAP_LOOKUP_BUDGET,
    )
    .await
}

/// 同 [`authorize_request`](authorize_request)，但引导候选请求等待 Memoria
/// 鉴权结论的时间预算由调用方给定（生产传 [`TRAY_BOOTSTRAP_LOOKUP_BUDGET`]，
/// 单测可调短）。
///
/// 预算语义：仅对引导候选请求的 `get_allowed_ns` 查询套预算；Memoria 在预算内
/// 答复则以其结论为准（明确拒绝仍 401），超过预算未答复按 `Unavailable` 处理
/// 并进入既有本地引导分支。查询之后的审计/缓存/返回逻辑都在超时之外执行。
/// 非候选请求保持原路径、不加超时（`lookup_budget = None`）。
async fn authorize_request_with_budget(
    headers: &axum::http::HeaderMap,
    st: &Arc<AppState>,
    path: &str,
    peer: Option<std::net::IpAddr>,
    identity_from_query: bool,
    budget: Duration,
) -> Result<(String, Vec<String>, bool), axum::response::Response> {
    // 纯本地检查、无副作用：先算候选再决定是否给 authenticate_with 套预算。
    let candidate = tray_bootstrap_allowed(headers, path, peer, identity_from_query);
    let auth_result = if candidate {
        authenticate_with_lookup_budget(headers, st, xtag_require_key(), Some(budget)).await
    } else {
        authenticate_with(headers, st, xtag_require_key()).await
    };
    match auth_result {
        Ok(ok) => Ok(ok),
        Err(e) => {
            if e.failure == AuthFailure::Unavailable && candidate {
                tracing::warn!(
                    target: "auth",
                    path = %path,
                    agent_id = TRAY_BOOTSTRAP_AGENT_ID,
                    reason = "memoria 不可达",
                    "本地引导通道放行：memoria 不可达，tray-local 经回环调用服务编排路由"
                );
                let agent = st.agent.lock().await.clone();
                if let Some(a) = agent {
                    a.audit_logger
                        .auth_bootstrap(
                            TRAY_BOOTSTRAP_AGENT_ID,
                            &format!("path={path} reason=memoria_unreachable"),
                        )
                        .await;
                }
                // allowed_ns 为空且不写 ns_cache：引导权限只覆盖服务编排受保护路由
                // 的中间件放行，不形成可缓存的命名空间授予。
                return Ok((TRAY_BOOTSTRAP_AGENT_ID.to_string(), Vec::new(), false));
            }
            Err(e.response)
        }
    }
}

const TRAY_BOOTSTRAP_AGENT_ID: &str = "tray-local";
/// 引导候选请求等待 Memoria 鉴权结论的时间预算（2026-12-16）：
/// memoria 挂住不应答时，完整重试链可达 90s+，而托盘请求 45s 超时；
/// 预算内未答复按不可达进入本地引导分支。
const TRAY_BOOTSTRAP_LOOKUP_BUDGET: Duration = Duration::from_secs(5);

/// 常量时间等值比较（等长时逐字节异或累积；长度不同直接 false）。
fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 服务编排受保护路由（routes.rs protected 组）：
/// `/api/services/detail`、`/api/services/tick`、`/api/services/{key}/start|stop|restart`。
fn is_tray_service_route(path: &str) -> bool {
    if path == "/api/services/detail" || path == "/api/services/tick" {
        return true;
    }
    let Some(rest) = path.strip_prefix("/api/services/") else {
        return false;
    };
    let mut segs = rest.split('/');
    let (Some(key), Some(action), None) = (segs.next(), segs.next(), segs.next()) else {
        return false;
    };
    !key.is_empty() && matches!(action, "start" | "stop" | "restart")
}

/// 托盘本地身份判定（只比头与环境变量，不查 memoria 也不看对端）：
/// `x-agent-id` 严格为 `tray-local`，`x-agent-key` 常量时间等于环境变量 `TRAY_AGENT_KEY`。
/// 环境变量未配置、为空，或头缺失都按不匹配处理（fail-closed）。
pub(crate) fn is_tray_identity(headers: &axum::http::HeaderMap) -> bool {
    let header_id = headers
        .get("x-agent-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if header_id != TRAY_BOOTSTRAP_AGENT_ID {
        return false;
    }
    let Ok(expected) = std::env::var("TRAY_AGENT_KEY") else {
        return false;
    };
    let expected = expected.trim();
    if expected.is_empty() {
        return false;
    }
    let header_key = headers
        .get("x-agent-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if header_key.is_empty() {
        return false;
    }
    constant_time_eq(header_key, expected)
}

/// 托盘本地引导通道条件（全部满足才为真；`TRAY_AGENT_KEY` 未配置或为空 → 停用 fail-closed）：
/// 身份来自 HTTP 头（非 query 注入）+ 对端回环 + `x-agent-id` 严格等于 `tray-local` +
/// `x-agent-key` 常量时间等于 `TRAY_AGENT_KEY` + 路径属于服务编排受保护路由。
fn tray_bootstrap_allowed(
    headers: &axum::http::HeaderMap,
    path: &str,
    peer: Option<std::net::IpAddr>,
    identity_from_query: bool,
) -> bool {
    // 身份必须来自 HTTP 头：query 注入的 agent_id / agent_key（EventSource 路径）会进
    // URL 与访问日志，不得作为托盘引导凭据（fail-closed）。
    if identity_from_query {
        return false;
    }
    let Some(ip) = peer else {
        return false;
    };
    // IPv4 映射的 IPv6 地址（如 ::ffff:127.0.0.1）需先规范化为 IPv4 再判回环：
    // `IpAddr::is_loopback()` 对 `::ffff:127.0.0.1` 返回 false。
    if !ip.to_canonical().is_loopback() {
        return false;
    }
    if !is_tray_service_route(path) {
        return false;
    }
    is_tray_identity(headers)
}

/// 统一鉴权中间件。成功时把身份写入 extension；失败直接返回 401。
/// 豁免路径：静态壳 / 健康检查 / 注册/登录 onboarding。
pub(crate) async fn auth_middleware(
    State(st): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> axum::response::Response {
    let path = request.uri().path();
    let exempt = path == "/"
        || path == "/health"
        || path == "/api/register"
        || path == "/api/register_user"
        || path == "/api/login"
        || path == "/api/config";
    if exempt {
        return next.run(request).await;
    }
    // 本地引导通道边界输入：请求路径 + 对端地址（主服务挂了 ConnectInfo）。
    let path_for_auth = request.uri().path().to_string();
    let peer = request
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|ci| ci.0.ip());
    // SECFIX 2026-11-21：EventSource 无法自定义 header，GET /api/chat/stream 允许
    // 通过 query 参数 agent_id / agent_key 携带身份（query 值保持原始编码，
    // authenticate 内部统一做 percent_decode）。
    let mut headers = request.headers().clone();
    let mut identity_from_query = false;
    if !headers.contains_key("x-agent-id") {
        if let Some(q) = request.uri().query() {
            let mut q_agent_id = String::new();
            let mut q_agent_key = String::new();
            for pair in q.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    match k {
                        "agent_id" => q_agent_id = v.to_string(),
                        "agent_key" => q_agent_key = v.to_string(),
                        _ => {}
                    }
                }
            }
            if !q_agent_id.is_empty() {
                if let Ok(hv) = axum::http::HeaderValue::from_str(&q_agent_id) {
                    headers.insert("x-agent-id", hv);
                    // 记录身份来自 query：仅用于拒绝托盘本地引导（普通鉴权行为不变）。
                    identity_from_query = true;
                }
                if !q_agent_key.is_empty() {
                    if let Ok(hv) = axum::http::HeaderValue::from_str(&q_agent_key) {
                        headers.insert("x-agent-key", hv);
                    }
                }
            }
        }
    }
    match authorize_request(&headers, &st, &path_for_auth, peer, identity_from_query).await {
        Ok((agent_id, allowed_ns, from_usertag)) => {
            let mut req = request;
            req.extensions_mut().insert(AuthContext {
                agent_id,
                allowed_ns,
                from_usertag,
            });
            next.run(req).await
        }
        Err(resp) => resp,
    }
}

// ═══ 部门经理（负责人）解析（2026-09-13）═══
//
// 权威定义（与 memoria 推广方案 P1-1「负责人模板」一致）：
//   注册表 entry 满足 permission=read_write 且 allowed_ns 含 org/<company>/dept/<slug>
//   → 该 agent 是部门 <slug> 的经理。
// agent-core 不自建名单（防双源漂移），定时（TTL 300s，懒刷新）从 memoria
// agent_list 同步；memoria 侧改权限即生效，最长滞后 5 分钟。
// 用途：会议邀请/结束放行（本部门 scope）、审批台部门内可见可批。

use std::collections::HashSet;

/// 部门注册表快照：成员归属 + 经理管辖（均从 agent_list 的 ns/permission 导出）。
pub(crate) struct DeptCache {
    /// agent_id → 所属部门 slug 集合（ns 中 org/<co>/dept/<slug> 段导出；
    /// 含 proj 子路径如 dept/engineering/proj/gufei → 归 engineering）
    pub(crate) members: std::collections::HashMap<String, HashSet<String>>,
    /// agent_id → 管辖部门 slug 集合（permission=read_write 者）
    pub(crate) managers: std::collections::HashMap<String, HashSet<String>>,
    pub(crate) refreshed_at: std::time::Instant,
}

impl DeptCache {
    fn from_agent_list(v: &serde_json::Value) -> Self {
        let mut members = std::collections::HashMap::new();
        let mut managers = std::collections::HashMap::new();
        let is_manager = |perm: &str| perm == "read_write" || perm == "admin";
        let arr = v.get("agents").and_then(|a| a.as_array());
        for a in arr.into_iter().flatten() {
            let id = a.get("agent_id").and_then(|x| x.as_str()).unwrap_or("");
            if id.is_empty() {
                continue;
            }
            let ns = a.get("namespace").and_then(|x| x.as_str()).unwrap_or("");
            let perm = a.get("permission").and_then(|x| x.as_str()).unwrap_or("");
            // ns 逗号分隔多段；扫 dept/<slug> 段（兼容旧式 dept/<co> 公司段：仅当
            // 段前缀是 org/<company> 时才把 dept 后一段当部门 slug）
            let mut depts = HashSet::new();
            for seg in ns.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                let parts: Vec<&str> = seg.split('/').collect();
                // 现代 ns：org/<company>/dept/<slug>；旧式公司段 dept/<company> 段首即 dept（i==0），
                // 用 i>=1 区分——dept 前还有段说明挂在 org/agent 等前缀下
                for i in 0..parts.len().saturating_sub(1) {
                    if parts[i] == "dept" && i >= 1 && !parts[i + 1].is_empty() {
                        depts.insert(parts[i + 1].to_string());
                    }
                }
            }
            if !depts.is_empty() {
                members.insert(id.to_string(), depts.clone());
                if is_manager(perm) {
                    managers.insert(id.to_string(), depts);
                }
            }
        }
        Self { members, managers, refreshed_at: std::time::Instant::now() }
    }
}

const DEPT_CACHE_TTL: Duration = Duration::from_secs(300);

/// 懒刷新部门注册表快照（TTL 300s；刷新含 memoria MCP 往返，调用方须在 agent 全局锁外调用）。
pub(crate) async fn dept_registry(st: &Arc<AppState>) -> Option<std::sync::Arc<DeptCache>> {
    // 快路径：缓存新鲜直接用（clone Arc，不复制集合）
    {
        let g = st.dept_cache.lock().await;
        if let Some(c) = g.as_ref() {
            if c.refreshed_at.elapsed() < DEPT_CACHE_TTL {
                return Some(c.clone());
            }
        }
    }
    // 过期：异步刷新（防并发击穿：占住锁期间其他请求等本次结果）
    let mut g = st.dept_cache.lock().await;
    if let Some(c) = g.as_ref() {
        if c.refreshed_at.elapsed() < DEPT_CACHE_TTL {
            return Some(c.clone());
        }
    }
    let (server, cfg_admin) = {
        let cfg = st.config.lock().await;
        (cfg.server.clone(), cfg.memoria_admin_key.clone())
    };
    let client = memoria_proxy_client(&server, &cfg_admin);
    match client.call_json("agent_list", &serde_json::json!({})).await {
        Ok(v) => {
            let cache = std::sync::Arc::new(DeptCache::from_agent_list(&v));
            *g = Some(cache.clone());
            tracing::debug!("部门注册表已刷新：成员 {} 人 / 经理 {} 人",
                cache.members.len(), cache.managers.len());
            Some(cache)
        }
        Err(e) => {
            // 刷新失败：用过期快照兜底（权限收放最长滞后到 memoria 恢复），无快照则 None
            tracing::warn!("部门注册表刷新失败（沿用旧快照）: {}", e);
            g.as_ref().map(|c| c.clone())
        }
    }
}

/// caller 管辖的部门 slug 集合（无注册表/未注册 → 空集）
pub(crate) async fn managed_depts(st: &Arc<AppState>, caller: &str) -> HashSet<String> {
    match dept_registry(st).await {
        Some(c) => c.managers.get(caller).cloned().unwrap_or_default(),
        None => HashSet::new(),
    }
}

/// agent 所属部门 slug 集合（用于判断审批项归属；未知身份 → 空集）
pub(crate) async fn member_depts(st: &Arc<AppState>, agent_id: &str) -> HashSet<String> {
    match dept_registry(st).await {
        Some(c) => c.members.get(agent_id).cloned().unwrap_or_default(),
        None => HashSet::new(),
    }
}

/// caller 是否管辖会议 scope（scope 形如 "dept:<slug>"；非部门 scope 或无权 → false）
pub(crate) async fn caller_manages_scope(
    st: &Arc<AppState>,
    caller: &str,
    scope: Option<&str>,
) -> bool {
    let Some(sc) = scope else { return false };
    let Some(slug) = sc.strip_prefix("dept:") else { return false };
    managed_depts(st, caller).await.contains(slug)
}

#[cfg(test)]
mod dept_cache_tests {
    use super::*;

    #[test]
    fn parses_managers_and_members_from_agent_list() {
        let v = serde_json::json!({ "agents": [
            { "agent_id": "mgr_eng", "namespace": "agent/mgr_eng,org/cs-pufa-2nd-thermal/dept/engineering", "permission": "read_write" },
            { "agent_id": "staff", "namespace": "agent/staff,org/cs-pufa-2nd-thermal/dept/engineering", "permission": "user" },
            { "agent_id": "gufei_staff", "namespace": "agent/g,org/cs-pufa-2nd-thermal/dept/engineering/proj/gufei", "permission": "user" },
            { "agent_id": "legacy_org", "namespace": "agent/l,dept/cs-pufa-2nd-thermal", "permission": "read_write" }
        ]});
        let c = DeptCache::from_agent_list(&v);
        assert!(c.managers.contains_key("mgr_eng"), "read_write + dept ns → 经理");
        assert!(!c.managers.contains_key("staff"), "user 权限不算经理");
        let eng = c.members.get("gufei_staff").unwrap();
        assert!(eng.contains("engineering"), "proj 子路径归到部门");
        assert!(!c.managers.contains_key("legacy_org"), "旧式 dept/<company> 公司段不当部门");
        assert!(c.members.get("legacy_org").is_none(), "公司段不产生部门归属");
    }
}

#[cfg(test)]
mod ns_cache_gate_tests {
    use super::*;

    fn entry(key_fp: u64, age: Duration) -> NsCacheEntry {
        NsCacheEntry {
            key_fp,
            raw_ns: vec!["agent/x".to_string()],
            enriched_ns: vec!["agent/x".to_string()],
            ts: std::time::Instant::now() - age,
        }
    }

    #[test]
    fn fingerprint_is_stable_for_same_key_and_differs_otherwise() {
        assert_eq!(
            agent_key_fingerprint("secret"),
            agent_key_fingerprint("secret")
        );
        assert_ne!(
            agent_key_fingerprint("secret"),
            agent_key_fingerprint("garbage")
        );
        assert_ne!(agent_key_fingerprint(""), agent_key_fingerprint("secret"));
    }

    /// P0 回归锁：缓存命中须同时满足「未过期 + key 指纹一致」。
    /// 指纹不一致 → 必须回退 Memoria 用本次 key 实测——否则
    /// 「真实 badge 暖一次缓存 → TTL 内任意 key 冒充该身份」复发
    /// （2026-11-23 生产因果实锤的正是这个洞）。
    #[test]
    fn cache_hit_requires_matching_key_fingerprint() {
        let ttl = Duration::from_secs(60);
        let fp = agent_key_fingerprint("real-badge");
        // 未过期 + 指纹一致 → 命中（正确 key 的快路径与断网韧性保留）
        assert!(ns_cache_usable(
            &entry(fp, Duration::from_secs(5)),
            fp,
            ttl
        ));
        // 指纹不一致 → 拒（垃圾 key 即使缓存新鲜也走 Memoria）
        assert!(!ns_cache_usable(
            &entry(fp, Duration::from_secs(5)),
            agent_key_fingerprint("garbage"),
            ttl
        ));
        // 过期 → 拒（权限即时生效语义保留）
        assert!(!ns_cache_usable(
            &entry(fp, Duration::from_secs(120)),
            fp,
            ttl
        ));
    }

    /// 源码锚定：authenticate 的缓存读取必须经过 ns_cache_usable 闸，
    /// 且指纹由本次请求的 agent_key 计算——防将来改回「按 agent_id 直信」。
    #[test]
    fn authenticate_cache_read_goes_through_usable_gate() {
        let source: &str = include_str!("auth.rs");
        // 只取 authenticate_with_lookup_budget 函数体（止于其后的 AuthContext
        // 定义），排除本测试模块内对 ns_cache_usable 的正常调用
        let auth_body: &str = source
            .split("async fn authenticate_with_lookup_budget(")
            .nth(1)
            .expect("authenticate_with_lookup_budget")
            .split("pub(crate) struct AuthContext")
            .next()
            .expect("auth_body end anchor");
        // 拼接构造锚点，避免测试自身字面量自匹配（include_str! 含本测试）
        let fp_needle: &str = concat!("agent_key_fingerprint(", "&agent_key)");
        let gate_needle: &str = concat!("ns_cache", "_usable(");
        assert!(
            auth_body.contains(fp_needle),
            "fingerprint must be computed from the presented key"
        );
        let gate_rel = auth_body
            .find(gate_needle)
            .expect("cache read must go through ns_cache_usable");
        // 闸应落在 authenticate 开头的缓存读段
        assert!(gate_rel < 3000, "usable gate too deep: offset={gate_rel}");
        assert_eq!(auth_body.matches(gate_needle).count(), 1);
    }
}

#[cfg(test)]
mod xtag_gate_tests {
    //! x-user-tag 鉴权闸用例（先红后绿：覆盖失败形态、回归守护与开关护栏）。
    //!
    //! 安全闸（硬要求）：行为用例构造的 Config.server 必须显式指向本机回环
    //! （假 memoria 临时端口或死端口 http://127.0.0.1:1），并在调用 authenticate
    //! 之前断言，绝不允许落回缺省的生产 memoria http://127.0.0.1:9003。
    //! 假 memoria 只记录方法名与布尔判定，绝不记录任何请求头的值。

    use super::*;
    use crate::test_support::{
        assert_safe_server, build_state, FakeMemoria, ADMIN_TAG, MINTED_BADGE, TAG_ID, TEST_KEY,
    };

    // ── 请求头构造 ──

    /// 默认请求头：只带 x-user-tag: office-agent。
    fn tag_only_headers() -> axum::http::HeaderMap {
        let mut h = axum::http::HeaderMap::new();
        h.insert("x-user-tag", axum::http::HeaderValue::from_static(TAG_ID));
        h
    }

    /// tag + 有效请求头 key。
    fn tag_with_key_headers() -> axum::http::HeaderMap {
        let mut h = tag_only_headers();
        h.insert("x-agent-key", axum::http::HeaderValue::from_static(TEST_KEY));
        h
    }

    /// 只带 x-user-tag: admin。
    fn admin_tag_only_headers() -> axum::http::HeaderMap {
        let mut h = axum::http::HeaderMap::new();
        h.insert("x-user-tag", axum::http::HeaderValue::from_static(ADMIN_TAG));
        h
    }

    /// 登录态：x-agent-id + x-agent-key。
    fn login_headers() -> axum::http::HeaderMap {
        let mut h = axum::http::HeaderMap::new();
        h.insert("x-agent-id", axum::http::HeaderValue::from_static(TAG_ID));
        h.insert("x-agent-key", axum::http::HeaderValue::from_static(TEST_KEY));
        h
    }

    // ── 用例 ──

    /// 用例 1：memoria 不可达时，只带 tag 必须被拒（401）。
    #[tokio::test]
    async fn tag_only_request_is_rejected_when_memoria_unreachable() {
        let env = build_state("http://127.0.0.1:1").await;
        assert_safe_server(&env.st).await;
        let headers = tag_only_headers();
        let res = authenticate(&headers, &env.st).await;
        let ok = res.is_ok();
        assert!(
            !ok,
            "tag-only request must be rejected when memoria is unreachable (ok={ok})"
        );
        let resp = res.err().expect("checked !ok");
        assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED);
    }

    /// 用例 2：只带 tag 指向既有身份，不得换取其 badge，不得触发自动开户。
    #[tokio::test]
    async fn tag_naming_existing_identity_does_not_obtain_its_badge() {
        let fake = FakeMemoria::spawn();
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let headers = tag_only_headers();
        let res = authenticate(&headers, &env.st).await;
        let ok = res.is_ok();
        assert!(
            !ok,
            "tag naming an existing identity must be rejected (ok={ok})"
        );
        let resp = res.err().expect("checked !ok");
        assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED);

        let cached = env.st.auth_cache.lock().await.contains_key(TAG_ID);
        assert!(
            !cached,
            "auth_cache must not contain the tag identity (contains={cached})"
        );

        let saw_register = fake
            .shared
            .methods
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.as_str() == "register_agent");
        assert!(
            !saw_register,
            "fake memoria must not receive register_agent (saw={saw_register})"
        );
    }

    /// 用例 3：tag + 有效请求头 key，必须用该 key 校验并写入指纹。
    #[tokio::test]
    async fn tag_with_valid_header_key_is_verified_against_that_key() {
        let fake = FakeMemoria::spawn();
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let headers = tag_with_key_headers();
        let res = authenticate(&headers, &env.st).await;
        let (agent_id, _allowed_ns, from_usertag) =
            res.unwrap_or_else(|_| panic!("tag + valid header key must authenticate"));
        assert_eq!(agent_id, TAG_ID);
        assert!(from_usertag);

        let fp_ok = env
            .st
            .ns_cache
            .lock()
            .await
            .get(TAG_ID)
            .map(|e| e.key_fp)
            == Some(agent_key_fingerprint(TEST_KEY));
        assert!(
            fp_ok,
            "ns_cache key_fp must equal fingerprint of the presented header key (fp_ok={fp_ok})"
        );

        let key_ok = {
            let flags = fake.shared.get_allowed_ns_key_ok.lock().unwrap();
            !flags.is_empty() && flags.iter().all(|b| *b)
        };
        assert!(
            key_ok,
            "fake memoria get_allowed_ns must see the presented header key (key_ok={key_ok})"
        );
    }

    /// 用例 4（回归守护）：登录态 key 行为不变，改前改后都应绿。
    #[tokio::test]
    async fn login_mode_key_is_unchanged() {
        let fake = FakeMemoria::spawn();
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let headers = login_headers();
        let res = authenticate(&headers, &env.st).await;
        let (_agent_id, _allowed_ns, from_usertag) =
            res.unwrap_or_else(|_| panic!("login mode with valid key must authenticate"));
        assert!(
            !from_usertag,
            "login mode must not be marked as usertag (from_usertag={from_usertag})"
        );
    }

    /// 用例 5（源码锚定）：自动开户必须被 !require_key 闸住，key 选取走 select_agent_key。
    #[test]
    fn authenticate_auto_register_is_gated_by_require_key() {
        let source: &str = include_str!("auth.rs");
        // 只取 authenticate 函数体（外层 + 内层 authenticate_with，止于 AuthContext 定义），
        // 排除两个测试模块内的字面量自匹配。
        let after_start: &str = source
            .split(concat!("pub(crate) async fn ", "authenticate("))
            .nth(1)
            .expect("authenticate");
        // `.split(...).next()` 永远返回 Some，锚点缺失时会静默取到文件余下
        // 全部内容；改用 find，锚点找不到就断言失败。
        let end_rel = after_start
            .find("pub(crate) struct AuthContext")
            .expect("auth_body end anchor");
        let auth_body: &str = &after_start[..end_rel];
        let gate_needle: &str = concat!("!", "require_key");
        let select_needle: &str = concat!("select_agent_key", "(");
        // 自动开户 if 的条件锚点（authenticate 内 from_usertag 自动注册分支）。
        let auto_cond_anchor: &str = concat!(
            "allowed_ns.is_empty() && ",
            "!admin_key.is_empty() && from_usertag"
        );
        let cond_pos = auth_body
            .find(auto_cond_anchor)
            .expect("auto-register if condition");
        let if_start = auth_body[..cond_pos]
            .rfind("if ")
            .expect("if keyword before condition");
        let cond_end = auth_body[cond_pos..]
            .find('{')
            .map(|i| cond_pos + i)
            .expect("if body brace");
        let condition = &auth_body[if_start..cond_end];
        assert!(
            condition.contains(gate_needle),
            "auto-register if must be gated by !require_key"
        );
        assert!(
            auth_body.contains(select_needle),
            "agent key selection must go through select_agent_key"
        );
    }

    /// 用例 6（最严重形态）：只带 x-user-tag: admin 不得通过鉴权。
    #[tokio::test]
    async fn tag_admin_is_rejected() {
        let fake = FakeMemoria::spawn();
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let headers = admin_tag_only_headers();
        let res = authenticate(&headers, &env.st).await;
        let ok = res.is_ok();
        assert!(!ok, "admin tag-only request must be rejected (ok={ok})");
        let resp = res.err().expect("checked !ok");
        assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED);
    }

    /// 用例 7：管理员身份的 badge 不得经自动开户落进 auth_cache（= 管理密钥不落缓存）。
    #[tokio::test]
    async fn tag_admin_key_not_cached() {
        let fake = FakeMemoria::spawn();
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let headers = admin_tag_only_headers();
        // 忽略返回值：只看缓存是否被污染；任何断言消息都不含缓存的值。
        let _ = authenticate(&headers, &env.st).await;
        let cached = env.st.auth_cache.lock().await.contains_key(ADMIN_TAG);
        assert!(
            !cached,
            "auth_cache must not contain admin (contains={cached})"
        );
    }

    // ── coder 补充（单元 A）：纯函数选取 + 旧回滚通道钉子 ──

    /// 纯函数：登录态一律取请求头 key，忽略缓存 badge 与开关。
    #[test]
    fn xtag_select_agent_key_login_mode_ignores_cache() {
        let a = select_agent_key(false, TEST_KEY, Some(MINTED_BADGE), true);
        let a_ok = a == TEST_KEY;
        assert!(a_ok, "login mode must use the header key (ok={a_ok})");
        let b = select_agent_key(false, TEST_KEY, Some(MINTED_BADGE), false);
        let b_ok = b == TEST_KEY;
        assert!(b_ok, "login mode must ignore the switch and cache (ok={b_ok})");
    }

    /// 纯函数：开关开启时安装态用请求头 key，不用缓存。
    #[test]
    fn xtag_select_agent_key_install_mode_uses_header_when_required() {
        let a = select_agent_key(true, TEST_KEY, Some(MINTED_BADGE), true);
        let a_ok = a == TEST_KEY;
        assert!(
            a_ok,
            "install mode with require_key must use the header key (ok={a_ok})"
        );
        let empty = select_agent_key(true, "", Some(MINTED_BADGE), true);
        let empty_ok = empty.is_empty();
        assert!(
            empty_ok,
            "install mode with require_key and no header must be empty (ok={empty_ok})"
        );
    }

    /// 纯函数：开关关闭时安装态先用缓存，没有缓存给空串（旧回滚通道）。
    #[test]
    fn xtag_select_agent_key_install_mode_uses_cache_when_switch_off() {
        let cached = select_agent_key(true, TEST_KEY, Some(MINTED_BADGE), false);
        let cache_ok = cached == MINTED_BADGE;
        assert!(
            cache_ok,
            "switch-off install mode must prefer the cache (ok={cache_ok})"
        );
        let none = select_agent_key(true, TEST_KEY, None, false);
        let none_ok = none.is_empty();
        assert!(
            none_ok,
            "switch-off install mode without cache must be empty (ok={none_ok})"
        );
    }

    /// 回滚通道钉子：require_key 为假时，只带 tag 仍走旧的自动开户路径，
    /// 既有身份的假 badge 落进 auth_cache。安全闸照旧（构造后立刻断言）。
    #[tokio::test]
    async fn xtag_legacy_branch_still_caches_minted_badge() {
        let fake = FakeMemoria::spawn();
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let headers = tag_only_headers();
        let res = authenticate_with(&headers, &env.st, false).await;
        let ok = res.is_ok();
        assert!(
            ok,
            "legacy branch with require_key=false must authenticate (ok={ok})"
        );
        let cached = {
            let cache = env.st.auth_cache.lock().await;
            cache.get(TAG_ID).map(|(b, _)| b.clone())
        };
        let matches = cached.as_deref() == Some(MINTED_BADGE);
        assert!(
            matches,
            "legacy branch must cache the minted badge (matches={matches})"
        );
    }

    /// 环境护栏：测试进程不得设置 XTAG_REQUIRE_KEY=0。
    /// 否则六个走 authenticate 的行为用例会全红，且红灯看不出原因；
    /// 由本用例单独变红并点明原因。
    #[test]
    fn xtag_switch_is_not_disabled_in_test_env() {
        let on = xtag_require_key();
        assert!(
            on,
            "测试环境不得设置 XTAG_REQUIRE_KEY=0，否则行为用例的红灯没有意义"
        );
    }
}

#[cfg(test)]
mod tray_bootstrap_tests {
    //! 托盘本地引导鉴权用例（2026-12-16）：memoria 不可达时托盘经回环调用
    //! 服务编排受保护路由应放行；其余情形一律 401（不可达与拒绝不得混淆）。
    //! 安全闸：Config.server 必须回环（死端口或假 memoria）；TRAY_AGENT_KEY 只放测试假值。

    use super::*;
    use crate::test_support::{assert_safe_server, build_state, FakeMemoria, TEST_KEY};
    use std::net::{IpAddr, Ipv4Addr};

    static TRAY_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    const TRAY_KEY: &str = "tray-bootstrap-test-key";
    const SERVICE_ROUTE: &str = "/api/services/mem/restart";

    /// 串行化 TRAY_AGENT_KEY 环境变量读写，测试结束恢复原值（绝不打印值）。
    struct TrayEnv {
        _lock: std::sync::MutexGuard<'static, ()>,
        prev: Option<std::ffi::OsString>,
    }

    impl TrayEnv {
        fn new(key: Option<&str>) -> Self {
            let lock = TRAY_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let prev = std::env::var_os("TRAY_AGENT_KEY");
            match key {
                Some(k) => std::env::set_var("TRAY_AGENT_KEY", k),
                None => std::env::remove_var("TRAY_AGENT_KEY"),
            }
            Self { _lock: lock, prev }
        }
    }

    impl Drop for TrayEnv {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => std::env::set_var("TRAY_AGENT_KEY", v),
                None => std::env::remove_var("TRAY_AGENT_KEY"),
            }
        }
    }

    fn tray_headers(id: &str, key: Option<&str>) -> axum::http::HeaderMap {
        let mut h = axum::http::HeaderMap::new();
        h.insert(
            "x-agent-id",
            axum::http::HeaderValue::from_str(id).expect("id header"),
        );
        if let Some(k) = key {
            h.insert(
                "x-agent-key",
                axum::http::HeaderValue::from_str(k).expect("key header"),
            );
        }
        h
    }

    fn loopback() -> Option<IpAddr> {
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }

    async fn assert_bootstrap_rejected(
        headers: &axum::http::HeaderMap,
        path: &str,
        peer: Option<IpAddr>,
        server: &str,
    ) {
        let env = build_state(server).await;
        assert_safe_server(&env.st).await;
        match authorize_request(headers, &env.st, path, peer, false).await {
            Ok(_) => panic!("bootstrap must be rejected"),
            Err(resp) => {
                assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED);
            }
        }
    }

    /// 反向对照：同一组请求在「其余条件全满足（回环 + 服务路由 + tray-local +
    /// 正确 key + memoria 不可达）」时必须放行，证明被拒用例不是被无关条件空转挡住。
    async fn assert_bootstrap_allowed(
        headers: &axum::http::HeaderMap,
        path: &str,
        peer: Option<IpAddr>,
        server: &str,
    ) {
        let env = build_state(server).await;
        assert_safe_server(&env.st).await;
        let (agent_id, allowed_ns, from_usertag) =
            authorize_request(headers, &env.st, path, peer, false)
                .await
                .unwrap_or_else(|resp| {
                    panic!(
                        "reverse control must allow bootstrap (status={})",
                        resp.status()
                    )
                });
        assert_eq!(agent_id, "tray-local");
        assert!(allowed_ns.is_empty());
        assert!(!from_usertag);
        let cached = env.st.ns_cache.lock().await.contains_key("tray-local");
        assert!(!cached, "引导放行不得写入 ns_cache");
    }

    /// 不可达 + 正确密钥 + 回环 + 服务编排路由 → 放行；allowed_ns 为空且不写 ns_cache。
    #[tokio::test]
    async fn bootstrap_passes_when_memoria_unreachable_on_service_route() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let env = build_state("http://127.0.0.1:1").await;
        assert_safe_server(&env.st).await;
        let headers = tray_headers("tray-local", Some(TRAY_KEY));
        let res = authorize_request(&headers, &env.st, SERVICE_ROUTE, loopback(), false).await;
        let (agent_id, allowed_ns, from_usertag) =
            res.unwrap_or_else(|_| panic!("bootstrap must pass when memoria unreachable"));
        assert_eq!(agent_id, "tray-local");
        assert!(allowed_ns.is_empty(), "引导放行不得授予任何命名空间");
        assert!(!from_usertag);
        let cached = env.st.ns_cache.lock().await.contains_key("tray-local");
        assert!(!cached, "引导放行不得写入 ns_cache");
    }

    #[tokio::test]
    async fn bootstrap_rejects_wrong_key() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let wrong = tray_headers("tray-local", Some("wrong-tray-key"));
        assert_bootstrap_rejected(
            &wrong,
            SERVICE_ROUTE,
            loopback(),
            "http://127.0.0.1:1",
        )
        .await;
        // 反向对照：只把 key 换成正确值即放行，证明拒绝只因 key 不符。
        let good = tray_headers("tray-local", Some(TRAY_KEY));
        assert_bootstrap_allowed(&good, SERVICE_ROUTE, loopback(), "http://127.0.0.1:1").await;
    }

    #[tokio::test]
    async fn bootstrap_rejects_missing_key() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let missing = tray_headers("tray-local", None);
        assert_bootstrap_rejected(
            &missing,
            SERVICE_ROUTE,
            loopback(),
            "http://127.0.0.1:1",
        )
        .await;
        // 反向对照：补上正确 key 即放行，证明拒绝只因缺 key。
        let good = tray_headers("tray-local", Some(TRAY_KEY));
        assert_bootstrap_allowed(&good, SERVICE_ROUTE, loopback(), "http://127.0.0.1:1").await;
    }

    #[tokio::test]
    async fn bootstrap_rejects_non_service_routes() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let headers = tray_headers("tray-local", Some(TRAY_KEY));
        for path in ["/api/chat", "/api/services", "/api/services/mem/restart/extra"] {
            assert_bootstrap_rejected(&headers, path, loopback(), "http://127.0.0.1:1").await;
        }
        // 反向对照：同一组请求换到受保护服务路由即放行，证明拒绝只因路径不符。
        assert_bootstrap_allowed(&headers, SERVICE_ROUTE, loopback(), "http://127.0.0.1:1").await;
    }

    #[tokio::test]
    async fn bootstrap_rejects_non_loopback_peer() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let headers = tray_headers("tray-local", Some(TRAY_KEY));
        let remote = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)));
        assert_bootstrap_rejected(&headers, SERVICE_ROUTE, remote, "http://127.0.0.1:1").await;
        assert_bootstrap_rejected(&headers, SERVICE_ROUTE, None, "http://127.0.0.1:1").await;
        // 反向对照：同一组请求改为回环对端即放行，证明拒绝只因对端非回环。
        assert_bootstrap_allowed(&headers, SERVICE_ROUTE, loopback(), "http://127.0.0.1:1").await;
    }

    #[tokio::test]
    async fn bootstrap_disabled_when_env_key_unset_or_empty() {
        {
            let _tray = TrayEnv::new(None);
            let headers = tray_headers("tray-local", Some(TRAY_KEY));
            assert_bootstrap_rejected(
                &headers,
                SERVICE_ROUTE,
                loopback(),
                "http://127.0.0.1:1",
            )
            .await;
        }
        {
            let _tray = TrayEnv::new(Some(""));
            let headers = tray_headers("tray-local", Some(TRAY_KEY));
            assert_bootstrap_rejected(
                &headers,
                SERVICE_ROUTE,
                loopback(),
                "http://127.0.0.1:1",
            )
            .await;
        }
    }

    /// memoria 明确拒绝（空授予）即便密钥与环境都正确也必须 401，不得触发引导。
    #[tokio::test]
    async fn bootstrap_rejects_memoria_empty_grant() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let fake = FakeMemoria::spawn();
        let headers = tray_headers("tray-local", Some(TRAY_KEY));
        assert_bootstrap_rejected(&headers, SERVICE_ROUTE, loopback(), &fake.addr).await;
        // 反向对照：同组请求换成不可达 memoria（Unavailable）即放行，
        // 证明拒绝只因对端明确拒绝（空授予），不是环境/key/路由。
        assert_bootstrap_allowed(&headers, SERVICE_ROUTE, loopback(), "http://127.0.0.1:1").await;
    }

    /// memoria 明确拒绝（JSON-RPC 错误，如鉴权错误 -32001）同样 401。
    #[tokio::test]
    async fn bootstrap_rejects_memoria_jsonrpc_error() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let fake = FakeMemoria::spawn();
        fake.set_transport_fail("get_allowed_ns");
        let headers = tray_headers("tray-local", Some(TRAY_KEY));
        assert_bootstrap_rejected(&headers, SERVICE_ROUTE, loopback(), &fake.addr).await;
        // 反向对照：同组请求换成不可达 memoria（Unavailable）即放行，
        // 证明拒绝只因 JSON-RPC 错误被判为明确拒绝（Denied）。
        assert_bootstrap_allowed(&headers, SERVICE_ROUTE, loopback(), "http://127.0.0.1:1").await;
    }

    #[test]
    fn service_route_matcher_is_strict() {
        for p in [
            "/api/services/detail",
            "/api/services/tick",
            "/api/services/mem/start",
            "/api/services/mem/stop",
            "/api/services/mem/restart",
        ] {
            assert!(is_tray_service_route(p), "should allow: {p}");
        }
        for p in [
            "/api/chat",
            "/api/services",
            "/api/services/",
            "/api/services/mem",
            "/api/services/mem/restart/",
            "/api/services/mem/restart/extra",
            "/api/services//restart",
            "/api/services/mem/other",
            "/api/services/detail/x",
        ] {
            assert!(!is_tray_service_route(p), "should reject: {p}");
        }
    }

    /// 托盘本地身份直接通过服务 handler 的 is_admin_or_tray 门禁（不经 authenticate 引导）。
    #[tokio::test]
    async fn tray_identity_passes_services_list_handler_gate() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let env = build_state("http://127.0.0.1:1").await;
        assert_safe_server(&env.st).await;
        let resp = crate::handlers::services::handle_services_list(
            axum::extract::State(env.st.clone()),
            tray_headers("tray-local", Some(TRAY_KEY)),
        )
        .await;
        assert_eq!(
            resp.status(),
            axum::http::StatusCode::OK,
            "托盘本地身份应通过 handler 门禁"
        );
    }

    #[test]
    fn constant_time_eq_basic() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "ab"));
        assert!(constant_time_eq("", ""));
    }

    /// 真链路：Router + auth_middleware + axum::serve(ConnectInfo)。证明中间件里
    /// 取得到 ConnectInfo，托盘头走回环到服务编排路由不是 401。
    async fn spawn_auth_router(
        st: Arc<AppState>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        use axum::middleware;
        use axum::routing::post;
        use axum::Router;

        let app = Router::new()
            .route(
                "/api/services/{key}/restart",
                post(|| async { axum::http::StatusCode::OK }),
            )
            .layer(middleware::from_fn_with_state(st, auth_middleware));
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind auth test router");
        let addr = listener.local_addr().expect("auth test router addr");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        (addr, handle)
    }

    async fn http_post_status(url: &str, headers: &[(&str, &str)]) -> u16 {
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("test http client");
        let mut req = client.post(url);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        req.send().await.expect("http request").status().as_u16()
    }

    #[tokio::test]
    async fn bootstrap_passes_over_real_http_middleware_with_connect_info() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let env = build_state("http://127.0.0.1:1").await;
        assert_safe_server(&env.st).await;
        let (addr, server) = spawn_auth_router(env.st.clone()).await;
        let url = format!("http://{addr}{SERVICE_ROUTE}");
        let status = http_post_status(
            &url,
            &[("x-agent-id", "tray-local"), ("x-agent-key", TRAY_KEY)],
        )
        .await;
        server.abort();
        assert_eq!(
            status, 200,
            "real HTTP chain must expose ConnectInfo to middleware and allow bootstrap (got {status})"
        );
    }

    /// query 里的身份（EventSource 注入路径）不得走引导通道：密钥不能进 URL 与访问日志。
    #[tokio::test]
    async fn bootstrap_rejects_query_supplied_identity_over_real_http() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let env = build_state("http://127.0.0.1:1").await;
        assert_safe_server(&env.st).await;
        let (addr, server) = spawn_auth_router(env.st.clone()).await;
        let url =
            format!("http://{addr}{SERVICE_ROUTE}?agent_id=tray-local&agent_key={TRAY_KEY}");
        let status = http_post_status(&url, &[]).await;
        server.abort();
        assert_eq!(
            status, 401,
            "query-supplied identity must not use tray bootstrap channel (got {status})"
        );
    }

    /// 审计文案与实际原因一致：memoria 不可达时 auth_fail detail 应如实说明
    /// 不可达未校验（而不是「未返回授权命名空间」）。源码锚定，避免同一请求出现
    /// 自相矛盾的 auth_fail 与 auth_bootstrap。
    #[test]
    fn unavailable_auth_fail_detail_matches_actual_reason() {
        let source: &str = include_str!("auth.rs");
        let expected = concat!("Memoria 不可达，", "未能校验身份");
        assert!(
            source.contains(expected),
            "unreachable auth_fail detail must describe unreachable identity check"
        );
    }

    // ── 缺口补齐：分类传导、IPv6 回环、路由边界、401 文案回归 ──

    /// 非 tray-local 身份在 memoria 不可达时仍必须 401（引导不放行他人）。
    #[tokio::test]
    async fn bootstrap_rejects_non_tray_identity_when_memoria_unreachable() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let headers = tray_headers("other-agent", Some(TRAY_KEY));
        assert_bootstrap_rejected(
            &headers,
            SERVICE_ROUTE,
            loopback(),
            "http://127.0.0.1:1",
        )
        .await;
    }

    /// x-user-tag: tray-local（无 x-agent-id）不得触发引导：引导只认 x-agent-id 头。
    #[tokio::test]
    async fn bootstrap_rejects_usertag_only_tray_local_when_memoria_unreachable() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "x-user-tag",
            axum::http::HeaderValue::from_static("tray-local"),
        );
        headers.insert(
            "x-agent-key",
            axum::http::HeaderValue::from_str(TRAY_KEY).expect("key header"),
        );
        assert_bootstrap_rejected(
            &headers,
            SERVICE_ROUTE,
            loopback(),
            "http://127.0.0.1:1",
        )
        .await;
    }

    /// TRAY_AGENT_KEY 只含空白时视为未配置，引导停用（fail-closed）。
    #[tokio::test]
    async fn bootstrap_disabled_when_env_key_is_whitespace_only() {
        let _tray = TrayEnv::new(Some("  \t \n "));
        let headers = tray_headers("tray-local", Some(TRAY_KEY));
        assert_bootstrap_rejected(
            &headers,
            SERVICE_ROUTE,
            loopback(),
            "http://127.0.0.1:1",
        )
        .await;
        let whitespace_headers = tray_headers("tray-local", Some("  \t "));
        assert_bootstrap_rejected(
            &whitespace_headers,
            SERVICE_ROUTE,
            loopback(),
            "http://127.0.0.1:1",
        )
        .await;
    }

    /// IPv6 回环 ::1 的现状：is_loopback 为真，与 127.0.0.1 同等放行引导；
    /// 非回环 IPv6 一律拒绝。
    #[tokio::test]
    async fn bootstrap_treats_ipv6_loopback_peer_as_loopback() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let headers = tray_headers("tray-local", Some(TRAY_KEY));
        let env = build_state("http://127.0.0.1:1").await;
        assert_safe_server(&env.st).await;
        let v6_loopback = Some(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
        let res = authorize_request(&headers, &env.st, SERVICE_ROUTE, v6_loopback, false).await;
        let (agent_id, allowed_ns, _) =
            res.unwrap_or_else(|_| panic!("::1 peer must be treated as loopback"));
        assert_eq!(agent_id, "tray-local");
        assert!(allowed_ns.is_empty());

        let env2 = build_state("http://127.0.0.1:1").await;
        assert_safe_server(&env2.st).await;
        let remote_v6: IpAddr = "2001:db8::1".parse().expect("v6 addr");
        match authorize_request(&headers, &env2.st, SERVICE_ROUTE, Some(remote_v6), false).await {
            Ok(_) => panic!("non-loopback IPv6 peer must be rejected"),
            Err(resp) => {
                assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED);
            }
        }
    }

    /// 分类传导：memoria HTTP 5xx 属于传输不可达（Unavailable）→ 触发引导放行。
    #[tokio::test]
    async fn bootstrap_passes_when_memoria_returns_http_5xx() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let fake = FakeMemoria::spawn();
        fake.set_http_status(503);
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let headers = tray_headers("tray-local", Some(TRAY_KEY));
        let res = authorize_request(&headers, &env.st, SERVICE_ROUTE, loopback(), false).await;
        let (agent_id, allowed_ns, _) = res
            .unwrap_or_else(|_| panic!("HTTP 5xx must be treated as unavailable and allow bootstrap"));
        assert_eq!(agent_id, "tray-local");
        assert!(allowed_ns.is_empty());
    }

    /// 分类传导：memoria HTTP 4xx 属于明确拒绝（Denied）→ 绝不触发引导。
    #[tokio::test]
    async fn bootstrap_rejects_when_memoria_returns_http_4xx() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let fake = FakeMemoria::spawn();
        fake.set_http_status(401);
        let headers = tray_headers("tray-local", Some(TRAY_KEY));
        assert_bootstrap_rejected(&headers, SERVICE_ROUTE, loopback(), &fake.addr).await;
    }

    /// is_tray_service_route 额外边界：尾斜杠、双斜杠、百分号编码 key/动作、大写动作名。
    #[test]
    fn service_route_matcher_extra_boundaries() {
        // 百分号编码的 key 在原始路径里仍是一个非空段 → 归类为受保护服务路由；
        // key 是否存在由 handler 校验。
        for p in [
            "/api/services/mem%2Frestart/start",
            "/api/services/%6dem/restart",
        ] {
            assert!(is_tray_service_route(p), "should allow: {p}");
        }
        for p in [
            "/api/services/detail/",
            "/api/services/tick/",
            "/api/services///start",
            "/api/services/mem//start",
            "/api/services/mem/restart//",
            "/api/services/mem/START",
            "/api/services/mem/Restart",
            "/api/services/mem/%72estart",
            "/api/services/%6dem/other",
        ] {
            assert!(!is_tray_service_route(p), "should reject: {p}");
        }
    }

    /// constant_time_eq：长度不同（含多字节 UTF-8 与等长末字节差异）返回 false。
    #[test]
    fn constant_time_eq_rejects_length_mismatch() {
        assert!(!constant_time_eq("", "a"));
        assert!(!constant_time_eq("a", ""));
        assert!(!constant_time_eq("abcd", "abc"));
        assert!(!constant_time_eq("abc", "abcd"));
        assert!(!constant_time_eq("abc", "abc "));
        assert!(!constant_time_eq("é", "e"));
        assert!(!constant_time_eq("abcd", "abce"));
    }

    async fn read_401_body(resp: axum::response::Response) -> serde_json::Value {
        assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED);
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("read 401 body");
        serde_json::from_slice(&bytes).expect("401 body json")
    }

    /// 公开入口 authenticate 的 401 响应体与改前一致（缺身份 / 明确拒绝 / 不可达）。
    #[tokio::test]
    async fn authenticate_401_bodies_unchanged() {
        // 1) 缺身份
        let env = build_state("http://127.0.0.1:1").await;
        assert_safe_server(&env.st).await;
        let resp = authenticate(&axum::http::HeaderMap::new(), &env.st)
            .await
            .expect_err("missing identity must fail");
        assert_eq!(
            read_401_body(resp).await,
            serde_json::json!({
                "error": "unauthorized",
                "message": "请先通过 /api/register 注册身份"
            })
        );

        // 2) 明确拒绝：假 memoria 对错误 key 回空授予
        let fake = FakeMemoria::spawn();
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let headers = tray_headers("some-agent", Some("wrong-key"));
        let resp = authenticate(&headers, &env.st)
            .await
            .expect_err("denied identity must fail");
        assert_eq!(
            read_401_body(resp).await,
            serde_json::json!({
                "error": "unauthorized",
                "message": "身份校验失败，请稍后重试"
            })
        );

        // 3) 不可达：死端口
        let env = build_state("http://127.0.0.1:1").await;
        assert_safe_server(&env.st).await;
        let headers = tray_headers("some-agent", Some(TEST_KEY));
        let resp = authenticate(&headers, &env.st)
            .await
            .expect_err("unreachable memoria must fail");
        assert_eq!(
            read_401_body(resp).await,
            serde_json::json!({
                "error": "unauthorized",
                "message": "身份校验失败，请稍后重试"
            })
        );
    }

    /// 回环判定兼容 IPv4 映射地址：`::ffff:127.0.0.1` 放行，
    /// `::ffff:10.0.0.1` 拒绝（`IpAddr::is_loopback` 对映射地址返回 false）。
    #[test]
    fn loopback_peer_accepts_ipv4_mapped_addresses() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let headers = tray_headers("tray-local", Some(TRAY_KEY));
        let mapped_loopback: IpAddr = "::ffff:127.0.0.1".parse().expect("mapped loopback");
        assert!(
            tray_bootstrap_allowed(&headers, SERVICE_ROUTE, Some(mapped_loopback), false),
            "::ffff:127.0.0.1 必须按回环放行"
        );
        let mapped_remote: IpAddr = "::ffff:10.0.0.1".parse().expect("mapped remote");
        assert!(
            !tray_bootstrap_allowed(&headers, SERVICE_ROUTE, Some(mapped_remote), false),
            "::ffff:10.0.0.1 不是回环，必须拒绝"
        );
    }

    /// 假 memoria 超过预算才回复（延迟 2s > 预算 200ms）：候选请求超时按
    /// 不可达进入引导放行，且在延迟结束前返回。
    #[tokio::test]
    async fn bootstrap_budget_allows_when_memoria_replies_after_budget() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let fake = FakeMemoria::spawn();
        fake.set_delay(Duration::from_secs(2));
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let headers = tray_headers("tray-local", Some(TRAY_KEY));
        let t0 = std::time::Instant::now();
        let res = authorize_request_with_budget(
            &headers,
            &env.st,
            SERVICE_ROUTE,
            loopback(),
            false,
            Duration::from_millis(200),
        )
        .await;
        let elapsed = t0.elapsed();
        let (agent_id, allowed_ns, from_usertag) =
            res.unwrap_or_else(|_| panic!("超预算未答复应按不可达进入引导放行"));
        assert_eq!(agent_id, "tray-local");
        assert!(allowed_ns.is_empty(), "引导放行不得授予命名空间");
        assert!(!from_usertag);
        assert!(
            elapsed >= Duration::from_millis(200),
            "放行必须等满预算才按不可达走引导，实际耗时 {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "必须在假 memoria 2s 延迟结束前返回，实际耗时 {elapsed:?}"
        );
        assert!(
            !env.st.ns_cache.lock().await.contains_key("tray-local"),
            "引导放行不得写入 ns_cache"
        );
    }

    /// 慢 memoria（延迟 2s、预算 200ms）下密钥错误（非候选）：不得走引导，
    /// 仍按原路径等待结论并 401。
    #[tokio::test]
    async fn slow_memoria_wrong_key_still_rejected() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let fake = FakeMemoria::spawn();
        fake.set_delay(Duration::from_secs(2));
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let headers = tray_headers("tray-local", Some("wrong-tray-key"));
        let t0 = std::time::Instant::now();
        let res = authorize_request_with_budget(
            &headers,
            &env.st,
            SERVICE_ROUTE,
            loopback(),
            false,
            Duration::from_millis(200),
        )
        .await;
        let elapsed = t0.elapsed();
        match res {
            Ok(_) => panic!("非候选（密钥错误）不得走引导放行"),
            Err(resp) => assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED),
        }
        assert!(
            elapsed >= Duration::from_secs(2),
            "非候选请求必须等 memoria 的结论（2s）再 401，实际耗时 {elapsed:?}"
        );
    }

    /// 慢 memoria（延迟 2s、预算 200ms）下正确密钥但非服务编排路由（非候选）：
    /// 不得走引导，仍按原路径等待结论并 401。
    #[tokio::test]
    async fn slow_memoria_correct_key_non_service_route_still_rejected() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let fake = FakeMemoria::spawn();
        fake.set_delay(Duration::from_secs(2));
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let headers = tray_headers("tray-local", Some(TRAY_KEY));
        let t0 = std::time::Instant::now();
        let res = authorize_request_with_budget(
            &headers,
            &env.st,
            "/api/chat",
            loopback(),
            false,
            Duration::from_millis(200),
        )
        .await;
        let elapsed = t0.elapsed();
        match res {
            Ok(_) => panic!("非服务路由不得走引导放行"),
            Err(resp) => assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED),
        }
        assert!(
            elapsed >= Duration::from_secs(2),
            "非候选请求必须等 memoria 的结论（2s）再 401，实际耗时 {elapsed:?}"
        );
    }

    /// 候选请求在宽预算内快速收到 memoria 的明确拒绝（空授予 / JSON-RPC 错误）
    /// 必须 401：预算只限制查询等待，不得把明确拒绝改写成不可达引导放行。
    #[tokio::test]
    async fn bootstrap_budget_rejects_fast_memoria_denial_within_wide_budget() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let headers = tray_headers("tray-local", Some(TRAY_KEY));

        // 空授予（假 memoria 对非 TEST_KEY 回 []）
        let fake_empty = FakeMemoria::spawn();
        let env = build_state(&fake_empty.addr).await;
        assert_safe_server(&env.st).await;
        let res = authorize_request_with_budget(
            &headers,
            &env.st,
            SERVICE_ROUTE,
            loopback(),
            false,
            Duration::from_secs(30),
        )
        .await;
        match res {
            Ok(_) => panic!("明确拒绝（空授予）不得走引导放行"),
            Err(resp) => assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED),
        }

        // JSON-RPC 错误
        let fake_rpc = FakeMemoria::spawn();
        fake_rpc.set_transport_fail("get_allowed_ns");
        let env2 = build_state(&fake_rpc.addr).await;
        assert_safe_server(&env2.st).await;
        let res = authorize_request_with_budget(
            &headers,
            &env2.st,
            SERVICE_ROUTE,
            loopback(),
            false,
            Duration::from_secs(30),
        )
        .await;
        match res {
            Ok(_) => panic!("明确拒绝（JSON-RPC 错误）不得走引导放行"),
            Err(resp) => assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED),
        }
    }

    /// 直接钉 `authenticate_with_lookup_budget(..., None)`：无预算（不限时）时慢 memoria
    /// 必须等到 memoria 的结论再 401，不得提前按不可达返回。
    #[tokio::test]
    async fn authenticate_with_without_budget_waits_for_slow_memoria_conclusion() {
        let fake = FakeMemoria::spawn();
        fake.set_delay(Duration::from_secs(2));
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let headers = tray_headers("some-agent", Some("wrong-key"));
        let t0 = std::time::Instant::now();
        let res = authenticate_with_lookup_budget(&headers, &env.st, true, None).await;
        let elapsed = t0.elapsed();
        assert!(res.is_err(), "无预算慢 memoria 也应按其结论拒绝");
        let resp = res.err().expect("checked is_err");
        assert_eq!(resp.response.status(), axum::http::StatusCode::UNAUTHORIZED);
        assert!(
            elapsed >= Duration::from_secs(2),
            "lookup_budget=None 必须等 memoria 的结论返回，实际耗时 {elapsed:?}"
        );
    }

    /// 经原签名薄委托 `authenticate_with` 的慢 memoria 下界用例：薄委托必须绑定
    /// `lookup_budget = None`（不加预算），仍等 memoria 的结论再 401。
    #[tokio::test]
    async fn authenticate_with_thin_delegate_waits_for_slow_memoria_conclusion() {
        let fake = FakeMemoria::spawn();
        fake.set_delay(Duration::from_secs(1));
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let headers = tray_headers("some-agent", Some("wrong-key"));
        let t0 = std::time::Instant::now();
        let res = authenticate_with(&headers, &env.st, true).await;
        let elapsed = t0.elapsed();
        assert!(res.is_err(), "薄委托无预算慢 memoria 也应按其结论拒绝");
        let resp = res.err().expect("checked is_err");
        assert_eq!(resp.response.status(), axum::http::StatusCode::UNAUTHORIZED);
        assert!(
            elapsed >= Duration::from_secs(1),
            "authenticate_with 必须等 memoria 的结论返回，实际耗时 {elapsed:?}"
        );
    }

    /// initialize 快、`tools/call` 慢（延迟 2s、预算 200ms）：超时发生在查询阶段
    /// 同样归为 `Unavailable` 并进入引导放行；证明锚点在第二阶段而不是 initialize。
    #[tokio::test]
    async fn bootstrap_budget_times_out_in_tools_call_phase_as_unavailable() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let fake = FakeMemoria::spawn();
        fake.set_tools_call_delay(Duration::from_secs(2));
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let headers = tray_headers("tray-local", Some(TRAY_KEY));
        let t0 = std::time::Instant::now();
        let res = authorize_request_with_budget(
            &headers,
            &env.st,
            SERVICE_ROUTE,
            loopback(),
            false,
            Duration::from_millis(200),
        )
        .await;
        let elapsed = t0.elapsed();
        let (agent_id, allowed_ns, from_usertag) = res
            .unwrap_or_else(|_| panic!("tools/call 阶段超时同样应归为不可达并进入引导放行"));
        assert_eq!(agent_id, "tray-local");
        assert!(allowed_ns.is_empty(), "引导放行不得授予命名空间");
        assert!(!from_usertag);
        assert!(
            elapsed >= Duration::from_millis(200),
            "放行必须等满预算才按不可达走引导，实际耗时 {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "应在 tools/call 阶段超时而不是等完 2s 延迟，实际耗时 {elapsed:?}"
        );
        let methods = fake.shared.methods.lock().unwrap().clone();
        assert!(
            methods.iter().any(|m| m == "initialize"),
            "initialize 应已快速完成: {methods:?}"
        );
        assert!(
            methods.iter().any(|m| m == "get_allowed_ns"),
            "慢点应在 tools/call（get_allowed_ns）阶段: {methods:?}"
        );
        assert!(
            !env.st.ns_cache.lock().await.contains_key("tray-local"),
            "引导放行不得写入 ns_cache"
        );
    }

    /// 源码锚定：鉴权路径的三处审计站点（无身份 / 鉴权失败 / 引导放行）不得跨
    /// await 持有 `st.agent` 全局锁——先 clone 出 Option 再在锁外审计。
    #[test]
    fn auth_audit_lock_scope_does_not_hold_agent_guard_across_await() {
        let source: &str = include_str!("auth.rs");
        let prod = source.split("#[cfg(test)]").next().expect("prod part");
        let old = concat!("if let Some(ref a) = *st.agent", ".lock().await");
        let new = concat!("let agent = st.agent", ".lock().await.clone();");
        assert_eq!(
            prod.matches(old).count(),
            0,
            "不得跨 await 持有 st.agent 全局锁（先 clone 再锁外审计）"
        );
        assert!(
            prod.matches(new).count() >= 3,
            "无身份 / 鉴权失败 / 引导放行三处须先 clone 再锁外审计"
        );
    }

    /// 预算只能包住 memoria 查询本身：明确拒绝（空授予）已得出结论后，
    /// 在 `st.agent` 锁上等待的时间不得被预算截断改写成 `Unavailable`
    /// （否则候选请求会被引导放行，违反「memoria 明确拒绝必须 401」）。
    #[tokio::test]
    async fn bootstrap_budget_does_not_cancel_after_denied_determined() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let fake = FakeMemoria::spawn();
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let headers = tray_headers("tray-local", Some(TRAY_KEY));
        // 持住 st.agent 锁：模拟 Denied 已得出、但后续 st.agent.lock().await 被挡住。
        let guard = env.st.agent.lock().await;
        let t0 = std::time::Instant::now();
        let call = authorize_request_with_budget(
            &headers,
            &env.st,
            SERVICE_ROUTE,
            loopback(),
            false,
            Duration::from_millis(150),
        );
        let release = async {
            tokio::time::sleep(Duration::from_millis(600)).await;
            drop(guard);
        };
        let (res, ()) = tokio::join!(call, release);
        let elapsed = t0.elapsed();
        match res {
            Ok(_) => panic!(
                "memoria 明确拒绝不得因预算取消被改写成不可达而放行引导（elapsed={elapsed:?}）"
            ),
            Err(resp) => assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED),
        }
    }

    /// 源码锚定：候选路径（lookup_budget = Some）的鉴权失败审计一律走 detached——
    /// `authenticate_with_lookup_budget` 内不得直接同步调用 `auth_fail`，改由
    /// `audit_auth_fail` 按预算分流（2026-12-21 起审计仅本地落盘，不再有远程上报）。
    #[test]
    fn candidate_auth_fail_audit_never_blocks_on_remote_observe() {
        let source: &str = include_str!("auth.rs");
        let prod = source.split("#[cfg(test)]").next().expect("prod part");
        let body = prod
            .split("async fn authenticate_with_lookup_budget(")
            .nth(1)
            .expect("authenticate_with_lookup_budget")
            .split("pub(crate) struct AuthContext")
            .next()
            .expect("auth body end anchor");
        let sync_needle = concat!(".auth_fail(&agent_id", ", detail)");
        assert_eq!(
            body.matches(sync_needle).count(),
            0,
            "候选路径鉴权失败审计不得直接同步调用 auth_fail（须经 audit_auth_fail 分流）"
        );
        let helper_needle = concat!("audit_auth_fail(", "&a.audit_logger, lookup_budget");
        assert!(
            body.contains(helper_needle),
            "鉴权失败审计须经 audit_auth_fail 按 lookup_budget 分流"
        );
    }

    /// 有预算（候选路径）的明确拒绝审计走 detached：`audit_auth_fail`
    /// 必须立即返回且本地环形缓冲已有 auth_fail 事件（审计仅本地落盘）。
    #[tokio::test]
    async fn candidate_denied_audit_returns_without_waiting_remote_observe() {
        let logger = AuditLogger::new();
        let t0 = std::time::Instant::now();
        audit_auth_fail(
            &logger,
            Some(Duration::from_millis(600)),
            AuthFailure::Denied,
            "tray-local",
            "身份校验未通过（Memoria 未返回授权命名空间）",
        )
        .await;
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(300),
            "候选路径 Denied 审计应立即返回（实际耗时 {elapsed:?}）"
        );
        let events = logger.recent_events(None, Some("auth_fail"), 10);
        assert_eq!(events.len(), 1, "本地环形缓冲应立即有 auth_fail 事件");
    }

    /// 无预算（非候选路径）的明确拒绝审计：审计仅本地落盘（无远程上报），确认环形缓冲有事件。
    #[tokio::test]
    async fn non_candidate_denied_audit_records_locally() {
        let logger = AuditLogger::new();
        let t0 = std::time::Instant::now();
        audit_auth_fail(
            &logger,
            None,
            AuthFailure::Denied,
            "some-agent",
            "身份校验未通过（Memoria 未返回授权命名空间）",
        )
        .await;
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(300),
            "审计仅本地落盘，应立即返回（实际耗时 {elapsed:?}）"
        );
        assert_eq!(logger.recent_events(None, Some("auth_fail"), 10).len(), 1);
    }

    /// 慢 4xx（延迟 150ms、预算 600ms）：候选请求必须仍拿到 memoria 的明确拒绝
    /// （401），不得因重试与退避耗尽预算被改写成 Unavailable 而放行引导。
    #[tokio::test]
    async fn bootstrap_slow_http_401_within_budget_still_rejected() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let fake = FakeMemoria::spawn();
        fake.set_http_status(401);
        fake.set_delay(Duration::from_millis(150));
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let headers = tray_headers("tray-local", Some(TRAY_KEY));
        let res = authorize_request_with_budget(
            &headers,
            &env.st,
            SERVICE_ROUTE,
            loopback(),
            false,
            Duration::from_millis(600),
        )
        .await;
        match res {
            Ok(_) => panic!("慢 4xx 是 memoria 明确拒绝，预算内必须 401，不得放行引导"),
            Err(resp) => assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED),
        }
    }

    /// 慢畸形响应体（延迟 150ms、预算 600ms）：畸形响应归 Rpc（明确拒绝），
    /// 候选请求必须 401，不得因重试退避超预算被改写成不可达放行引导。
    #[tokio::test]
    async fn bootstrap_slow_malformed_body_within_budget_still_rejected() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let fake = FakeMemoria::spawn();
        fake.set_malformed_body();
        fake.set_delay(Duration::from_millis(150));
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let headers = tray_headers("tray-local", Some(TRAY_KEY));
        let res = authorize_request_with_budget(
            &headers,
            &env.st,
            SERVICE_ROUTE,
            loopback(),
            false,
            Duration::from_millis(600),
        )
        .await;
        match res {
            Ok(_) => panic!("畸形响应是 memoria 明确答复（Rpc），预算内必须 401"),
            Err(resp) => assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED),
        }
    }

    /// is_tray_identity：正确 id 与正确 key 才为真（复用本模块的 TRAY_AGENT_KEY 夹具）。
    #[test]
    fn is_tray_identity_accepts_matching_id_and_key() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        assert!(
            is_tray_identity(&tray_headers("tray-local", Some(TRAY_KEY))),
            "托盘 id 与正确 key 应为真"
        );
    }

    #[test]
    fn is_tray_identity_rejects_wrong_key_or_other_id() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        assert!(
            !is_tray_identity(&tray_headers("tray-local", Some("wrong-tray-key"))),
            "tray-local 加错 key 应为假"
        );
        assert!(
            !is_tray_identity(&tray_headers("tray-local", None)),
            "缺 key 应为假"
        );
        assert!(
            !is_tray_identity(&tray_headers("office-agent", Some(TRAY_KEY))),
            "普通 id 加正确 key 应为假"
        );
    }

    #[test]
    fn is_tray_identity_rejects_when_env_unset_or_blank() {
        {
            let _tray = TrayEnv::new(None);
            assert!(
                !is_tray_identity(&tray_headers("tray-local", Some(TRAY_KEY))),
                "环境变量未设应为假"
            );
        }
        {
            let _tray = TrayEnv::new(Some("   "));
            assert!(
                !is_tray_identity(&tray_headers("tray-local", Some(TRAY_KEY))),
                "环境变量为空白应为假"
            );
        }
    }

    /// is_admin_or_tray 的托盘分支：需要 TRAY_AGENT_KEY 环境夹具，故放本模块。
    #[tokio::test]
    async fn is_admin_or_tray_accepts_tray_identity_only_with_matching_key() {
        let _tray = TrayEnv::new(Some(TRAY_KEY));
        let env = build_state("http://127.0.0.1:1").await;
        assert_safe_server(&env.st).await;
        let good = tray_headers("tray-local", Some(TRAY_KEY));
        assert!(
            crate::handlers::approval::is_admin_or_tray(&good, &env.st).await,
            "托盘本地身份应放行"
        );
        let wrong = tray_headers("tray-local", Some("wrong-tray-key"));
        assert!(
            !crate::handlers::approval::is_admin_or_tray(&wrong, &env.st).await,
            "tray-local 加错 key 应拒绝"
        );
        let missing = tray_headers("tray-local", None);
        assert!(
            !crate::handlers::approval::is_admin_or_tray(&missing, &env.st).await,
            "tray-local 缺 key 应拒绝"
        );
        let other = tray_headers("other-agent", Some(TRAY_KEY));
        assert!(
            !crate::handlers::approval::is_admin_or_tray(&other, &env.st).await,
            "普通 id 加托盘 key 应拒绝"
        );
    }
}
