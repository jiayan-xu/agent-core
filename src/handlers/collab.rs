//! 协作 handler（从 src/main.rs 拆出，P6 重构）。
//!
//! 承载：收件箱 / 发送 / 审批 / peers / 删除 + 命名空间可达性辅助 + 策略单测。
//! 纯搬移 + `pub(crate)` 可见性，零行为变更。

use std::sync::Arc;

use axum::extract::State;
use axum::response::IntoResponse;

use serde::Deserialize;

use agent_core::agent::{CollabDeleteOutcome, DELETE_RETRY_MSG};
use agent_core::approval::{ApprovalResponse, RecordError, RecordOutcome};
use crate::auth::authenticate;
use crate::config::org_company;
use crate::handlers::approval::is_admin_by_admin_key;
use crate::state::AppState;



#[derive(Debug, Deserialize)]
pub(crate) struct CollabInboxQuery {
    /// 逗号分隔的 type 白名单：approval_request,approval_response,query,query_result,notify,message
    types: Option<String>,
    /// 逗号分隔的 scope 白名单：org,dept,proj,agent
    scopes: Option<String>,
    /// 页码（从 0 开始）
    page: Option<usize>,
    /// 每页大小（1..=200）
    limit: Option<usize>,
    /// 传 "1"/"true" 表示本次读取后标记已读（更新未读游标）
    mark_seen: Option<String>,
}

/// 协作发送请求体（POST /api/collab/send）
#[derive(Debug, serde::Deserialize)]
pub(crate) struct CollabSendBody {
    /// 单点收件人 agent_id（scope=agent 必填）
    to_agent: Option<String>,
    /// 广播范围：org | dept | proj | agent
    scope: String,
    /// 范围 id：org 公司根 / dept 部门名 / proj 项目名
    scope_id: Option<String>,
    /// 信封类型白名单：query | query_result | notify | approval_request | message
    #[serde(rename = "type")]
    r#type: String,
    subject: String,
    body: String,
    /// 结构化载荷（审批请求的工具名/参数等），可选
    payload: Option<serde_json::Value>,
    /// 关联线程 id，可选
    thread_id: Option<String>,
}

/// 协作审批响应请求体（POST /api/collab/approval）
#[derive(Debug, serde::Deserialize)]
pub(crate) struct CollabApprovalBody {
    /// 待响应的 approval_request 消息 id（调用者收件箱中的）
    id: String,
    /// 决策：approve | reject
    decision: String,
    /// 拒绝/备注理由，可选
    reason: Option<String>,
    /// 创建时计算的操作指纹，必须回显一致，否则视为操作被偷换而拒绝（防 LLM 自批）。
    /// serde default：PFAiX 前端（0.8.13）不发该字段；本地 L2 待批项由 admin 判定兜底，
    /// A2A 路径仍强制校验（见 handle_collab_approval 内 is_local 分支）。
    #[serde(default)]
    operation_hash: String,
}

/// 公司级广播白名单：环境变量 `COLLAB_ORG_BROADCASTERS`（逗号分隔 agent_id）。
/// 未设置时默认 `office-agent`（行政/办公室）；`*` 持有者仍可发。
pub(crate) fn org_broadcasters() -> Vec<String> {
    match std::env::var("COLLAB_ORG_BROADCASTERS") {
        Ok(s) if !s.trim().is_empty() => s
            .split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect(),
        _ => vec!["office-agent".to_string()],
    }
}

pub(crate) fn ns_blob(ns: &[String]) -> String {
    ns.join(",")
}

pub(crate) fn caller_in_org(caller_ns: &[String]) -> bool {
    let blob = ns_blob(caller_ns);
    caller_ns.iter().any(|n| n == "*")
        || blob.contains(&format!("org/{}", org_company()))
}

pub(crate) fn caller_has_dept(caller_ns: &[String], dept: &str) -> bool {
    let needle = format!("dept/{}", dept);
    caller_ns.iter().any(|n| n == "*") || ns_blob(caller_ns).contains(&needle)
}

pub(crate) fn caller_has_proj(caller_ns: &[String], proj: &str) -> bool {
    let needle = format!("proj/{}", proj);
    caller_ns.iter().any(|n| n == "*") || ns_blob(caller_ns).contains(&needle)
}

pub(crate) fn can_org_broadcast(caller_id: &str, caller_ns: &[String]) -> bool {
    // 注意：持有 `*`（Memoria admin）也不自动获得公司广播权，
    // 避免 jarvis 等服务身份误发国庆通知；须显式进白名单或 role。
    let role_ok = caller_ns.iter().any(|n| {
        n == "role/office"
            || n == "role/hr"
            || n.ends_with("/role/office")
            || n.ends_with("/role/hr")
    });
    role_ok || org_broadcasters().iter().any(|id| id == caller_id)
}

/// 协作可达策略（§3.3）：校验「调用者能否以某类型发往某范围」。
/// - org：仅 notify/announcement，且须广播白名单 / role/office|hr（admin `*` 不自动放行）
/// - dept/proj：须 scope_id，且调用者 NS 含对应 dept/proj
pub(crate) fn collab_reachability(
    caller_id: &str,
    caller_ns: &[String],
    scope: &str,
    scope_id: &str,
    etype: &str,
) -> Result<(), String> {
    match scope {
        "org" => {
            if !matches!(etype, "notify" | "announcement") {
                return Err(format!("可达策略拒绝：scope=org 不允许 type={}", etype));
            }
            if !caller_in_org(caller_ns) {
                return Err("可达策略拒绝：非本公司成员不可发公司广播".into());
            }
            if !can_org_broadcast(caller_id, caller_ns) {
                return Err(
                    "可达策略拒绝：公司广播仅限办公室/HR 角色或 COLLAB_ORG_BROADCASTERS 白名单"
                        .into(),
                );
            }
            Ok(())
        }
        "dept" => {
            if scope_id.trim().is_empty() {
                return Err("可达策略拒绝：scope=dept 必须指定 scope_id".into());
            }
            if !matches!(etype, "notify" | "query" | "approval_request") {
                return Err(format!("可达策略拒绝：scope=dept 不允许 type={}", etype));
            }
            if !caller_has_dept(caller_ns, scope_id.trim()) {
                return Err(format!(
                    "可达策略拒绝：你不在部门「{}」内，无法向该部门广播",
                    scope_id.trim()
                ));
            }
            Ok(())
        }
        "proj" => {
            if scope_id.trim().is_empty() {
                return Err("可达策略拒绝：scope=proj 必须指定 scope_id".into());
            }
            if !matches!(etype, "notify" | "query") {
                return Err(format!("可达策略拒绝：scope=proj 不允许 type={}", etype));
            }
            if !caller_has_proj(caller_ns, scope_id.trim()) {
                return Err(format!(
                    "可达策略拒绝：你不在项目「{}」内，无法向该项目广播",
                    scope_id.trim()
                ));
            }
            Ok(())
        }
        "agent" => {
            if matches!(etype, "approval_request" | "query" | "notify" | "message") {
                Ok(())
            } else {
                Err(format!("可达策略拒绝：scope=agent 不允许 type={}", etype))
            }
        }
        _ => Err(format!("未知 scope: {}", scope)),
    }
}

pub(crate) fn peer_in_company(namespace: &str) -> bool {
    namespace.contains(&format!("org/{}", org_company())) || namespace.contains('*')
}





/// 上游错误归一化特征词（匹配不区分大小写）。来源是 mcp_client.rs 里
/// 各错误模板的真实输出与底层类型的 Display，非凭印象拟定。
/// 超时：`format!("HTTP {}", status)` 的原因短语 "Request Timeout"/
/// "Gateway Timeout"，以及 stdio 路径的 "MCP stdio 通信超时" 一类文案。
/// 申报：reqwest 的 Display 不写 source 链，HTTP 传输层超时的输出与拒连同为
/// "error sending request"，本模板下落 upstream_unavailable（与同文件测试
/// 注释一致），故不列 TimedOut 的 Display。
const SANITIZE_TIMEOUT_WORDS: &[&str] = &["timed out", "timeout", "超时"];

/// 连接/不可用：reqwest Display 的 "error sending request"、原因短语
/// "Service Unavailable"、以及 io::Error 的拒连/重置文案。HTTP 传输层超时
/// 的输出同为 "error sending request"（reqwest 的 Display 不写 source 链，
/// 见上方说明），因此传输层超时也落这一类；显式超时由 408/504 与超时词承载。
const SANITIZE_CONNECT_WORDS: &[&str] = &[
    "error sending request",
    "unavailable",
    "connection refused",
    "refused",
    "connection reset",
    "broken pipe",
    "connect error",
    "无法连接",
    "连接失败",
];

/// 被拒：JSON-RPC error 的 message（mcp_client 用 `format!("MCP error: {}", err)`
/// 原样拼接）与原因短语 "Unauthorized"/"Forbidden"。
const SANITIZE_REJECT_WORDS: &[&str] = &[
    "not authorized",
    "unauthorized",
    "authentication failed",
    "rejected",
    "forbidden",
    "admin required",
    "拒绝",
];

/// 把上游错误原文归一为 (类别码, 对外文案)。按序判定、先中先得：
/// 1. 本地固定重试文案原样透传（retry）
/// 2. 超时特征 → upstream_timeout
/// 3. 连接失败/不可用特征 → upstream_unavailable
/// 4. 被拒特征 → upstream_rejected
/// 5. 其余 → upstream_failed
///
/// 返回值只含固定类别码与固定文案，绝不携带原始错误片段；原文只应进日志。
pub(crate) fn sanitize_upstream_error(raw: &str) -> (&'static str, &'static str) {
    if raw == DELETE_RETRY_MSG {
        return ("retry", DELETE_RETRY_MSG);
    }
    let lower = raw.to_ascii_lowercase();
    if SANITIZE_TIMEOUT_WORDS.iter().any(|w| lower.contains(w)) {
        ("upstream_timeout", "上游服务响应超时，请稍后重试")
    } else if SANITIZE_CONNECT_WORDS.iter().any(|w| lower.contains(w)) {
        ("upstream_unavailable", "上游服务暂不可用，请稍后重试")
    } else if SANITIZE_REJECT_WORDS.iter().any(|w| lower.contains(w)) {
        ("upstream_rejected", "上游服务拒绝了请求")
    } else {
        ("upstream_failed", "上游服务调用失败，请稍后重试")
    }
}

/// 首次失败后最多再试次数；`retry_after_ms` 为客户端等待下限（相邻两次
/// 尝试的最小间隔），与 HTTP `Retry-After` 头语义相同——本响应不带该头。
/// 依据：collab_fetch_badge 的凭据缓存只缓存成功（TTL 10 分钟），取失败
/// 不入缓存。所以失败后的重试会重新取一次 badge；若上一次已成功则命中
/// 缓存、10 分钟内不再打 memoria。缓存语义只影响耗时，不影响重试是否
/// 有意义。两个数是经验值、没有实测数据。
/// 语义：收到 `retryable: true` 的响应后，客户端最多再试 2 次，且两次
/// 尝试间隔不少于 1000ms；仍失败就提示用户稍后再试，不得无限重试。
const COLLAB_RETRY_LIMIT: u64 = 2;
const COLLAB_RETRY_AFTER_MS: u64 = 1000;

/// 上游失败的统一 502 响应：先打一条 target=collab 的 warn，字段 `err = ?raw`
/// 保留原文供诊断；回给调用方的只有归一化文案与类别码。
///
/// 按入口划分重试安全性，而非按单次上游调用划分：
/// - 幂等入口（inbox / peers / profile / delete）：重试安全，走本函数。
/// - 非幂等入口（send / approval）：重试不安全（send 重试会发新 msg_id 的消息、
///   approval 重试会重复回写审批），走 `upstream_error_response_no_retry`。
/// 客户端只需看入口即可判断是否可重试，无需理解内部调用链。
fn upstream_error_response(raw: &str) -> axum::response::Response {
    upstream_error_response_with(raw, true)
}

/// 非幂等入口的重试契约变体：`allow_retry=false` 使 `retryable` 恒为 false，
/// 响应体固定为 `{error, code, retryable:false}` 三字段——含 retryable（显式
/// 告知客户端不可自动重试），不含 retry_limit 与 retry_after_ms。适用于
/// send / approval。
fn upstream_error_response_no_retry(raw: &str) -> axum::response::Response {
    upstream_error_response_with(raw, false)
}

/// 响应体构造的唯一实现。`retryable` 字段为 `allow_retry && 瞬态类别`，
/// 非重试分支的体只有 error、code、retryable:false 三个字段。
/// warn 日志照旧打，原文仅进日志。
fn upstream_error_response_with(
    raw: &str,
    allow_retry: bool,
) -> axum::response::Response {
    tracing::warn!(target: "collab", err = ?raw, "上游调用失败，返回归一化 502");
    let (code, text) = sanitize_upstream_error(raw);
    let retryable = allow_retry
        && matches!(code, "retry" | "upstream_timeout" | "upstream_unavailable");
    let body = if retryable {
        serde_json::json!({
            "error": text,
            "code": code,
            "retryable": true,
            "retry_limit": COLLAB_RETRY_LIMIT,
            "retry_after_ms": COLLAB_RETRY_AFTER_MS,
        })
    } else {
        serde_json::json!({"error": text, "code": code, "retryable": false})
    };
    (axum::http::StatusCode::BAD_GATEWAY, axum::Json(body)).into_response()
}

/// 解析调用者访问 Memoria 所用的 key：优先取 authenticate 校验后写入 auth_cache 的 badge，
/// 否则取请求头 `x-agent-key`；两者都没有返回空串。不再用管理密钥代为注册并取回 badge
/// （单元 B，2026-12-14，十四条裁定第 4 条：修）——凭调用者自称的名字发凭据，
/// 会让只带 `x-user-tag` 的请求拿到其自称身份的真实 badge。
pub(crate) async fn resolve_caller_memoria_key(
    st: &Arc<AppState>,
    agent_id: &str,
    headers: &axum::http::HeaderMap,
) -> String {
    // 1) 优先用 authenticate 已校验/注册并写入 auth_cache 的 badge
    {
        let cache = st.auth_cache.lock().await;
        if let Some((b, _)) = cache.get(agent_id) {
            return b.clone();
        }
    }
    // 2) 登录态：请求头携带 x-agent-key
    if let Some(hk) = headers
        .get("x-agent-key")
        .and_then(|v| v.to_str().ok())
    {
        if !hk.is_empty() {
            return hk.to_string();
        }
    }
    String::new()
}

pub(crate) async fn handle_collab_inbox(
    State(st): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    axum::extract::Query(q): axum::extract::Query<CollabInboxQuery>,
) -> axum::response::Response {
    let (agent_id, allowed_ns, _) = match authenticate(&headers, &st).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let agent_key = resolve_caller_memoria_key(&st, &agent_id, &headers).await;
    // ADMIN 判定（badge 绑定，无需 x-admin-key 头）：
    // 调用者 allowed_ns 含 `*`（管理员注册提权后 namespace 追加 `*`）即视为 admin，
    // 协作收件箱注入待审批项。此前依赖 x-admin-key 需在每台 PFAiX 手动填 key，
    // 且 8/1 瘦身工程误删 PFAiX 的 adminKey 字段导致审批不可见。
    let is_admin_caller = allowed_ns.iter().any(|n| n == "*" || n == "system");
    // 兼容：仍接受 x-admin-key 头（存量客户端/脚本）
    let is_admin_caller = is_admin_caller || is_admin_by_admin_key(&headers, &st).await;

    // 拉取（锁内只克隆 Arc 立即放锁，模式与 handle_chat 一致）
    let raw = {
        let agent = { st.agent.lock().await.clone() };
        if let Some(agent) = agent {
            let limit = q.limit.unwrap_or(50).clamp(1, 200) as u32;
            // 2026-11-16：同人别名合并——同一 display_name 的多条注册行（部门规范
            // 漂移 operation/yunxing、登录态 u_xxx 与安装 tag 并存）互为别名。
            // 发送按通讯录 username 投递、会话身份可能解析到另一条行，不合并则
            // 「发得出、对方收件箱看不到」。
            match agent.collab_inbox_merged(&agent_id, &agent_key, limit).await {
                Ok(v) => v,
                Err(e) => {
                    return upstream_error_response(&e);
                }
            }
        } else {
            return (
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                axum::Json(serde_json::json!({"error": "agent 尚未就绪"})),
            )
                .into_response();
        }
    };

    // type / scope 过滤
    let types: Vec<&str> = q
        .types
        .as_deref()
        .map(|s| s.split(',').filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();
    let scopes: Vec<&str> = q
        .scopes
        .as_deref()
        .map(|s| s.split(',').filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();
    let mut filtered: Vec<serde_json::Value> = raw
        .into_iter()
        .filter(|m| {
            let t = m["type"].as_str().unwrap_or("");
            let sc = m["scope"].as_str().unwrap_or("agent");
            (types.is_empty() || types.contains(&t)) && (scopes.is_empty() || scopes.contains(&sc))
        })
        .collect();

    // L2 人工审批合并进协作收件箱：ADMIN（x-admin-key）可见本地 ApprovalManager 待批项。
    // 合成 approval_request 信封（不落 memoria）；审批响应走 handle_collab_approval 的 L2 回退分支。
    if is_admin_caller {
        let agent = { st.agent.lock().await.clone() };
        if let Some(agent) = agent {
            for p in agent.approval_manager.list_pending().await {
                let created_at_str = {
                    let secs = p.created_at as i64;
                    chrono::DateTime::<chrono::Utc>::from_timestamp(secs, 0)
                        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
                        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string())
                };
                filtered.push(serde_json::json!({
                    "id": p.approval_id,
                    "type": "approval_request",
                    "subject": p.description.clone(),
                    "body": p.description.clone(),
                    "from_agent": p.requester_id.clone(),
                    "from_ns": "",
                    "to_agent": p.approver_id.clone(),
                    "scope": "agent",
                    "scope_id": "",
                    "workspace_id": "",
                    "thread_id": "",
                    "payload": {
                        "approval_id": p.approval_id,
                        "operation_hash": p.operation_hash,
                        "tool": p.tool_name,
                        "reason": p.description.clone(),
                        "arguments": p.arguments,
                    },
                    "created_at": created_at_str,
                }));
            }
        }
    }

    // 未读：与已读游标比较。信封 created_at 有两种常见格式
    // （PFAiX 结构化信封为 ISO `2026-07-13T23:50:00Z`，Memoria 旧消息为
    // `2026-07-13 23:50:00`），统一归一化为 `YYYY-MM-DD HH:MM:SS` 后再字典序比较，
    // 避免格式不一致导致 mark_seen 永远不生效（未读角标无法清零）。
    let norm_ts = |s: &str| -> String { s.replace('T', " ").replace('Z', "").replace('z', "") };
    let seen = { st.collab_seen.lock().await.get(&agent_id).cloned() };
    let seen_norm = seen.as_deref().map(|s| norm_ts(s));
    let unread_count = filtered
        .iter()
        .filter(|m| {
            let t = norm_ts(m["created_at"].as_str().unwrap_or(""));
            match &seen_norm {
                Some(s) => t > *s,
                None => true,
            }
        })
        .count();

    if q.mark_seen.as_deref() == Some("1") || q.mark_seen.as_deref() == Some("true") {
        // 游标推进到「当前返回信封中最大的 created_at」，而非服务器当前时间——
        // 否则当信封时间晚于真实当前时间（如回放/测试数据）时 mark_seen 永远不生效。
        let now_norm = norm_ts(&chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string());
        let max_item = filtered
            .iter()
            .map(|m| norm_ts(m["created_at"].as_str().unwrap_or("")))
            .max();
        let cursor = max_item
            .map(|x| if x > now_norm { x } else { now_norm.clone() })
            .unwrap_or(now_norm);
        st.collab_seen.lock().await.insert(agent_id.clone(), cursor);
    }

    let page = q.page.unwrap_or(0);
    let page_size = q.limit.unwrap_or(50).clamp(1, 200);
    let total = filtered.len();
    let start = page * page_size;
    let items: Vec<serde_json::Value> = filtered.into_iter().skip(start).take(page_size).collect();

    axum::Json(serde_json::json!({
        "items": items,
        "unread_count": unread_count,
        "total": total,
        "page": page,
        "page_size": page_size,
    }))
    .into_response()
}

/// 观点/肯定评价落盘（POST /api/memory/feedback）
///
/// body:
/// - `kind`: `preference` | `decision` | `affirm`（affirm→preference+pref）
/// - `content`: 正文（必填）
/// - `tag`: 可选 hard_rule|pref|style（仅 preference）
/// - `namespace`: 可选；默认 clamp 到 `agent/{x-agent-id}`；显式值须过 Memoria
///   原始授予（resolve_memory_ns 封存名单 + ns_grants_access 仅 ==/子级，
///   P1-1 修复；写闸不用 enrich 后列表，P1-1b）
pub(crate) async fn handle_memory_feedback(
    State(st): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    axum::extract::Json(body): axum::extract::Json<serde_json::Value>,
) -> axum::response::Response {
    let (agent_id, _allowed_ns, _) = match authenticate(&headers, &st).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let kind = body
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or("affirm")
        .trim();
    let content = body
        .get("content")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if content.is_empty() {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({"error": "content 必填"})),
        )
            .into_response();
    }
    let (category, default_tag) = match kind {
        "decision" => ("decision", "decision"),
        "preference" | "affirm" => ("preference", "pref"),
        other => {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({
                    "error": format!("kind 须为 preference|decision|affirm，收到 {}", other)
                })),
            )
                .into_response();
        }
    };
    let tag = body
        .get("tag")
        .and_then(|v| v.as_str())
        .unwrap_or(default_tag);
    // P1-1 修复（2026-11-23 全量审查）：此前取 body 的 namespace 直接传 admin-key 的
    // remember_opinion（绕过 NS 门），任意认证 agent 可向任意 ns（含主库 agent/xujiayan）
    // 注入偏好/决策。现统一走 clamp_memory_feedback_ns 单点决策。
    // P1-1b：写闸只认 Memoria 原始授予。authenticate 返回的 allowed_ns 已被
    // enrich_allowed_ns 注入部门工具包 ns（org/…，仅为技能可见性），复用它会让
    // 任意认证 agent 显式写共享 org 库——Memoria badge 并未授予该 ns。
    let raw_ns = {
        let cache = st.ns_cache.lock().await;
        cache.get(&agent_id).map(|e| e.raw_ns.clone())
    };
    // 正常路径 authenticate 刚写入缓存，必有条目；缺失则 fail-closed（空授权），
    // 默认 clamp（不显式传 ns）不依赖授权，行为不受影响。
    let write_ns = raw_ns.unwrap_or_default();
    // OCR 复审 medium（2026-11-23）：封存名单 / 授权策略须用已加载的
    // [namespace] 配置（agent.toml），而非 NamespaceConfig::default()——
    // 运维在 agent.toml 追加 write_deny_ns 时，chat 链路（resolve_session_ns）
    // 会生效而 feedback 写闸仍用编译期默认，形成 under-blocking。
    // remember_opinion 走 admin key，本闸是该路径唯一本地防线。
    let ns_cfg = st.config.lock().await.namespace.clone();
    let ns = match clamp_memory_feedback_ns(
        &ns_cfg,
        &agent_id,
        &write_ns,
        body.get("namespace").and_then(|v| v.as_str()),
    ) {
        Ok(ns) => ns,
        Err(e) => {
            return (
                axum::http::StatusCode::FORBIDDEN,
                axum::Json(serde_json::json!({"error": format!("namespace 不可写: {}", e)})),
            )
                .into_response();
        }
    };

    let agent = { st.agent.lock().await.clone() };
    let Some(agent) = agent else {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"error": "agent 尚未就绪"})),
        )
            .into_response();
    };
    match agent
        .remember_opinion(&ns, content, category, &[tag], 5)
        .await
    {
        Ok(id) => axum::Json(serde_json::json!({
            "ok": true,
            "id": id,
            "namespace": ns,
            "category": category,
            "tag": tag,
        }))
        .into_response(),
        Err(e) => (
            axum::http::StatusCode::BAD_GATEWAY,
            axum::Json(serde_json::json!({"error": e})),
        )
            .into_response(),
    }
}

/// P1-1 修复（2026-11-23 全量审查）：feedback ns 单点决策。
///
/// 此前 handler 取 body 的 namespace 直接传 admin-key 的 `remember_opinion`
/// （绕过 NS 门），任意认证 agent 可向任意 ns 注入偏好/决策。现口径对齐
/// `handle_assistant_memory_write`（assistants.rs 强制 `agent/{user_id}`）：
/// - 未显式传 ns → clamp 到 `agent/{agent_id}`（本人隔离库）；
/// - 显式 ns → 过 `resolve_memory_ns`（封存名单 + admin 例外），
///   其内部 `ns_grants_access` 仅放行 ==/子级授权（无祖先方向）。
/// `cfg` 传调用方已加载的 `NamespaceConfig`（agent.toml `[namespace]`），使
/// 运维追加的 `write_deny_ns` 对本闸即时生效（OCR 复审 medium，2026-11-23）。
/// 错误返回人类可读原因（NsError::Display），由调用方回传 403。
pub(crate) fn clamp_memory_feedback_ns(
    cfg: &agent_core::namespace::NamespaceConfig,
    agent_id: &str,
    allowed_ns: &[String],
    explicit: Option<&str>,
) -> Result<String, String> {
    let Some(explicit) = explicit.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(format!("agent/{}", agent_id));
    };
    let caller = agent_core::namespace::NsCaller {
        user_id: agent_id.to_string(),
        allowed_ns: allowed_ns.to_vec(),
        from_usertag: false,
    };
    match agent_core::namespace::resolve_memory_ns(cfg, Some(&caller), None, Some(explicit)) {
        Ok(d) => Ok(d.ns),
        Err(e) => Err(e.to_string()),
    }
}

/// 协作发送（POST /api/collab/send）
///
/// 校验 type 白名单 + 可达策略（§3.3）后，按 scope 构建信封并投递：
/// - scope=agent → 点对点 a2a_send 到 `agent/{to_agent}`
/// - scope=org/dept/proj → 经 `agent_list` 展开 NS 树为多收件人，逐一 a2a_send（fan-out）
/// 实际送达经服务端受信身份（admin 中继）完成；Memoria NS 门控仅作纵深防御。
pub(crate) async fn handle_collab_send(
    State(st): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    axum::extract::Json(body): axum::extract::Json<CollabSendBody>,
) -> axum::response::Response {
    let (agent_id, _allowed_ns, _) = match authenticate(&headers, &st).await {
        Ok(a) => a,
        Err(r) => return r,
    };

    // 1) type 白名单
    let etype = body.r#type.trim();
    let allowed_types = [
        "query",
        "query_result",
        "notify",
        "announcement",
        "approval_request",
        "message",
    ];
    if !allowed_types.contains(&etype) {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({"error": format!("不支持的信封类型: {}", etype)})),
        )
            .into_response();
    }

    // P1-1c（2026-11-23 生产验证）：可达闸只认 Memoria 原始授予。authenticate
    // 返回的 allowed_ns 已被 enrich_allowed_ns 注入部门工具包 ns（含
    // dept/engineering、proj/gufei，仅为 dashboard 技能可见性），复用它会让任意
    // 认证 agent 对整工程部广播（含 approval_request）/整固废项目广播——Memoria
    // badge 并未授予这些 ns。与 feedback 写闸（P1-1b）同根因、同处置。
    let raw_ns = {
        let cache = st.ns_cache.lock().await;
        cache.get(&agent_id).map(|e| e.raw_ns.clone())
    };
    // fail-closed：authenticate 成功后缓存必有条目；缺失（不应发生）时按空授权
    // 处理——scope=agent 私信不受影响（其闸不查 ns），org/dept/proj 广播一律拒绝。
    let reach_ns = raw_ns.unwrap_or_default();

    // 2) 可达策略（§3.3）
    let scope = body.scope.trim();
    let scope_id = body.scope_id.clone().unwrap_or_default();
    if let Err(msg) = collab_reachability(&agent_id, &reach_ns, scope, &scope_id, etype) {
        return (
            axum::http::StatusCode::FORBIDDEN,
            axum::Json(serde_json::json!({"error": msg})),
        )
            .into_response();
    }

    // 3) 构建信封（§3.1）
    // from_ns 取 Memoria 原始授予首项（调用方真实 canonical ns），不用 enrich 后列表
    let from_ns = reach_ns
        .first()
        .cloned()
        .unwrap_or_else(|| format!("agent/{}", agent_id));
    let now = chrono::Utc::now().to_rfc3339();
    let msg_id = format!("col_{}_{}", chrono::Utc::now().timestamp_millis(), etype);

    // 4) 投递
    let agent = { st.agent.lock().await.clone() };
    let sent = if let Some(agent) = agent {
        if scope == "agent" {
            // 点对点：必须指定收件人
            let to = match &body.to_agent {
                Some(t) if !t.is_empty() => t.clone(),
                _ => {
                    return (
                        axum::http::StatusCode::BAD_REQUEST,
                        axum::Json(serde_json::json!({"error": "scope=agent 须指定 to_agent"})),
                    )
                        .into_response();
                }
            };
            let envelope = build_collab_envelope(
                &msg_id, etype, &body.subject, &body.body, &agent_id, &from_ns,
                &to, scope, &scope_id, body.thread_id.as_deref(),
                body.payload.as_ref(), &now,
            );
            match agent.collab_send_raw(&to, &envelope).await {
                Ok(s) => serde_json::json!({"sent": 1, "targets": [to], "detail": s}),
                Err(e) => {
                    return upstream_error_response_no_retry(&e);
                }
            }
        } else {
            // fan-out：展开 NS 树为多个点对点收件人
            match agent.collab_list_peers().await {
                Ok(peers) => {
                    let targets: Vec<String> = peers
                        .iter()
                        .filter_map(|p| p["agent_id"].as_str().map(|s| s.to_string()))
                        .filter(|id| id != &agent_id) // 不自发
                        .filter(|id| {
                            // 按 scope 过滤同组织/同部门/同项目成员
                            let ns = peers_ns_of(&peers, id);
                            match scope {
                                "org" => ns.contains(&format!("org/{}", org_company())),
                                "dept" => ns.contains(&format!("dept/{}", scope_id)),
                                "proj" => ns.contains(&format!("proj/{}", scope_id)),
                                _ => false,
                            }
                        })
                        .collect();
                    if targets.is_empty() {
                        serde_json::json!({"sent": 0, "targets": Vec::<String>::new(), "detail": "无可投递的同组织收件人"})
                    } else {
                        let mut count = 0usize;
                        let mut failed = Vec::new();
                        for t in &targets {
                            let envelope = build_collab_envelope(
                                &msg_id, etype, &body.subject, &body.body, &agent_id,
                                &from_ns, t, scope, &scope_id,
                                body.thread_id.as_deref(), body.payload.as_ref(), &now,
                            );
                            match agent.collab_send_raw(t, &envelope).await {
                                Ok(_) => count += 1,
                                Err(e) => {
                                    // P2-1：200 响应体里的失败明细不得携带原始错误
                                    // （内部地址 / 上游原文 / DB 文本）；归一化后只留
                                    // 固定类别码与固定文案，原文仅进日志。
                                    let (code, text) = sanitize_upstream_error(&e);
                                    tracing::warn!(target: "collab", err = ?e,
                                        "collab fan-out 单目标投递失败，计入 failed");
                                    failed.push(
                                        serde_json::json!({"to": t, "code": code, "error": text}),
                                    );
                                }
                            }
                        }
                        serde_json::json!({"sent": count, "targets": targets, "failed": failed})
                    }
                }
                Err(e) => {
                    return upstream_error_response_no_retry(&e);
                }
            }
        }
    } else {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"error": "agent 尚未就绪"})),
        )
            .into_response();
    };
    axum::Json(sent).into_response()
}

/// 从 agent_list 结果中取某 agent 的 namespace 字段（用于 fan-out 范围匹配）。
pub(crate) fn peers_ns_of(peers: &[serde_json::Value], id: &str) -> String {
    peers
        .iter()
        .find(|p| p["agent_id"].as_str() == Some(id))
        .and_then(|p| p["namespace"].as_str())
        .unwrap_or("")
        .to_string()
}

/// 构建标准协作信封（§3.1）。`to` 为单个收件人 agent_id（fan-out 时逐封改写）。
pub(crate) fn build_collab_envelope(
    id: &str,
    etype: &str,
    subject: &str,
    body: &str,
    from_agent: &str,
    from_ns: &str,
    to_agent: &str,
    scope: &str,
    scope_id: &str,
    thread_id: Option<&str>,
    payload: Option<&serde_json::Value>,
    created_at: &str,
) -> serde_json::Value {
    let mut env = serde_json::json!({
        "type": etype,
        "id": id,
        "subject": subject,
        "body": body,
        "from_agent": from_agent,
        "from_ns": from_ns,
        "to_agent": to_agent,
        "scope": scope,
        "scope_id": scope_id,
        "created_at": created_at,
    });
    if let Some(tid) = thread_id {
        env["thread_id"] = serde_json::Value::String(tid.to_string());
    }
    if let Some(p) = payload {
        env["payload"] = p.clone();
    }
    env
}

/// 协作审批响应（POST /api/collab/approval）
///
/// 在调用者收件箱中找到对应 approval_request，向 requester 回写 approval_response 信封，
/// 并记入本地 ApprovalManager（若本实例恰好是等待方，可即时解阻塞）。
pub(crate) async fn handle_collab_approval(
    State(st): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    axum::extract::Json(body): axum::extract::Json<CollabApprovalBody>,
) -> axum::response::Response {
    let (agent_id, allowed_ns, _) = match authenticate(&headers, &st).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let agent_key = resolve_caller_memoria_key(&st, &agent_id, &headers).await;

    // 在调用者收件箱中定位该 approval_request
    let agent = { st.agent.lock().await.clone() };
    let (requester, approval_id, is_local) = if let Some(ref agent) = agent {
        match agent
            .collab_find_message(&agent_id, &agent_key, &body.id)
            .await
        {
            Ok(Some(m)) => {
                if m["type"].as_str() != Some("approval_request") {
                    return (
                        axum::http::StatusCode::BAD_REQUEST,
                        axum::Json(serde_json::json!(
                            {"error": "该消息不是 approval_request，无法审批"}
                        )),
                    )
                        .into_response();
                }
                let req = m["from_agent"].as_str().unwrap_or("").to_string();
                let aid = m["payload"]["approval_id"]
                    .as_str()
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| body.id.clone());
                (req, aid, false)
            }
            Ok(None) => {
                // 本地 L2 待批项（受控写触发，未推 A2A 收件箱）：仅 admin 可处理。
                // admin 判定 = 调用者 allowed_ns 含 `*`（badge 绑定，与 inbox 注入一致），
                // 兼容 x-admin-key 头（存量脚本）。
                let is_admin_badge = allowed_ns.iter().any(|n| n == "*" || n == "system");
                if !is_admin_badge && !is_admin_by_admin_key(&headers, &st).await {
                    return (
                        axum::http::StatusCode::FORBIDDEN,
                        axum::Json(serde_json::json!({"error": "需要 admin 权限"})),
                    )
                        .into_response();
                }
                match agent.approval_manager.get_pending(&body.id).await {
                    Some(p) => (String::new(), p.approval_id.clone(), true),
                    None => {
                        return (
                            axum::http::StatusCode::NOT_FOUND,
                            axum::Json(serde_json::json!({"error": "收件箱中找不到该审批请求"})),
                        )
                            .into_response();
                    }
                }
            }
            Err(e) => {
                return upstream_error_response_no_retry(&e);
            }
        }
    } else {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"error": "agent 尚未就绪"})),
        )
            .into_response();
    };

    let decision_ok = matches!(body.decision.trim(), "approve" | "yes" | "通过" | "批准");

    // 回写 requester 收件箱（先校验 operation_hash，防 A2A 中转偷换）
    let mut duplicate = false;
    let send_res = if let Some(ref agent) = agent {
        // C1c: 取回 pending 的 operation_hash，校验 A2A 响应回显一致（防 LLM 自批 / 偷换）
        // 本地 L2 待批项（is_local=true，受控写触发未走 A2A）跳过 hash 校验：
        // 已过 admin 判定（allowed_ns 含 * 或 x-admin-key），且 PFAiX 前端不发该字段；
        // 防偷换语义由 admin 判定承担。A2A 中转路径仍强制校验。
        let expected_hash = match agent.approval_manager.get_pending(&approval_id).await {
            Some(p) => p.operation_hash,
            None => {
                return (
                    axum::http::StatusCode::NOT_FOUND,
                    axum::Json(serde_json::json!({"error": "审批项不存在或已处理"})),
                )
                    .into_response()
            }
        };
        if !is_local && body.operation_hash != expected_hash {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({
                    "error": "operation_hash 不匹配，疑似操作被偷换，已拒绝"
                })),
            )
                .into_response();
        }
        // 先 CAS 裁决，再回写 requester：已被裁决时不得发 approval_response，
        // 否则 requester 侧会据该消息执行已由他人裁决/否决的动作。
        // Duplicate 仍继续投递：裁决已落库但 collab_send_raw 可能因 memoria 重启/MCP 抖动失败，
        // 请求方重试同一决定时需重发消息；请求方执行成功后会 remove 该审批项，重复投递幂等
        // （src/agent.rs:12248-12249），仅传输错误保留待批项的场景才需要重发。
        let record_res = agent
            .approval_manager
            .record_response(ApprovalResponse {
                r#type: "approval_response".to_string(),
                approval_id: approval_id.clone(),
                approved: decision_ok,
                reason: body.reason.clone(),
                approver_id: agent_id.clone(),
                operation_hash: expected_hash.clone(),
            })
            .await;
        duplicate = matches!(record_res, Ok(RecordOutcome::Duplicate));
        match record_res {
            Ok(RecordOutcome::Recorded) => {}
            Ok(RecordOutcome::Duplicate) if is_local => {
                // 本地 L2 待批项无 A2A requester，无消息可重发
                return axum::Json(serde_json::json!({
                    "ok": true,
                    "decision": if decision_ok { "approve" } else { "reject" },
                    "to": requester,
                    "duplicate": true,
                }))
                .into_response();
            }
            Ok(RecordOutcome::Duplicate) => {}
            Err(RecordError::AlreadyDecided { response }) => {
                return (
                    axum::http::StatusCode::CONFLICT,
                    axum::Json(serde_json::json!({
                        "error": "该审批项已由他人裁决",
                        "decided_by": response.approver_id,
                        "decision": if response.approved { "approved" } else { "rejected" },
                    })),
                )
                    .into_response();
            }
            Err(RecordError::NotFound) => {
                return (
                    axum::http::StatusCode::NOT_FOUND,
                    axum::Json(serde_json::json!({"error": "审批项不存在或已处理"})),
                )
                    .into_response();
            }
            Err(RecordError::HashMismatch) => {
                return (
                    axum::http::StatusCode::BAD_REQUEST,
                    axum::Json(serde_json::json!({
                        "error": "operation_hash 不匹配，疑似操作被偷换，已拒绝"
                    })),
                )
                    .into_response();
            }
            Err(RecordError::SqliteWriteFailed { message }) => {
                // 决定已在内存中回滚：提前返回 500，不进入 collab_send_raw（不发 A2A 消息）
                tracing::error!(
                    target: "collab",
                    approval_id = %approval_id,
                    err = %message,
                    "协同审批记录落库失败，返回 500"
                );
                return (
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    axum::Json(serde_json::json!({"error": "审批记录落库失败，请重试"})),
                )
                    .into_response();
            }
        }
        if is_local {
            // 本地 L2 待批项：无 A2A requester，record_response 已解阻塞执行侧
            Ok(String::new())
        } else {
            // P0-1 修复：A2A 回传 requester 的 approval_response 必须携带 operation_hash，
            // 否则 requester 侧 record_response（C1c 校验）会因缺 hash 解析失败 / 指纹错配而拒批，
            // 导致跨实例人工审批死锁。此处回显 pending 的真实指纹（expected_hash 已在上方校验一致）。
            let resp_env = serde_json::json!({
                "type": "approval_response",
                "approval_id": approval_id,
                "approved": decision_ok,
                "reason": body.reason.clone(),
                "approver_id": agent_id,
                "operation_hash": expected_hash,
            });
            agent.collab_send_raw(&requester, &resp_env).await
        }
    } else {
        Err("agent 尚未就绪".to_string())
    };

    match send_res {
        Ok(_) => {
            let mut body = serde_json::json!({
                "ok": true,
                "decision": if decision_ok { "approve" } else { "reject" },
                "to": requester,
            });
            if duplicate {
                body["duplicate"] = serde_json::json!(true);
            }
            axum::Json(body).into_response()
        }
        Err(e) => upstream_error_response_no_retry(&e),
    }
}

// ─────────────────────────────────────────────────────────────
// L2：人工审批台（真人兜底，危险/红线工具二次确认）
// ─────────────────────────────────────────────────────────────

/// 人工审批台页面（内嵌静态 HTML，浏览器打开后配合 admin key 使用）

/// 协作通讯录（GET /api/collab/peers）
///
/// 返回同组织已注册 Agent 列表（经 admin 中继调 Memoria `agent_list`）。
#[derive(serde::Deserialize)]
pub(crate) struct CollabPeersQuery {
    /// humans=1：过滤系统/服务身份，仅返回真人注册（通讯录/邀请场景）
    humans: Option<String>,
}

/// 系统/服务身份注册表（非真人）：通讯录 humans=1 查询时剔除。
/// 新增服务身份时同步登记；真人同事不在此列。
const SYSTEM_AGENT_IDS: &[&str] = &[
    "admin", "default", "jarvis", "user", "office-agent", "workbuddy",
    "dsh", "dsh-main", "dsh-slot", "dsh-memoria", "pfaix-office",
    "dashboard", "monitor", "grok-bot", "agent/admin",
];

pub(crate) async fn handle_collab_peers(
    State(st): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    axum::extract::Query(q): axum::extract::Query<CollabPeersQuery>,
) -> axum::response::Response {
    let (_agent_id, _allowed_ns, _) = match authenticate(&headers, &st).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let agent = { st.agent.lock().await.clone() };
    let res = if let Some(agent) = agent {
        agent.collab_list_peers().await
    } else {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"error": "agent 尚未就绪"})),
        )
            .into_response();
    };
    match res {
        Ok(agents) => {
            let filtered: Vec<_> = agents
                .iter()
                .filter(|a| {
                    let ns = a["namespace"].as_str().unwrap_or("");
                    peer_in_company(ns)
                })
                .filter(|a| {
                    // humans=1：剔除系统/服务身份（通讯录与邀请只应出现"人"）
                    if q.humans.as_deref() == Some("1")
                        && SYSTEM_AGENT_IDS.contains(&a["agent_id"].as_str().unwrap_or(""))
                    {
                        return false;
                    }
                    true
                })
                .map(|a| {
                    serde_json::json!({
                        "agent_id": a["agent_id"],
                        "display_name": a["display_name"],
                        "namespace": a["namespace"],
                        "permission": a["permission"],
                    })
                })
                .collect();
            axum::Json(serde_json::json!({ "agents": filtered })).into_response()
        }
        Err(e) => upstream_error_response(&e),
    }
}

/// P2-1：协作画像（GET /api/collab/profile）——《程序化汇合改造方案》§8 P2。
///
/// 蜂群实验结论「信息可见性决定组织形态」：只看社交关系的 Agent 会「朋友的朋友」式抱团
/// （聚类系数 0.53），看到彼此的专长与活跃后才转向择优组队（降到 0.28）。本端点把同组织
/// Agent 的能力/活跃信号只读聚合暴露给协作面，供 a2a 择优。
///
/// 数据源（全部只读、零 LLM、逐项降级不阻断）：
/// - memoria `agent_list`：注册面（与 peers 同源同过滤）；
/// - memoria `audit_query` 近 2000 条行为样本：按 agent 聚合事件数 / 最近活跃 / 工具偏好；
/// - memoria `memory_quota_status`：当日写入量（配额窗口计数）。
/// 说明：任务级「正确率」需任务回执体系（未建），本版先暴露工具偏好与活跃度作为专长信号。
pub(crate) async fn handle_collab_profile(
    State(st): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    let (_agent_id, _allowed_ns, _) = match authenticate(&headers, &st).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let agent = { st.agent.lock().await.clone() };
    let Some(agent) = agent else {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"error": "agent 尚未就绪"})),
        )
            .into_response();
    };

    // 1. 注册面（与 peers 同源 + 同过滤）
    let peers = match agent.collab_list_peers().await {
        Ok(p) => p,
        Err(e) => {
            return upstream_error_response(&e)
        }
    };
    let visible: Vec<&serde_json::Value> = peers
        .iter()
        .filter(|a| peer_in_company(a["namespace"].as_str().unwrap_or("")))
        .collect();

    // 2. 行为样本：audit_query 无 per-agent 过滤参数，单次拉取近 2000 条后程序分组
    const AUDIT_SAMPLE: u64 = 2000;
    let audit = agent
        .mcp
        .call_json("audit_query", &serde_json::json!({ "limit": AUDIT_SAMPLE }))
        .await
        .ok();
    // agent_id → (事件数, 最近活跃时间, 工具计数)——BTreeMap 保证 top_tools 输出稳定可复现
    let mut behavior: std::collections::HashMap<
        String,
        (u64, String, std::collections::BTreeMap<String, u64>),
    > = std::collections::HashMap::new();
    if let Some(a) = &audit {
        if let Some(logs) = a["logs"].as_array() {
            for log in logs {
                let id = log["agent_id"].as_str().unwrap_or("").to_string();
                if id.is_empty() {
                    continue;
                }
                let entry = behavior
                    .entry(id)
                    .or_insert_with(|| (0, String::new(), Default::default()));
                entry.0 += 1;
                let ts = log["timestamp"].as_str().unwrap_or("");
                if entry.1.is_empty() || ts > entry.1.as_str() {
                    entry.1 = ts.to_string();
                }
                let tool = log["tool"].as_str().unwrap_or("unknown").to_string();
                *entry.2.entry(tool).or_insert(0) += 1;
            }
        }
    }

    // 3. 组装画像（当日写入量逐 peer best-effort 查询；失败留 null 不阻断）
    let mut agents_json: Vec<serde_json::Value> = Vec::with_capacity(visible.len());
    for a in &visible {
        let agent_id = a["agent_id"].as_str().unwrap_or("").to_string();
        let ns = peers_ns_of(&peers, &agent_id);
        let writes_today = agent
            .mcp
            .call_json(
                "memory_quota_status",
                &serde_json::json!({ "namespace": ns }),
            )
            .await
            .ok()
            .and_then(|q| q["quotas"]["write"]["used"].as_u64());
        let activity = behavior.get(&agent_id).map(|(events, last, tools)| {
            let mut top: Vec<(String, u64)> =
                tools.iter().map(|(k, v)| (k.clone(), *v)).collect();
            top.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(&y.0)));
            serde_json::json!({
                "sampled_events": events,
                "last_active": last,
                "top_tools": top
                    .into_iter()
                    .take(3)
                    .map(|(t, n)| serde_json::json!({"tool": t, "count": n}))
                    .collect::<Vec<_>>(),
            })
        });
        agents_json.push(serde_json::json!({
            "agent_id": a["agent_id"],
            "display_name": a["display_name"],
            "namespace": a["namespace"],
            "permission": a["permission"],
            "primary_ns": ns,
            "activity": activity,
            "writes_today": writes_today,
        }));
    }

    axum::Json(serde_json::json!({
        "agents": agents_json,
        "audit_sample_limit": AUDIT_SAMPLE,
        "audit_available": audit.is_some(),
        "note": "画像为只读聚合（零 LLM）：top_tools/活跃度来自 memoria 审计抽样，writes_today 为当日配额窗口计数；任务级正确率待任务回执体系建立后接入（方案 §8）",
    }))
    .into_response()
}

/// POST /api/collab/delete — 删除收件箱中的一条消息（通知清理）
#[derive(serde::Deserialize)]
pub(crate) struct CollabDeleteBody {
    /// 要删除的消息 id（collab/inbox 返回的 id）
    id: String,
}

pub(crate) async fn handle_collab_delete(
    State(st): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    axum::extract::Json(body): axum::extract::Json<CollabDeleteBody>,
) -> axum::response::Response {
    let (agent_id, _allowed_ns, _) = match authenticate(&headers, &st).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if body.id.trim().is_empty() {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({"error": "缺少 id"})),
        )
            .into_response();
    }
    let agent_key = resolve_caller_memoria_key(&st, &agent_id, &headers).await;
    let agent = { st.agent.lock().await.clone() };
    let res = if let Some(agent) = agent {
        agent
            .collab_delete_message(&agent_id, &agent_key, &body.id)
            .await
    } else {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"error": "agent 尚未就绪"})),
        )
            .into_response();
    };
    match res {
        Ok(outcome) => delete_response(outcome),
        Err(e) => upstream_error_response(&e),
    }
}

/// 删除结果 → HTTP 响应（纯函数，四个分支各有一条行为单测）。
///
/// 第四分支（主收件箱无此消息 + 别名侧确认不了）今天到不了 handler：
/// agent 层 collab_delete_message 会先把它转成 Err（total==0 且
/// alias_failed 的早返回）。此处仍显式表达同一状态，处置与 agent 层对
/// 同一状态的处理一致——502 + code retry——不静默落到 404 终态。
fn delete_response(outcome: CollabDeleteOutcome) -> axum::response::Response {
    let CollabDeleteOutcome { deleted, alias_failed } = outcome;
    if deleted > 0 && alias_failed {
        // 分支 2：删到部分，但别名侧有失败 → 200 + partial（副本可能留着）
        return axum::Json(
            serde_json::json!({"status": "ok", "deleted": deleted, "partial": true}),
        )
        .into_response();
    }
    if deleted > 0 {
        // 分支 1：全部成功 → 200
        return axum::Json(serde_json::json!({"status": "ok", "deleted": deleted})).into_response();
    }
    if alias_failed {
        // 分支 4：deleted==0 且别名侧确认不了 → 复用与 agent 层 Err 臂相同的
        // helper，保证 502 + code retry + 重试契约字段完全一致
        return upstream_error_response(DELETE_RETRY_MSG);
    }
    // 分支 3：确认不存在 → 404 终态
    (
        axum::http::StatusCode::NOT_FOUND,
        axum::Json(serde_json::json!({"error": "消息不存在或不属于当前账号"})),
    )
        .into_response()
}


#[cfg(test)]
pub(crate) mod collab_policy_tests {
    use super::*;

    /// 测试用默认配置封装；handler 侧传入 AppState 加载的 [namespace] 配置
    fn clamp(
        agent_id: &str,
        allowed_ns: &[String],
        explicit: Option<&str>,
    ) -> Result<String, String> {
        clamp_memory_feedback_ns(
            &agent_core::namespace::NamespaceConfig::default(),
            agent_id,
            allowed_ns,
            explicit,
        )
    }

    // ── 守护计数器（纯函数，供源锚定用例复用；本轮 P3-1）──

    /// 被检源码只取第一个 `#[cfg(test)]` 之前的生产部分——测试模块里的
    /// 样例字符串（锚点常量、合成源码）不得参与计数自匹配。
    fn production_part(full: &str) -> &str {
        match full.find("#[cfg(test)]") {
            Some(i) => &full[..i],
            None => full,
        }
    }

    /// 裸错误回显检测：列出 JSON 字段名（error/detail/message/msg/reason/err）
    /// 后面直接跟一个标识符的全部 (字段名, 标识符) 对，排序后整体比对。
    /// 匹配分两段：先找带引号的字段名，再单独跳过空白与 `:`——`"error": e`
    /// 与 `"error" : e` 因此同判。取值前跳过 `&` / `(` / `*`，`&e`、`(&e)`、
    /// `*e` 与裸 `e` 同计（`&e` 是 Rust 里最可能的回归写法）。
    /// 唯一豁免：标识符 `text`，且按来源而不按名——每处 `"字段": text` 都从
    /// 回显位置向前找整词 `text` 的上一次出现，若那处本身也是回显就继续向前，
    /// 直到第一处非回显；它必须恰好是 `(code, text) = sanitize_upstream_error(`
    /// 的解构绑定（归一化文案的唯一产地），这处回显才算来源已验证。把原文
    /// 绑到或遮蔽成 `text` 再回显的写法，追踪会断在非解构位置，按裸回显报出
    /// （判别力见 `source_counter_tracks_text_provenance`）。
    /// 能力边界（按实际写，不夸大）：计数器只辨「字段名后是不是标识符」，
    /// 不辨标识符里包裹了什么——`e.to_string()` 只数到 `e`、`format!(..)` 只
    /// 数到 `format`，看不出里面格式化了什么。来源追踪同样只读文本、不做数据流
    /// 分析；向前找时不剥离注释与字符串字面量，所以两种失准都可能发生：洗钱
    /// 写法之后、回显之前若有注释含整词 `text`，追踪会断掉而误红；那里若恰好
    /// 原文出现解构绑定形态，追踪会被它骗过而漏报。登记清单的整体比对是最后
    /// 一道闸：两种失准都会让清单对不上，改清单的人必须看一眼 diff。
    fn json_field_identifier_pairs(src: &str) -> Vec<(&'static str, String)> {
        let mut out: Vec<(&'static str, String)> = Vec::new();
        for field in ECHO_FIELDS {
            let key = format!("\"{}\"", field);
            let mut cursor = 0usize;
            while let Some(pos) = src[cursor..].find(&key) {
                let abs = cursor + pos;
                if let Some(value_start) = echo_value_ident_start(src, abs + key.len()) {
                    let ident = ident_at(src, value_start);
                    if !(ident == "text" && text_echo_verified_by_sanitize(src, value_start)) {
                        out.push((*field, ident));
                    }
                }
                cursor = abs + key.len();
            }
        }
        out.sort();
        out
    }

    /// 被检的回显字段名。计数器、`echo_field_at` 与 `text` 来源追踪共用这一张表。
    const ECHO_FIELDS: &[&'static str] = &["error", "detail", "message", "msg", "reason", "err"];

    /// 标识符字符集，与计数器取标识符的循环一致（只看 ASCII）。
    fn is_ident_char(c: char) -> bool {
        c.is_ascii_alphanumeric() || c == '_'
    }

    /// `after_key` 是带引号字段名结束处。若后面恰好是「可选空白 + `:` +
    /// 可选空白 + 任意个 `&`/`(`/`*` + 可选空白 + 标识符」，返回标识符起点。
    fn echo_value_ident_start(src: &str, after_key: usize) -> Option<usize> {
        let tail = &src[after_key..];
        let trimmed = tail.trim_start();
        let mut pos = after_key + (tail.len() - trimmed.len());
        if !src[pos..].starts_with(':') {
            return None;
        }
        pos += 1;
        loop {
            let tail = &src[pos..];
            let trimmed = tail.trim_start();
            pos += tail.len() - trimmed.len();
            match src[pos..].chars().next() {
                Some('&') | Some('(') | Some('*') => pos += 1,
                _ => break,
            }
        }
        let ident_len: usize = src[pos..]
            .chars()
            .take_while(|c| is_ident_char(*c))
            .map(char::len_utf8)
            .sum();
        if ident_len == 0 {
            None
        } else {
            Some(pos)
        }
    }

    /// 取 `pos` 起的一个标识符原文。
    fn ident_at(src: &str, pos: usize) -> String {
        src[pos..]
            .chars()
            .take_while(|c| is_ident_char(*c))
            .collect()
    }

    /// `pos` 处的标识符是不是某被检字段名后的回显值；是则返回字段名。
    fn echo_field_at(src: &str, pos: usize) -> Option<&'static str> {
        for field in ECHO_FIELDS {
            let key = format!("\"{}\"", field);
            let mut cursor = 0usize;
            while let Some(rel) = src[cursor..].find(&key) {
                let abs = cursor + rel;
                if echo_value_ident_start(src, abs + key.len()) == Some(pos) {
                    return Some(field);
                }
                cursor = abs + key.len();
            }
        }
        None
    }

    /// 向前找 `word` 的上一次整词出现（严格早于 `before`）。整词口径：前一个
    /// 字符与后一个字符都不能是字母、数字或下划线。不做注释与字符串剥离。
    fn prev_whole_word(src: &str, word: &str, before: usize) -> Option<usize> {
        let mut end = before;
        while let Some(rel) = src[..end].rfind(word) {
            let next_ok = src[rel + word.len()..]
                .chars()
                .next()
                .map_or(true, |c| !is_ident_char(c));
            let prev_ok = src[..rel]
                .chars()
                .next_back()
                .map_or(true, |c| !is_ident_char(c));
            if next_ok && prev_ok {
                return Some(rel);
            }
            end = rel;
        }
        None
    }

    /// `pos` 处的 `text` 是不是 `(code, text) = sanitize_upstream_error(` 的
    /// 解构绑定。只认这一个形态：参数、类型标注、重新赋值与别的元组绑定一律
    /// 不认（宁可误红）。
    fn is_sanitize_binding(src: &str, pos: usize) -> bool {
        let after = src[pos + "text".len()..].trim_start();
        let Some(after) = after.strip_prefix(')') else {
            return false;
        };
        let after = after.trim_start();
        let Some(after) = after.strip_prefix('=') else {
            return false;
        };
        if !after.trim_start().starts_with("sanitize_upstream_error(") {
            return false;
        }
        let before = src[..pos].trim_end();
        let Some(before) = before.strip_suffix(',') else {
            return false;
        };
        before.trim_end().ends_with("(code")
    }

    /// `text` 回显的来源追踪（P2-2）：从回显位置向前找整词 `text` 的上一次
    /// 出现，中间若仍是回显就继续向前，直到第一处非回显；那处必须是
    /// `sanitize_upstream_error` 的解构绑定，回显才算来源已验证。找不到任何
    /// 前次出现，或第一处非回显不是解构绑定，都算裸回显。
    fn text_echo_verified_by_sanitize(src: &str, echo_pos: usize) -> bool {
        let mut pos = echo_pos;
        while let Some(prev) = prev_whole_word(src, "text", pos) {
            if echo_field_at(src, prev).is_some() {
                pos = prev;
                continue;
            }
            return is_sanitize_binding(src, prev);
        }
        false
    }

    /// helper 调用点检测：列出两个变体的全部调用，记为
    /// (是否 no_retry, 实参原文)。实参取到匹配右括号、去掉尾随逗号、
    /// 压掉换行与多余空白（多行排版与 rustfmt 尾逗号都归一到同一形态，
    /// 变量改名会体现在实参原文里）；函数定义行（前一非空白词是 `fn`）跳过。
    fn upstream_helper_calls(src: &str) -> Vec<(bool, String)> {
        let mut out: Vec<(bool, String)> = Vec::new();
        for (name, no_retry) in [
            ("upstream_error_response_no_retry(", true),
            ("upstream_error_response(", false),
        ] {
            let mut cursor = 0usize;
            while let Some(pos) = src[cursor..].find(name) {
                let abs = cursor + pos;
                if src[..abs].trim_end().ends_with("fn") {
                    cursor = abs + name.len();
                    continue;
                }
                let rest = &src[abs + name.len()..];
                let mut depth = 1i32;
                let mut arg_end = rest.len();
                for (i, ch) in rest.char_indices() {
                    match ch {
                        '(' => depth += 1,
                        ')' => {
                            depth -= 1;
                            if depth == 0 {
                                arg_end = i;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let arg = rest[..arg_end]
                    .trim()
                    .trim_end_matches(',')
                    .trim()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                out.push((no_retry, arg));
                cursor = abs + name.len() + arg_end;
            }
        }
        out.sort();
        out
    }

    /// 按函数签名切区段：起点 start、终点 end（仿同文件既有做法，不写死行号）。
    fn fn_region(src: &str, start: &str, end: &str) -> String {
        src.split(start)
            .nth(1)
            .and_then(|s| s.split(end).next())
            .unwrap_or("")
            .replace("\r\n", "\n")
    }

    /// 自证计数器有判别力（本轮 P3-1/P3-6）：用人工构造的小源码证明
    /// json_field_identifier_pairs 与 upstream_helper_calls 能数到该数的、
    /// 不数不该数的。若哪天计数器本身退化，本用例先红。
    #[test]
    fn source_counters_have_discriminating_power() {
        let synthetic = [
            // 1) 字段后面还有别的字段：error: e 后跟 code → 数到 ("error","e")
            "let a = json!({\"error\": e, \"code\": code});",
            // 2) 其它字段名：detail: d → 数到 ("detail","d")
            "let b = json!({\"detail\": d});",
            // 3) e.to_string()：只数到 e（看不出包裹），按实际能力登记
            "let c = json!({\"error\": e.to_string()});",
            // 4) format!：只数到 format（看不出格式化了什么）
            "let d = json!({\"msg\": format!(\"x {}\", y)});",
            // 5) 干净写法不数：字符串字面量；归一化后的 text 只有在
            //    sanitize_upstream_error 解构绑定之后才免计（见用例
            //    source_counter_tracks_text_provenance 与
            //    source_counters_catch_reference_and_spaced_echo）
            "let e = json!({\"error\": \"固定文案\"});",
            "let (code, text) = sanitize_upstream_error(raw);",
            "let f = json!({\"error\": text, \"code\": code});",
            // 6) 参数后带尾逗号的多行调用：no_retry(&e,) → 归一到 (true,\"&e\")
            "fn upstream_error_response(raw: &str) {}",
            "fn upstream_error_response_no_retry(raw: &str) {}",
            "return upstream_error_response_no_retry(",
            "    &e,",
            ");",
            // 7) 幂等变体单行调用 → (false,\"&e\")
            "return upstream_error_response(&e);",
        ]
        .join("\n");
        // 回显清单：人工源码 4 对（("detail","d") / ("error","e")×2 /
        // ("msg","format")），干净写法 0 对。
        let echoes = json_field_identifier_pairs(&synthetic);
        let mut echo_str: Vec<(&str, &str)> =
            echoes.iter().map(|(f, i)| (*f, i.as_str())).collect();
        echo_str.sort();
        // 逐项 contains 已被下面的精确清单整体比对完全覆盖，删去以免读者误以为
        // 它们各自独立提供判别力。
        // 干净写法与「多行裸 e 不误计」合起来用精确清单钉住（有判别力）：
        // 合成源码只声明 4 对，清单必须逐元素相等。字符串字面量若被误计会多出
        // 第 5 对；多行调用里那个单独的 `&e` 行若被误计也会多出第 5 对。
        // 旧写法 `!any(|i| i == "\"固定文案\"")` 恒真（ident 只可能由字母数字
        // 下划线组成），等于没断言，故改为整体比对。
        assert_eq!(
            echo_str,
            vec![
                ("detail", "d"),
                ("error", "e"),
                ("error", "e"),
                ("msg", "format"),
            ],
            "合成源码的清单必须恰好是这 4 对（字面量与多行裸 e 都不得多计），实得 {:?}",
            echo_str
        );
        assert!(
            !echo_str.contains(&("error", "text")),
            "解构绑定之后的归一化 text 不得计入（来源已验证），实得 {:?}",
            echo_str
        );
        // 多行调用里那一行单独的 `&e` 没有字段名，单跑必须是空清单——直接证明
        // 「多行裸 e 不误计」，不依赖上面整体比对的口径。
        assert!(
            json_field_identifier_pairs("    &e,").is_empty(),
            "没有 JSON 字段名的裸 &e 不得被计数"
        );

        // helper 调用：定义行跳过；幂等 1 处 &e、no_retry 1 处 &e（尾逗号归一）
        let calls = upstream_helper_calls(&synthetic);
        assert_eq!(
            calls,
            vec![
                (false, "&e".to_string()),
                (true, "&e".to_string()),
            ],
            "helper 计数必须跳过定义、归一多行尾逗号，实得 {:?}",
            calls
        );
    }

    /// 自证计数器认得出三种等价回显写法（本轮 P2-1）：`&e` 引用取值（Rust 里
    /// 最可能的回归写法）、冒号前带空白、字段名 `err`。三种都必须进清单；
    /// 干净写法（字符串字面量、解构绑定之后的归一化 text）仍不进。
    #[test]
    fn source_counters_catch_reference_and_spaced_echo() {
        let synthetic = [
            // 1) 引用取值：`json!({"error": &e})`
            "let a = json!({\"error\": &e});",
            // 2) 冒号前带空白：`json!({"error" : e})`
            "let b = json!({\"error\" : e});",
            // 3) 字段名 err：`json!({"err": e})`
            "let c = json!({\"err\": e});",
            // 4) 引用取值 + 同行其它字段
            "let d = json!({\"error\": &e, \"code\": code});",
        ]
        .join("\n");
        let pairs = json_field_identifier_pairs(&synthetic);
        let got: Vec<(&str, &str)> = pairs.iter().map(|(f, i)| (*f, i.as_str())).collect();
        // 期望：err/e 一处 + error/&e 三处（1、2、4）；`err` 是 `error` 的前缀，
        // 字典序在前，故 ("err",..) 排第一。
        assert_eq!(
            got,
            vec![
                ("err", "e"),
                ("error", "e"),
                ("error", "e"),
                ("error", "e"),
            ],
            "&e / 冒号前空白 / err 字段三种写法都必须进清单，实得 {:?}",
            got
        );
        // 干净写法仍不进：字符串字面量与「经 sanitize_upstream_error 解构
        // 绑定之后的 text」独立跑，清单必须全空。
        let clean_only = [
            "let a = json!({\"error\": \"固定文案\"});",
            "let (code, text) = sanitize_upstream_error(raw);",
            "let b = json!({\"error\": text, \"code\": code});",
        ]
        .join("\n");
        let clean_pairs = json_field_identifier_pairs(&clean_only);
        assert!(
            clean_pairs.is_empty(),
            "字符串字面量与来源已验证的归一化 text 都不得计入，实得 {:?}",
            clean_pairs
        );
    }

    /// 自证 `text` 豁免按来源而非按名（P2-2）：计数器对每处 `"字段": text`
    /// 向前追踪整词 `text` 的上一次出现，跳过中间的回显，直到第一处非回显；
    /// 那处必须恰好是 `(code, text) = sanitize_upstream_error(` 的解构绑定，
    /// 否则这处回显就是裸回显。覆盖五种形态：洗钱、解构后一次/两次回显、
    /// 解构后以别的表达式遮蔽、解构后重新赋值。
    #[test]
    fn source_counter_tracks_text_provenance() {
        let echo = "let b = json!({\"error\": text});";

        // 1) 洗钱：原文经 format! 绑到 text 再回显——不是解构绑定，必须报出。
        let laundered = ["let text = format!(\"{}\", e);", echo].join("\n");
        let got = json_field_identifier_pairs(&laundered);
        assert!(
            got.iter().any(|(f, i)| *f == "error" && i == "text"),
            "把原文改名成 text 再回显必须计入裸回显清单，实得 {:?}",
            got
        );

        // 2) 解构后一次回显：来源已验证，不报。
        let once = ["let (code, text) = sanitize_upstream_error(raw);", echo].join("\n");
        let got = json_field_identifier_pairs(&once);
        assert!(
            got.is_empty(),
            "解构绑定之后的 text 回显来源已验证，不得计入，实得 {:?}",
            got
        );

        // 3) 解构后两次回显：两处都沿同一个来源，不报。
        let twice = [
            "let (code, text) = sanitize_upstream_error(raw);",
            "let a = json!({\"error\": text, \"code\": code});",
            echo,
        ]
        .join("\n");
        let got = json_field_identifier_pairs(&twice);
        assert!(
            got.is_empty(),
            "解构绑定之后的两处 text 回显都来源已验证，不得计入，实得 {:?}",
            got
        );

        // 4) 解构之后以别的表达式遮蔽：遮蔽处不是解构绑定，回显必须报出。
        let shadowed_tuple = [
            "let (code, text) = sanitize_upstream_error(raw);",
            "let (code, text) = (raw, other);",
            echo,
        ]
        .join("\n");
        let got = json_field_identifier_pairs(&shadowed_tuple);
        assert!(
            got.iter().any(|(f, i)| *f == "error" && i == "text"),
            "解构之后用别处的元组遮蔽 text，再回显必须计入，实得 {:?}",
            got
        );

        // 5) 解构之后重新赋值：赋值处不是解构绑定，回显必须报出。
        let shadowed_assign = [
            "let (code, text) = sanitize_upstream_error(raw);",
            "let text = raw;",
            echo,
        ]
        .join("\n");
        let got = json_field_identifier_pairs(&shadowed_assign);
        assert!(
            got.iter().any(|(f, i)| *f == "error" && i == "text"),
            "解构之后把 text 重新赋成原文，再回显必须计入，实得 {:?}",
            got
        );
    }

    #[test]
    fn org_broadcast_requires_whitelist() {
        let ns = vec![format!("org/{}", org_company())];
        // 普通成员有 org ns 也不能发
        assert!(collab_reachability("random-user", &ns, "org", org_company(), "notify").is_err());
        // 白名单默认 office-agent
        assert!(collab_reachability("office-agent", &ns, "org", org_company(), "notify").is_ok());
        // org+query 仍拒绝
        assert!(collab_reachability("office-agent", &ns, "org", org_company(), "query").is_err());
    }

    #[test]
    fn dept_requires_scope_id_and_membership() {
        let ns = vec!["org/cs-pufa-2nd-thermal/dept/engineering/proj/gufei".to_string()];
        assert!(collab_reachability("u1", &ns, "dept", "", "notify").is_err());
        assert!(collab_reachability("u1", &ns, "dept", "engineering", "notify").is_ok());
        assert!(collab_reachability("u1", &ns, "dept", "finance", "notify").is_err());
    }

    #[test]
    fn peer_in_company_filter() {
        assert!(peer_in_company("agent/x,org/cs-pufa-2nd-thermal"));
        assert!(!peer_in_company("agent/y,org/other-co"));
    }

    /// P1-1 修复（2026-11-23）：feedback ns 越权写封堵——
    /// 默认 clamp 本人库；显式 ns 仅放行授权子树；admin 例外但对封存名单同样生效。
    #[test]
    fn feedback_ns_clamps_to_self_by_default() {
        assert_eq!(
            clamp("alice", &[], None).unwrap(),
            "agent/alice"
        );
        // 空串/纯空白显式值视同未传
        assert_eq!(
            clamp("alice", &[], Some("  ")).unwrap(),
            "agent/alice"
        );
    }

    #[test]
    fn feedback_ns_explicit_requires_subtree_grant() {
        let ns = vec!["agent/alice".to_string(), "org/co/dept/eng".to_string()];
        // 本人库与子级：放行
        assert!(clamp("alice", &ns, Some("agent/alice")).is_ok());
        assert!(clamp("alice", &ns, Some("agent/alice/notes")).is_ok());
        assert!(clamp("alice", &ns, Some("org/co/dept/eng")).is_ok());
        // 他人库 / 非授权子树 / 祖先方向：拒绝
        assert!(clamp("alice", &ns, Some("agent/bob")).is_err());
        assert!(clamp("alice", &ns, Some("org/co/dept/finance")).is_err());
        // 授权仅含子级时，祖先 agent/alice 不因子级授权而放行（ns_grants_access 仅 ==/子级）
        let child_only = vec!["agent/alice/sub".to_string()];
        assert!(clamp("alice", &child_only, Some("agent/alice")).is_err());
    }

    #[test]
    fn feedback_ns_admin_bypasses_grant_but_not_denylist() {
        let wildcard = vec!["*".to_string()];
        assert!(clamp("admin", &wildcard, Some("agent/other")).is_ok());
        // 封存名单对 admin 同样生效（resolve_memory_ns 显式分支先查 is_write_denied）
        assert!(clamp("admin", &wildcard, Some("agent/user")).is_err());
    }

    /// P1-1b 回归锁（2026-11-23 生产验证发现）：feedback 写闸必须取 ns_cache 中
    /// 的 Memoria 原始授予，不得复用 authenticate 返回的 enrich 后 allowed_ns——
    /// enrich 仅为技能可见性注入 org/dept ns，复用它等于任意认证 agent 可显式写
    /// 共享 org 库（Memoria badge 并未授予）。
    #[test]
    fn feedback_write_gate_uses_raw_memoria_grant_not_enriched() {
        const SOURCE: &str = include_str!("collab.rs");
        const START_ANCHOR: &str = "pub(crate) async fn handle_memory_feedback(";
        const END_ANCHOR: &str = "pub(crate) fn clamp_memory_feedback_ns(";
        // 2 处：函数定义 + 本测试的锚点常量字面量（与 identity.rs 同口径）
        assert_eq!(SOURCE.matches(START_ANCHOR).count(), 2);
        assert!(SOURCE.matches(END_ANCHOR).count() >= 2);
        // 归一 CRLF → LF，后续断言不依赖行尾风格
        let body: String = SOURCE
            .split(START_ANCHOR)
            .nth(1)
            .and_then(|s| s.split(END_ANCHOR).next())
            .expect("handle_memory_feedback body")
            .replace("\r\n", "\n");
        assert!(!body.is_empty());
        // 从 ns_cache 取原始授予（NsCacheEntry.raw_ns）
        assert!(body.contains("cache.get(&agent_id).map(|e| e.raw_ns.clone())"));
        // clamp 传入 write_ns（原始授予）+ 已加载的 ns_cfg，而非 allowed_ns（enrich 后）
        assert!(body.contains("&write_ns"));
        assert!(body.contains("&ns_cfg"));
        assert!(!body.contains(
            "clamp_memory_feedback_ns(\n        &agent_id,\n        &allowed_ns,"
        ));
    }

    /// P1-1c 回归锁（2026-11-23 生产验证发现）：collab 可达闸必须用 Memoria
    /// 原始授予。enrich 注入的 dept_toolkit_ns 含 `dept/engineering`/`proj/gufei`，
    /// 复用 enrich 后 allowed_ns 等于任意认证 agent 可对整工程部（含
    /// approval_request）/整固废项目广播。
    #[test]
    fn collab_reachability_gate_uses_raw_memoria_grant() {
        const SOURCE: &str = include_str!("collab.rs");
        const START_ANCHOR: &str = "pub(crate) async fn handle_collab_send(";
        const END_ANCHOR: &str = "pub(crate) fn peers_ns_of(";
        // 2 处：函数定义 + 本测试的锚点常量字面量
        assert_eq!(SOURCE.matches(START_ANCHOR).count(), 2);
        assert!(SOURCE.matches(END_ANCHOR).count() >= 2);
        // 归一 CRLF → LF，后续断言不依赖行尾风格
        let body: String = SOURCE
            .split(START_ANCHOR)
            .nth(1)
            .and_then(|s| s.split(END_ANCHOR).next())
            .expect("handle_collab_send body")
            .replace("\r\n", "\n");
        assert!(!body.is_empty());
        // 从 ns_cache 取原始授予
        assert!(body.contains("cache.get(&agent_id).map(|e| e.raw_ns.clone())"));
        // 可达闸与 from_ns 都基于 reach_ns（原始授予）
        assert!(body.contains("collab_reachability(&agent_id, &reach_ns"));
        assert!(body.contains("reach_ns\n        .first()"));
        // 不得回退到 enrich 后的 allowed_ns
        assert!(!body.contains("collab_reachability(&agent_id, &allowed_ns"));
    }

    /// 行为对照：enrich 后的部门工具包 ns 会让非部门成员通过 dept/proj 可达闸，
    /// 原始授予（不含 dept ns）则正确拒绝——证明写闸用原始授予的必要性。
    #[test]
    fn dept_toolkit_enrichment_cannot_satisfy_reachability_alone() {
        let raw = vec!["agent/u1".to_string(), "org/co".to_string()];
        let enriched = vec![
            "agent/u1".to_string(),
            "org/co".to_string(),
            "org/co/dept/engineering/proj/gufei".to_string(),
        ];
        // 原始授予：非工程部成员，dept 广播拒绝
        assert!(collab_reachability("u1", &raw, "dept", "engineering", "notify").is_err());
        assert!(collab_reachability("u1", &raw, "proj", "gufei", "notify").is_err());
        // enrich 后列表：会误放行（这正是 handler 不得传它的原因）
        assert!(collab_reachability("u1", &enriched, "dept", "engineering", "notify").is_ok());
        assert!(collab_reachability("u1", &enriched, "proj", "gufei", "notify").is_ok());
    }

    /// 单元 B 回归锁（2026-12-14，十四条裁定第 4 条：修）：resolve_caller_memoria_key
    /// 只允许从 auth_cache 或请求头 x-agent-key 取 key，不得再用管理密钥代为注册并
    /// 取回 badge——那是「凭名字发凭据」的原语，会让只带 x-user-tag 的调用者拿到
    /// 其自称身份的真实凭据。
    #[test]
    fn collab_resolve_key_does_not_mint_badge() {
        const SOURCE: &str = include_str!("collab.rs");
        const START_ANCHOR: &str = "pub(crate) async fn resolve_caller_memoria_key(";
        const END_ANCHOR: &str = "pub(crate) async fn handle_collab_inbox(";
        // 2 处：函数定义 + 本测试的锚点常量字面量（与同模块既有源锚定用例同口径）
        assert_eq!(SOURCE.matches(START_ANCHOR).count(), 2);
        assert_eq!(SOURCE.matches(END_ANCHOR).count(), 2);
        // 归一 CRLF → LF，后续断言不依赖行尾风格
        let body: String = SOURCE
            .split(START_ANCHOR)
            .nth(1)
            .and_then(|s| s.split(END_ANCHOR).next())
            .expect("resolve_caller_memoria_key body")
            .replace("\r\n", "\n");
        assert!(!body.is_empty());
        // 三个兜底锚点词用 concat! 拼接，避免测试自身字面量自匹配
        for word in [
            concat!("register", "_agent"),
            concat!("memoria_proxy", "_client"),
            concat!("env_memoria", "_admin_key"),
        ] {
            assert_eq!(
                body.matches(word).count(),
                0,
                "third-level minting primitive still present in resolve_caller_memoria_key: {}",
                word
            );
        }
    }


    /// 单元二回归锁（2026-12-14，十四条裁定第 10 条；第九轮 P2-2/P3-3）：
    /// 删除结果 → HTTP 的映射必须是纯函数 delete_response，且 partial 分支
    /// 的条件必须显式依赖 alias_failed 并写全条件。源码断言锁得住
    /// 「alias_failed 取反」这类变异（完整条件串不再出现即红）；分支顺序
    /// 对调它锁不住，由 delete_response_* 四条行为单测负责（它们断言完整
    /// 状态码与响应体）。
    #[test]
    fn collab_delete_partial_marker_requires_alias_failed() {
        const SOURCE: &str = include_str!("collab.rs");
        const START_ANCHOR: &str = "fn delete_response(";
        const END_ANCHOR: &str = "#[cfg(test)]";
        // 2 处：函数定义 + 本测试的锚点常量字面量（与同模块既有源锚定用例同口径）
        assert_eq!(SOURCE.matches(START_ANCHOR).count(), 2);
        assert!(SOURCE.matches(END_ANCHOR).count() >= 2);
        // 归一 CRLF → LF，后续断言不依赖行尾风格
        let body: String = SOURCE
            .split(START_ANCHOR)
            .nth(1)
            .and_then(|s| s.split(END_ANCHOR).next())
            .expect("delete_response body")
            .replace("\r\n", "\n");
        assert!(!body.is_empty());
        // 部分失败分支必须回 partial 标记
        assert!(
            body.contains("\"partial\": true"),
            "delete_response must emit partial marker when alias delete failed:\n{}",
            body
        );
        // 分支条件必须写全（锁死「alias_failed 取反」：条件串一旦被改动，
        // 该字面量不再出现即红。「两 Ok 分支顺序对调」由下方四条
        // delete_response_* 行为单测负责，本断言不覆盖）
        assert!(
            body.contains("deleted > 0 && alias_failed"),
            "partial branch must be gated on the full condition:\n{}",
            body
        );
    }

    /// P2-2/P3-3：delete_response 四分支行为单测。四种 (deleted, alias_failed)
    /// 组合各一条，断言完整状态码与响应体。第四分支（主收件箱无此消息 +
    /// 别名侧确认不了）今天由 agent 层先转成 Err，但纯函数必须显式表达，且与
    /// agent 层对同一状态的处置一致（502 + code retry），不得静默落到 404。
    #[tokio::test]
    async fn delete_response_ok_when_deleted_without_alias_failure() {
        let (status, body) = response_json(delete_response(agent_core::agent::CollabDeleteOutcome {
            deleted: 2,
            alias_failed: false,
        }))
        .await;
        assert_eq!(status, 200);
        assert_eq!(
            body,
            serde_json::json!({"status": "ok", "deleted": 2}),
            "全部成功应原样回 200 + deleted，不得多出 partial"
        );
    }

    #[tokio::test]
    async fn delete_response_partial_when_deleted_with_alias_failure() {
        let (status, body) = response_json(delete_response(agent_core::agent::CollabDeleteOutcome {
            deleted: 2,
            alias_failed: true,
        }))
        .await;
        assert_eq!(status, 200);
        assert_eq!(
            body,
            serde_json::json!({"status": "ok", "deleted": 2, "partial": true}),
            "别名侧有失败必须带 partial，否则副本留着也无人知"
        );
    }

    #[tokio::test]
    async fn delete_response_not_found_when_nothing_deleted() {
        let (status, body) = response_json(delete_response(agent_core::agent::CollabDeleteOutcome {
            deleted: 0,
            alias_failed: false,
        }))
        .await;
        assert_eq!(status, 404);
        assert_eq!(
            body,
            serde_json::json!({"error": "消息不存在或不属于当前账号"}),
            "确认不存在才是 404 终态"
        );
    }

    #[tokio::test]
    async fn delete_response_retryable_when_nothing_deleted_and_alias_failed() {
        let (status, body) = response_json(delete_response(agent_core::agent::CollabDeleteOutcome {
            deleted: 0,
            alias_failed: true,
        }))
        .await;
        assert_eq!(status, 502, "无法确认别名侧时不得降级成 404 终态");
        assert_eq!(
            body,
            serde_json::json!({
                "error": "主收件箱无此消息，别名副本删除未成功，请重试",
                "code": "retry",
                "retryable": true,
                "retry_limit": 2,
                "retry_after_ms": 1000,
            }),
            "与 agent 层对同一状态返回的 Err 走同一 helper，形状必须一致"
        );
    }



    /// 单元三回归锁（2026-12-14，十四条裁定第 6 条：统一；第九轮 P3-2）：
    /// 上游错误原文不得塞进 502 响应体，必须全部换成统一 helper，否则内部
    /// 地址、上游原始文案、DB 错误文本会直接回给调用方。三项检查：
    /// 1) 裸错误回显：生产部分（第一个 `#[cfg(test)]` 之前）里「JSON 字段名
    ///    后直接跟标识符」的全部 (字段名, 标识符) 对，逐对登记后整体比对。
    ///    登记清单见下方 `EXPECTED_ECHO_PAIRS` 的注释——每一处写明为什么可以
    ///    留。计数函数只辨「字段名后是不是标识符」，不辨标识符里包裹了什么
    ///    （`e.to_string()` 数到 `e`、`format!(..)` 数到 `format`），所以
    ///    逐对登记是判定手段，不是装饰。
    /// 2) 统一 helper 的调用点：生产部分里两个变体的全部调用，逐条登记为
    ///    (是否 no_retry, 实参原文)。现状：幂等变体 `&e` 4 处（inbox /
    ///    peers / profile / delete 的 Err 臂）+ `DELETE_RETRY_MSG` 1 处
    ///    （delete_response 第四分支固定文案）；no_retry 变体 `&e` 4 处
    ///    （send 点对点 / send 群发列表 / approval 定位 / approval 回写）。
    /// 3) 按入口钉住本轮修复：send 与 approval 两个区段内幂等变体对 `&e`
    ///    的调用必须为 0，no_retry 变体各 2 处。区段用函数签名锚点动态切分，
    ///    不写死行号。
    #[test]
    fn collab_502_upstream_errors_are_sanitized() {
        let src = production_part(include_str!("collab.rs")).to_string();
        // (字段名, 标识符) 逐对登记清单（字符串字面量本就不计；`text` 回显
        // 只有经 sanitize_upstream_error 解构绑定才免计，见
        // json_field_identifier_pairs 与 source_counter_tracks_text_provenance）。
        // 每一处的理由：
        // - ("detail", "s") ×1：send 点对点成功响应的 detail 字段，透传
        //   collab_send_raw 的成功返回（不是错误）；属既有观察项，本轮不改。
        // - ("error", "e") ×1：handle_memory_feedback 的 502 Err 臂，按规格
        //   保留（记忆反馈失败回显是既定行为，非本轮收口范围）。
        // - ("error", "format") ×3：全部是本地输入校验文案，不是上游错误回显——
        //   handle_memory_feedback 的 kind 校验、namespace 不可写（本地
        //   NsError::Display）、handle_collab_send 的 unsupported 信封类型。
        // - ("error", "msg") ×1：send 的 403 本地可达性策略文案。
        // - ("reason", "body") ×1：审批回写信封的 reason 字段（调用方提交的
        //   审批理由，协议字段回显，非错误）。
        // - ("reason", "p") ×1：inbox 注入 admin 待审批项的 payload reason
        //   （本地 ApprovalManager 的 description，非错误）。
        // 计数器收紧后的核对（r11_collab/round2c，2026-12-14）：清单与收紧前
        // 完全一致，无新增对——生产源码里没有引用形态、冒号前空白、`err` 字段
        // 这三类裸回显。核对方式是 Python 复刻计数器算法对生产源码跑，不是
        // 跑 Rust 计数器本身；结论对，但不等于实跑验证。收紧只提升
        // 「未来新增时能否数到」，不改现状。清单若变多，多出的每处都要逐个
        // 查清是不是上游错误回显。
        const EXPECTED_ECHO_PAIRS: &[(&str, &str)] = &[
            ("detail", "s"),
            ("error", "e"),
            ("error", "format"),
            ("error", "format"),
            ("error", "format"),
            ("error", "msg"),
            ("reason", "body"),
            ("reason", "p"),
        ];
        let pairs: Vec<(&'static str, String)> = json_field_identifier_pairs(&src);
        let got: Vec<(&str, &str)> = pairs.iter().map(|(f, i)| (*f, i.as_str())).collect();
        assert_eq!(
            got,
            EXPECTED_ECHO_PAIRS.to_vec(),
            "裸回显 (字段, 标识符) 对与登记清单不一致，多出的每处都要逐个查清并登记理由"
        );
        // helper 调用点逐条登记。
        let calls = upstream_helper_calls(&src);
        let mut expected_calls: Vec<(bool, String)> = Vec::new();
        for _ in 0..4 {
            expected_calls.push((false, "&e".to_string()));
        }
        expected_calls.push((false, "DELETE_RETRY_MSG".to_string()));
        for _ in 0..4 {
            expected_calls.push((true, "&e".to_string()));
        }
        expected_calls.sort();
        assert_eq!(
            calls, expected_calls,
            "helper 调用点与登记清单不一致（幂等 4×&e + DELETE_RETRY_MSG；no_retry 4×&e）"
        );
        // 按入口钉住：send / approval 区段内幂等变体对 &e 必须 0 处，no_retry 各 2 处。
        let send = fn_region(
            &src,
            concat!("pub(crate) async fn handle_collab_", "send("),
            concat!("pub(crate) fn peers_ns", "_of("),
        );
        let approval = fn_region(
            &src,
            concat!("pub(crate) async fn handle_collab_", "approval("),
            concat!("pub(crate) async fn handle_collab_", "peers("),
        );
        for (region, label) in [(&send, "handle_collab_send"), (&approval, "handle_collab_approval")] {
            let rc = upstream_helper_calls(region);
            assert_eq!(
                rc.iter().filter(|(nr, arg)| !*nr && arg == "&e").count(),
                0,
                "{} 区段内不得残留幂等变体对 &e 的调用（非幂等入口必须 no_retry）",
                label
            );
            assert_eq!(
                rc.iter().filter(|(nr, arg)| *nr && arg == "&e").count(),
                2,
                "{} 区段内 no_retry 变体对 &e 的调用必须是 2 处",
                label
            );
        }
    }

    /// 读取 handler 返回体：断言完整状态码与响应体时复用（纯读，无副作用）。
    async fn response_json(resp: axum::response::Response) -> (u16, serde_json::Value) {
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("read response body");
        let body = serde_json::from_slice(&bytes).expect("response body must be JSON");
        (status, body)
    }

    /// P2-3：502 归一化响应体的重试契约。`retryable` 必须显式给出；
    /// 只有瞬态类别（retry / 超时 / 不可用）附 `retry_limit`（首次失败后
    /// 最多再试 2 次）与 `retry_after_ms`；非瞬态类别不得带这两个字段，
    /// 否则客户端会把确定性失败打成重试循环。
    #[tokio::test]
    async fn collab_502_body_carries_retry_contract() {
        for (raw, code, retryable) in [
            ("主收件箱无此消息，别名副本删除未成功，请重试", "retry", true),
            ("HTTP 504 Gateway Timeout", "upstream_timeout", true),
            (
                "MCP transport error: error sending request for url (http://127.0.0.1:19999/mcp)",
                "upstream_unavailable",
                true,
            ),
            (
                "MCP error: {\"code\":-32000,\"message\":\"not authorized\"}",
                "upstream_rejected",
                false,
            ),
            (
                "parse result: expected value at line 1 column 1",
                "upstream_failed",
                false,
            ),
        ] {
            let resp = upstream_error_response(raw);
            let (status, body) = response_json(resp).await;
            assert_eq!(status, 502, "raw={:?}", raw);
            assert_eq!(body["code"].as_str(), Some(code), "raw={:?} body={}", raw, body);
            assert_eq!(
                body["retryable"].as_bool(),
                Some(retryable),
                "retryable 字段缺失或取值错误: raw={:?} body={}",
                raw,
                body
            );
            if retryable {
                assert_eq!(body["retry_limit"].as_u64(), Some(2), "raw={:?} body={}", raw, body);
                assert_eq!(
                    body["retry_after_ms"].as_u64(),
                    Some(1000),
                    "raw={:?} body={}",
                    raw,
                    body
                );
            } else {
                assert!(
                    body.get("retry_limit").is_none() && body.get("retry_after_ms").is_none(),
                    "非瞬态类别不得带重试参数: raw={:?} body={}",
                    raw,
                    body
                );
            }
        }
    }

    /// 本轮新增：非幂等入口的 no_retry 变体永不宣告重试。五个类别样本各跑
    /// 一次，断言 502、`retryable` 为 false、不带 `retry_limit`/`retry_after_ms`、
    /// 类别码与文案不变；再断言它与幂等变体的响应体逐字段相等（只有 retryable
    /// 及两个重试参数这「那三个字段的差别」）。retry 类别样本用生产常量
    /// `agent_core::agent::DELETE_RETRY_MSG`，与 agent 层删侧失败同源。
    #[tokio::test]
    async fn collab_502_no_retry_variant_never_advertises_retry() {
        for raw in [
            agent_core::agent::DELETE_RETRY_MSG,
            "HTTP 504 Gateway Timeout",
            "MCP transport error: error sending request for url (http://127.0.0.1:19999/mcp)",
            "MCP error: {\"code\":-32000,\"message\":\"not authorized\"}",
            "parse result: expected value at line 1 column 1",
        ] {
            let (status, body) = response_json(upstream_error_response_no_retry(raw)).await;
            assert_eq!(status, 502, "raw={:?}", raw);
            assert_eq!(
                body["retryable"].as_bool(),
                Some(false),
                "no_retry 变体必须显式回 retryable:false: raw={:?} body={}",
                raw,
                body
            );
            assert!(
                body.get("retry_limit").is_none() && body.get("retry_after_ms").is_none(),
                "no_retry 变体不得带重试参数: raw={:?} body={}",
                raw,
                body
            );
            // 类别码与文案不变：与幂等变体同 raw 的 error/code 一致
            let (_istatus, ibody) = response_json(upstream_error_response(raw)).await;
            assert_eq!(body["code"], ibody["code"], "类别码不得因变体改变: raw={:?}", raw);
            assert_eq!(body["error"], ibody["error"], "文案不得因变体改变: raw={:?}", raw);
            // 两变体的体逐字段比对：幂等变体若宣告重试，差异恰是
            // retryable/retry_limit/retry_after_ms 三个字段；若它本就不宣告，
            // 两体必须完全相等。
            let mut diff: Vec<&str> = Vec::new();
            for key in ["error", "code", "retryable", "retry_limit", "retry_after_ms"] {
                if body.get(key) != ibody.get(key) {
                    diff.push(key);
                }
            }
            let ibody_retryable = ibody["retryable"].as_bool().unwrap_or(false);
            if ibody_retryable {
                assert_eq!(
                    diff,
                    vec!["retryable", "retry_limit", "retry_after_ms"],
                    "幂等变体宣告重试时，no_retry 体只应差这三个字段: raw={:?} ibody={}",
                    raw,
                    ibody
                );
            } else {
                assert!(
                    diff.is_empty(),
                    "幂等变体也未宣告重试时两体应完全相等: raw={:?} diff={:?} ibody={}",
                    raw,
                    diff,
                    ibody
                );
            }
        }
    }

    /// P2-1：群发 fan-out 的失败明细必须走统一归一。200 响应体里的
    /// `failed` 项只能含 `to`（目标）与归一化后的 `code`/`error`；原始
    /// 错误（内部地址 / 上游原文 / DB 文本）只进 target=collab 的 warn，
    /// 字段用 Debug（`err = ?e`）防换行伪造。
    #[test]
    fn collab_fanout_failure_detail_is_sanitized() {
        const SOURCE: &str = include_str!("collab.rs");
        // concat! 拼接锚点：避免与既有源锚定用例的字面量重复（否则其
        // 「恰好 2 处」断言会被本用例的锚点常量顶成 3 而误红）
        const START_ANCHOR: &str = concat!("pub(crate) async fn handle_collab_", "send(");
        const END_ANCHOR: &str = concat!("pub(crate) fn peers_ns", "_of(");
        assert_eq!(SOURCE.matches(START_ANCHOR).count(), 2);
        assert_eq!(SOURCE.matches(END_ANCHOR).count(), 2);
        // 归一 CRLF → LF，后续断言不依赖行尾风格
        let body: String = SOURCE
            .split(START_ANCHOR)
            .nth(1)
            .and_then(|s| s.split(END_ANCHOR).next())
            .expect("handle_collab_send body")
            .replace("\r\n", "\n");
        assert!(!body.is_empty());
        // 失败明细走归一化
        assert!(
            body.contains("sanitize_upstream_error(&e)"),
            "fan-out failure detail must be sanitized before it enters the 200 body:\n{}",
            body
        );
        assert!(
            body.contains("\"error\": text") && body.contains("\"code\": code"),
            "failed item must be {{to, code, error}} with sanitized text:\n{}",
            body
        );
        // 原始错误不得进响应体：用裸回显计数器（替代逐字匹配，紧凑写法与
        // 「error 后再带别的字段」同样能数到）。fan-out 区段里的 `"error": text`
        // 若来源不是 sanitize_upstream_error 的解构绑定，也会被计数器报出；
        // 这里再显式断言区段内没有任何 error 字段直接跟变量 e。
        let echo_in_send = json_field_identifier_pairs(&body);
        assert!(
            !echo_in_send.iter().any(|(f, i)| *f == "error" && i == "e"),
            "handle_collab_send 区段内不得直接回显 error 原文（e）: {:?}",
            echo_in_send
        );
        // 区段内的 text 回显必须来源已验证（解构绑定之后）：任何来源不明的
        // text 回显都不得出现在这里。
        assert!(
            !echo_in_send.iter().any(|(f, i)| *f == "error" && i == "text"),
            "handle_collab_send 区段内不得出现来源不明的 text 回显: {:?}",
            echo_in_send
        );
        // 原文只进日志，且用 Debug 防换行伪造
        assert!(
            body.contains("target: \"collab\", err = ?e"),
            "raw error must be logged once with Debug rendering:\n{}",
            body
        );
    }

    /// 单元三：映射表驱动。输入全部由真实错误值按 mcp_client.rs 的 format
    /// 模板格式化而来（不手写样例），覆盖每个模板分支；断言类别码。
    #[tokio::test]
    async fn collab_sanitize_maps_real_mcp_error_values() {
        let mut cases: Vec<(String, &str)> = Vec::new();

        // mcp_client.rs:210 —— 非 2xx：format!("HTTP {}", resp.status())
        for (status, want) in [
            (401u16, "upstream_rejected"),
            (403u16, "upstream_rejected"),
            (408u16, "upstream_timeout"),
            (503u16, "upstream_unavailable"),
            (504u16, "upstream_timeout"),
        ] {
            let code = reqwest::StatusCode::from_u16(status).expect("status");
            cases.push((format!("HTTP {}", code), want));
        }

        // mcp_client.rs:243 / 611 —— JSON-RPC error：format!("MCP error: {}", err)
        for (msg, want) in [
            (
                "Namespace agent/x not authorized",
                "upstream_rejected",
            ),
            (
                "Authentication failed. Send X-Agent-Id and X-Agent-Key headers.",
                "upstream_rejected",
            ),
            ("admin required", "upstream_rejected"),
        ] {
            let err = serde_json::json!({"code": -32000, "message": msg});
            cases.push((format!("MCP error: {}", err), want));
        }

        // mcp_client.rs:259 —— 传输错误：format!("MCP transport error: {}", e)
        // 真实连接失败：先占住端口再释放，对端必然拒连
        let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let closed_addr = closed.local_addr().expect("addr");
        drop(closed);
        let e = reqwest::Client::new()
            .get(format!("http://{}/mcp", closed_addr))
            .send()
            .await
            .expect_err("closed port must fail");
        cases.push((
            format!("MCP transport error: {}", e),
            "upstream_unavailable",
        ));

        // 真实超时：对端收下连接但不回包
        let hang = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let hang_addr = hang.local_addr().expect("addr");
        let srv = std::thread::spawn(move || {
            if let Ok((mut s, _)) = hang.accept() {
                use std::io::Read as _;
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                std::thread::sleep(std::time::Duration::from_secs(2));
            }
        });
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(300))
            .build()
            .expect("client");
        let e = client
            .get(format!("http://{}/mcp", hang_addr))
            .send()
            .await
            .expect_err("hanging peer must time out");
        let _ = srv.join();
        cases.push((
            format!("MCP transport error: {}", e),
            // 申报：reqwest 的 Display 不含源链，超时与拒连在本模板下不可
            // 区分，两者均落 upstream_unavailable；显式超时由 HTTP 408/504 承载
            "upstream_unavailable",
        ));

        // mcp_client.rs:302 / 645 —— 解析失败：format!("parse result: {}", e)
        let e = serde_json::from_str::<serde_json::Value>("{").expect_err("bad json");
        cases.push((format!("parse result: {}", e), "upstream_failed"));

        // mcp_client.rs:45 —— format!("JSON 解析失败: {}", e)
        let e = serde_json::from_str::<serde_json::Value>("not json")
            .expect_err("bad json");
        cases.push((format!("JSON 解析失败: {}", e), "upstream_failed"));

        // 规格第 1 条：本地固定文案原样透传
        cases.push((
            "主收件箱无此消息，别名副本删除未成功，请重试".to_string(),
            "retry",
        ));

        for (raw, want) in &cases {
            let (code, _text) = sanitize_upstream_error(raw);
            assert_eq!(code, *want, "raw={:?}", raw);
        }
    }

    /// 单元三：不回显性质。原始错误里含内部地址、路径、类密钥串，输出的
    /// 类别码与文案都不得含这些片段。
    #[test]
    fn collab_sanitize_never_echoes_raw() {
        let secrets = [
            "10.0.0.7",
            "192.168.1.55",
            "C:\\services",
            "memoria.db",
            "svc-abcdefghijklmnop1234567890",
            "9003",
            "8778",
        ];
        for raw in [
            "a2a_recv 失败: MCP transport error: error sending request for url "
                .to_string()
                + "(http://10.0.0.7:9003/mcp)",
            "parse result: expected value at line 1 column 1 in "
                .to_string()
                + "C:\\services\\memoria\\data\\memoria.db",
            "a2a_send 业务失败（to=office-agent）: svc-abcdefghijklmnop1234567890".to_string(),
            "连接 http://192.168.1.55:8778/embed 失败: connection refused".to_string(),
            "timeout contacting http://127.0.0.1:9003/mcp after 30s".to_string(),
        ] {
            let (code, text) = sanitize_upstream_error(&raw);
            for secret in secrets {
                assert!(
                    !code.contains(secret),
                    "category code leaked {:?}: raw={:?}",
                    secret,
                    raw
                );
                assert!(
                    !text.contains(secret),
                    "sanitized text leaked {:?}: raw={:?}",
                    secret,
                    raw
                );
            }
        }
    }

    /// 单元三：透传测试。本地固定重试文案原样返回，类别码 retry。
    #[test]
    fn collab_sanitize_passes_through_retry_message() {
        const MSG: &str = "主收件箱无此消息，别名副本删除未成功，请重试";
        let (code, text) = sanitize_upstream_error(MSG);
        assert_eq!(code, "retry");
        assert_eq!(text, MSG);
    }

    /// 本轮新增（组合用例）：agent 侧删除重试错误 → retry 类别的完整映射链。
    /// 三步：
    /// 1) 用不引用常量的独立字面量钉住文案——常量若被改动，这里与
    ///    delete_response_retryable_*（同样持独立字面量）都会红；
    /// 2) 断言常量与该字面量相等、sanitize_upstream_error(字面量) 得
    ///    ("retry", 字面量)——文案与类别码的绑定不依赖常量；
    /// 3) 用 include_str! 读 agent.rs 生产源码，断言 `return Err(DELETE_RETRY_MSG
    ///    .to_string());` 恰 1 处、旧的裸字面量 return 0 处——agent 层的删侧
    ///    失败确实经常量回传，不会再出现「同一文案两处独立维护」。
    ///    能力边界：这两条是逐字串匹配，只锁「用常量构造 return」这一种写法。
    ///    换成措辞不同的裸字面量、或把它包进别的表达式，本断言不覆盖；反过来
    ///    rustfmt 把 `return Err(DELETE_RETRY_MSG.to_string());` 拆行会误红。
    ///    属 fail-closed（误红不误绿），但不要理解成「所有裸字面量写法都被锁死」。
    ///    文案本身的值由上面的常量等值断言锁定，两者互补。
    /// 与既有独立字面量用例（delete_response_retryable_when_nothing_deleted_and_
    /// alias_failed 等）互不替换：那些锁的是 handler 侧映射，本条锁的是
    /// agent→handler 的常量链。
    #[test]
    fn collab_agent_delete_retry_error_maps_to_retry_category() {
        const INDEPENDENT_MSG: &str = "主收件箱无此消息，别名副本删除未成功，请重试";
        assert_eq!(
            agent_core::agent::DELETE_RETRY_MSG,
            INDEPENDENT_MSG,
            "agent 侧常量与独立字面量不一致：文案被改动而守护未同步"
        );
        let (code, text) = sanitize_upstream_error(INDEPENDENT_MSG);
        assert_eq!(code, "retry", "固定文案必须归 retry 类别");
        assert_eq!(text, INDEPENDENT_MSG, "retry 类别必须原样透传文案");
        let agent_src = include_str!("../agent.rs");
        assert_eq!(
            agent_src.matches("return Err(DELETE_RETRY_MSG.to_string());").count(),
            1,
            "agent.rs 删侧失败必须经 DELETE_RETRY_MSG 常量返回，且恰好 1 处"
        );
        assert_eq!(
            agent_src
                .matches("return Err(\"主收件箱无此消息，别名副本删除未成功，请重试\".to_string());")
                .count(),
            0,
            "agent.rs 不得残留旧的裸字面量 return（否则文案两处独立维护）"
        );
    }
}