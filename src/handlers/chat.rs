//! 对话 handler（从 src/main.rs 拆出，P6 重构）。
//!
//! 承载：chat / chat_stream / sessions / session load-delete / v1 chat。
//! 纯搬移 + `pub(crate)` 可见性，零行为变更。

use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Extension, State};
use axum::response::sse::{Event as SseEvent, Sse};
use axum::response::IntoResponse;
use axum::Json;
use tokio_stream::wrappers::UnboundedReceiverStream;

use crate::auth::AuthContext;
use crate::handlers::identity::caller_ns_covers;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub(crate) struct ChatRequest {
    message: String,
    #[serde(default = "default_sid")]
    session_id: String,
}
pub(crate) fn default_sid() -> String {
    "default".to_string()
}
#[derive(Debug, Serialize)]
pub(crate) struct ChatResponse {
    reply: String,
    session_id: String,
}
#[derive(Debug, Deserialize)]
pub(crate) struct SetupRequest {
    pub(crate) agent_id: String,
    pub(crate) api_key: String,
    #[serde(default)]
    pub(crate) server: String,
}
#[derive(Debug, Serialize)]
pub(crate) struct SetupResponse {
    pub(crate) ok: bool,
    pub(crate) error: Option<String>,
}

/// D0-NS P0-2（E14）：入口 A session_id 白名单——与会话历史实测格式一致
/// （字母数字 / `-` / `_` / `/`，≤128，非空），杜绝借构造 session_id 影响服务端行为。
/// OCR security·medium：`jan/<agent>/…` 形态的 session_id 只允许绑定自己的
/// 身份段（防同 sid 跨用户改绑的第二道防线；bind 处还有 user_id 比对兜底）。
fn ensure_session_ownership(sid: &str, agent_id: &str) -> Result<(), &'static str> {
    let mut it = sid.split('/');
    if it.next() == Some("jan") {
        if let Some(owner) = it.next() {
            if !owner.is_empty() && owner != agent_id {
                return Err("session_id 归属其他身份，拒绝绑定");
            }
        }
    }
    Ok(())
}

fn validate_session_id(sid: &str) -> Result<(), &'static str> {
    // 弱标记封口：`gateway/` 为网关审批单保留的会话号前缀（恢复执行判据之一），
    // 聊天入口自选会话号不得占用，否则可伪造网关审批单形态。
    if sid.starts_with("gateway/") {
        return Err("reserved-session-prefix");
    }
    if sid.is_empty() {
        return Err("session_id 不能为空");
    }
    if sid.len() > 128 {
        return Err("session_id 过长（>128）");
    }
    if !sid.chars().all(|c| c.is_alphanumeric() || c == '/' || c == '-' || c == '_') {
        return Err("session_id 含非法字符");
    }
    Ok(())
}

/// session_id 校验失败响应：保留前缀拒绝返回 400 + `reserved-session-prefix`；
/// 其余错误维持原有 Json({error}) 形态（兼容既有前端）。
fn session_id_error_response(err: &'static str) -> axum::response::Response {
    if err == "reserved-session-prefix" {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            axum::response::Json(serde_json::json!({
                "error": "reserved-session-prefix",
                "message": "session_id 不能以 gateway/ 开头（系统保留前缀）"
            })),
        )
            .into_response();
    }
    axum::response::Json(serde_json::json!({ "error": err })).into_response()
}

pub(crate) async fn handle_chat(
    State(st): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
    Json(req): Json<ChatRequest>,
) -> axum::response::Response {
    // D0-NS P0-2：入口 A session_id 白名单
    if let Err(e) = validate_session_id(&req.session_id) {
        return session_id_error_response(e);
    }
    if let Err(e) = ensure_session_ownership(&req.session_id, &ctx.agent_id) {
        return axum::response::Json(serde_json::json!({ "error": e })).into_response();
    }
    // A2: 白龙马 TICK 心跳 —— 用户消息到达，抢占在途空闲 tick
    if let Some(ref c) = *st.consciousness.lock().await {
        c.interrupt();
    }
    // 解串行：克隆 Arc 后立即释放全局锁，chat() 在锁外并发执行
    let agent = {
        let g = st.agent.lock().await;
        g.as_ref().map(|a| a.clone())
    };
    if let Some(agent) = agent {
        // D0-NS：绑定认证调用方（chat 内 caller_ns 据此解析个人 NS）
        agent.bind_session_caller(
            &req.session_id,
            agent_core::namespace::NsCaller {
                user_id: ctx.agent_id.clone(),
                allowed_ns: ctx.allowed_ns.clone(),
                from_usertag: ctx.from_usertag,
            },
        );
        let start = std::time::Instant::now();
        let reply = agent
            .chat(
                &req.message,
                &ctx.agent_id,
                &req.session_id,
                &ctx.allowed_ns,
                None,
            )
            .await;
        st.metrics
            .record_latency(start.elapsed().as_secs_f64() * 1000.0);
        Json(ChatResponse {
            reply,
            session_id: req.session_id,
        })
        .into_response()
    } else {
        Json(ChatResponse {
            reply: "请先在设置页面配置 API 密钥。".to_string(),
            session_id: req.session_id,
        })
        .into_response()
    }
}

/// SSE 流式聊天（包装 chat() 结果，分块推送）
pub(crate) async fn handle_chat_stream(
    State(st): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
    axum::extract::Query(params): axum::extract::Query<ChatRequest>,
) -> axum::response::Response {
    // D0-NS P0-2：入口 A session_id 白名单
    if let Err(e) = validate_session_id(&params.session_id) {
        return session_id_error_response(e);
    }
    if let Err(e) = ensure_session_ownership(&params.session_id, &ctx.agent_id) {
        return axum::response::Json(serde_json::json!({ "error": e })).into_response();
    }
    let (tx, rx): (
        tokio::sync::mpsc::UnboundedSender<Result<SseEvent, Infallible>>,
        tokio::sync::mpsc::UnboundedReceiver<Result<SseEvent, Infallible>>,
    ) = tokio::sync::mpsc::unbounded_channel();

    // A2: 白龙马 TICK 心跳 —— 用户消息到达，抢占在途空闲 tick
    if let Some(ref c) = *st.consciousness.lock().await {
        c.interrupt();
    }
    let agent_guard = st.agent.lock().await;
    let has_agent = agent_guard.is_some();
    drop(agent_guard);

    if has_agent {
        let st_clone = st.clone();
        let msg = params.message.clone();
        let sid = params.session_id.clone();
        let agent_id = ctx.agent_id.clone();
        let allowed_ns = ctx.allowed_ns.clone();
        let from_usertag = ctx.from_usertag;
        tokio::spawn(async move {
            // 解串行：克隆 Arc 后释放锁，chat() 并发执行
            let agent = {
                let g = st_clone.agent.lock().await;
                g.as_ref().map(|a| a.clone())
            };
            if let Some(agent) = agent {
                // D0-NS：绑定认证调用方（spawn 后 ctx 不可达，用捕获值）
                agent.bind_session_caller(
                    &sid,
                    agent_core::namespace::NsCaller {
                        user_id: agent_id.clone(),
                        allowed_ns: allowed_ns.clone(),
                        from_usertag,
                    },
                );
                let start = std::time::Instant::now();
                let reply = agent.chat(&msg, &agent_id, &sid, &allowed_ns, None).await;
                st_clone
                    .metrics
                    .record_latency(start.elapsed().as_secs_f64() * 1000.0);
                let chars: Vec<char> = reply.chars().collect();
                let mut i = 0;
                while i < chars.len() {
                    let end = (i + 3).min(chars.len());
                    let chunk: String = chars[i..end].iter().collect();
                    let _ = tx.send(Ok(SseEvent::default().data(chunk).event("text")));
                    i = end;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
            let _ = tx.send(Ok(SseEvent::default().data("").event("done")));
        });
    } else {
        let _ = tx.send(Ok(SseEvent::default()
            .data("请先在设置页面配置 API 密钥。")
            .event("text")));
        let _ = tx.send(Ok(SseEvent::default().data("").event("done")));
    }

    Sse::new(UnboundedReceiverStream::new(rx)).into_response()
}

/// 获取会话列表
pub(crate) async fn handle_sessions(
    State(_st): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
) -> Json<serde_json::Value> {
    let allowed_ns = ctx.allowed_ns.clone();
    let db_path = std::env::current_dir()
        .unwrap_or_default()
        .join("harness.db")
        .to_string_lossy()
        .to_string();

    let sessions = tokio::task::spawn_blocking(move || {
        let mut result = Vec::new();
        if let Ok(conn) = rusqlite::Connection::open(&db_path) {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT session_id, namespace, role, content, created_at FROM chat_history WHERE id IN (
                    SELECT MIN(id) FROM chat_history GROUP BY session_id
                ) AND role = 'user' ORDER BY id DESC LIMIT 50",
            ) {
                if let Ok(rows) = stmt.query_map([], |row| {
                    let sid: String = row.get(0)?;
                    let ns: String = row.get(1)?;
                    let content: String = row.get(2)?;
                    let created: String = row.get(3)?;
                    Ok((sid, ns, content, created))
                }) {
                    for row in rows.flatten() {
                        // C2 修复：仅返回调用方命名空间覆盖的会话，防跨 agent 泄露
                        if !caller_ns_covers(&allowed_ns, &row.1) {
                            continue;
                        }
                        let summary = row.2.chars().take(40).collect::<String>();
                        result.push(serde_json::json!({
                            "session_id": row.0,
                            "summary": summary,
                            "created_at": row.3,
                        }));
                    }
                }
            }
        }
        result
    })
    .await
    .unwrap_or_default();

    Json(serde_json::json!({"sessions": sessions}))
}

/// 读取指定会话的消息列表：打开 `harness.db` 的 chat_history，先按调用方
/// 命名空间校验归属（`caller_ns_covers`），不归属则返回空列表。
pub(crate) async fn handle_session_load(
    State(_st): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Json<serde_json::Value> {
    let allowed_ns = ctx.allowed_ns.clone();
    let db_path = {
        std::env::current_dir()
            .unwrap_or_default()
            .join("harness.db")
            .to_string_lossy()
            .to_string()
    };

    let sid = id.clone();
    let messages = tokio::task::spawn_blocking(move || {
        let mut result = Vec::new();
        if let Ok(conn) = rusqlite::Connection::open(&db_path) {
            // C2 修复：校验会话归属，仅当调用方命名空间覆盖该会话时才返回
            let owned = {
                let mut flag = false;
                if let Ok(mut stmt) = conn.prepare(
                    "SELECT DISTINCT namespace FROM chat_history WHERE session_id=?1",
                ) {
                    if let Ok(rows) = stmt.query_map(rusqlite::params![&sid], |row| {
                        row.get::<_, String>(0)
                    }) {
                        flag = rows.flatten().any(|ns| caller_ns_covers(&allowed_ns, &ns));
                    }
                }
                flag
            };
            if !owned {
                return result;
            }
            if let Ok(mut stmt) = conn.prepare(
                "SELECT role, content, created_at FROM chat_history WHERE session_id=?1 ORDER BY id ASC"
            ) {
                if let Ok(rows) = stmt.query_map(rusqlite::params![&sid], |row| {
                    let role: String = row.get(0)?;
                    let content: String = row.get(1)?;
                    let created: String = row.get(2)?;
                    Ok((role, content, created))
                }) {
                    for row in rows.flatten() {
                        result.push(serde_json::json!({
                            "role": row.0,
                            "content": row.1,
                            "time": row.2,
                        }));
                    }
                }
            }
        }
        result
    }).await.unwrap_or_default();

    Json(serde_json::json!({"messages": messages, "session_id": id}))
}

/// 删除指定会话
pub(crate) async fn handle_session_delete(
    Extension(ctx): Extension<AuthContext>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Json<serde_json::Value> {
    let allowed_ns = ctx.allowed_ns.clone();
    let db_path = std::env::current_dir()
        .unwrap_or_default()
        .join("harness.db")
        .to_string_lossy()
        .to_string();
    let sid = id.clone();

    let deleted = tokio::task::spawn_blocking(move || {
        if let Ok(conn) = rusqlite::Connection::open(&db_path) {
            // C2 修复：校验会话归属，仅当调用方命名空间覆盖该会话时才允许删除
            let owned = {
                let mut flag = false;
                if let Ok(mut stmt) = conn.prepare(
                    "SELECT DISTINCT namespace FROM chat_history WHERE session_id=?1",
                ) {
                    if let Ok(rows) = stmt.query_map(rusqlite::params![&sid], |row| {
                        row.get::<_, String>(0)
                    }) {
                        flag = rows.flatten().any(|ns| caller_ns_covers(&allowed_ns, &ns));
                    }
                }
                flag
            };
            if !owned {
                return 0;
            }
            if let Ok(cnt) = conn.execute(
                "DELETE FROM chat_history WHERE session_id=?1",
                rusqlite::params![&sid],
            ) {
                return cnt;
            }
        }
        0
    })
    .await
    .unwrap_or(0);

    Json(serde_json::json!({"deleted": deleted, "session_id": id}))
}

/// OpenAI 兼容聊天补全请求（JAN / 第三方客户端）
#[derive(Debug, Deserialize)]
pub(crate) struct V1ChatRequest {
    model: Option<String>,
    messages: Vec<V1Message>,
    #[allow(dead_code)]
    stream: Option<bool>,
}

/// OpenAI content 可能是 string，也可能是 [{type,text}, ...] 多段
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum V1Content {
    Text(String),
    Parts(Vec<V1ContentPart>),
}

#[derive(Debug, Deserialize)]
pub(crate) struct V1ContentPart {
    #[serde(default)]
    text: Option<String>,
}

impl V1Content {
    fn as_text(&self) -> String {
        match self {
            V1Content::Text(s) => s.clone(),
            V1Content::Parts(parts) => parts
                .iter()
                .filter_map(|p| p.text.as_ref())
                .cloned()
                .collect::<Vec<_>>()
                .join("\n"),
        }
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct V1Message {
    #[allow(dead_code)]
    role: String,
    content: Option<V1Content>,
}

pub(crate) async fn handle_v1_chat(
    State(st): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
    headers: axum::http::HeaderMap,
    Json(req): Json<V1ChatRequest>,
) -> axum::response::Response {
    // A2: 白龙马 TICK 心跳 —— 用户消息到达，抢占在途空闲 tick
    if let Some(ref c) = *st.consciousness.lock().await {
        c.interrupt();
    }
    // 2027-01-01：锁内只克隆 Arc 立即放锁，LLM 整轮 chat() 在锁外以免阻塞 /api/admin/audit。
    let agent = { st.agent.lock().await.clone() };
    // PFAiX 强制上下文隔离：每个安装实例 + 每个对话独立 session（提到 if 外，stream 分支共用）。
    // x-user-tag 是壳首次启动生成的随机 install_id；x-conversation-id 是壳内当前对话 id。
    let user_tag = headers
        .get("x-user-tag")
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.chars()
                .filter(|c| c.is_alphanumeric() || *c == '_' || *c == '-')
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "default".to_string());
    let conversation_id = headers
        .get("x-conversation-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.chars()
                .filter(|c| c.is_alphanumeric() || *c == '_' || *c == '-')
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "default".to_string());
    let session_id = format!("jan/{}/{}/{}", ctx.agent_id, user_tag, conversation_id);
    if session_id.len() > 128
        || !session_id
            .chars()
            .all(|c| c.is_alphanumeric() || c == '/' || c == '-' || c == '_')
    {
        return axum::response::Json(serde_json::json!({
            "error": "invalid session_id"
        }))
        .into_response();
    }
    // 折叠 OpenAI messages 提到 if 外（stream 分支需要 user_text/external_history）
    let pairs: Vec<(String, String)> = req
        .messages
        .iter()
        .filter_map(|m| {
            m.content
                .as_ref()
                .map(|c| (m.role.clone(), c.as_text()))
        })
        .collect();
    let folded = agent_core::v1_compat::fold_v1_messages(&pairs);
    let user_text = folded.user_message;
    let external_history = if folded.history.is_empty() {
        None
    } else {
        Some(folded.history)
    };
    let reply = if let Some(agent) = agent {
        // D0-NS：绑定认证调用方（入口 B 服务端构造的 jan 串只作会话键）
        agent.bind_session_caller(
            &session_id,
            agent_core::namespace::NsCaller {
                user_id: ctx.agent_id.clone(),
                allowed_ns: ctx.allowed_ns.clone(),
                from_usertag: ctx.from_usertag,
            },
        );
        // 输入校验：消息长度限制 32KB，消息数限制 100
        if req.messages.len() > 100 {
            return axum::response::Json(serde_json::json!({
                "error": "too many messages"
            }))
            .into_response();
        }
        // P2-6：stream=true 时跳过预生成（reply 由 stream 分支真流式产出，避免重复 LLM 调用）
        if req.stream.unwrap_or(false) {
            String::new()
        } else if user_text.trim().is_empty() {
            "请输入消息".to_string()
        } else {
            if !folded.system_ctx.is_empty() {
                tracing::info!(
                    system_chars = folded.system_ctx.chars().count(),
                    "v1_chat: folded client system into user message"
                );
            }
            agent
                .chat(
                    &user_text,
                    &ctx.agent_id,
                    &session_id,
                    &ctx.allowed_ns,
                    external_history.clone(),
                )
                .await
        }
    } else {
        "Agent 未就绪".to_string()
    };

    // PFAiX SSE 兼容：stream=true 时返回 text/event-stream
    if req.stream.unwrap_or(false) {
        let model = req.model.unwrap_or_else(|| "agent-core".to_string());
        let id = "chatcmpl-agent".to_string();
        let created = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let (tx, rx): (
            tokio::sync::mpsc::UnboundedSender<Result<SseEvent, Infallible>>,
            tokio::sync::mpsc::UnboundedReceiver<Result<SseEvent, Infallible>>,
        ) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            // role 起始事件
            let _ = tx.send(Ok(SseEvent::default().data(
                serde_json::json!({
                    "id": &id,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": &model,
                    "choices": [{"index": 0, "delta": {"role": "assistant"}, "finish_reason": null}]
                })
                .to_string(),
            )));
            // 空消息校验（与非 stream 路径一致，防空消息跑完整 agent 管线）
            if user_text.trim().is_empty() {
                let _ = tx.send(Ok(SseEvent::default().data(
                    serde_json::json!({
                        "id": &id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": &model,
                        "choices": [{"index": 0, "delta": {"content": "请输入消息"}, "finish_reason": null}]
                    })
                    .to_string(),
                )));
                let _ = tx.send(Ok(SseEvent::default().data(
                    serde_json::json!({
                        "id": &id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": &model,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
                    })
                    .to_string(),
                )));
                let _ = tx.send(Ok(SseEvent::default().data("[DONE]")));
                return;
            }
            // P2-6 真流式：快速通道命中 → provider 流式逐 chunk（首 token 秒出）；
            // 未命中/失败 → agent.chat_stream 内部降级伪流式（完整生成后分块推）。
            let agent = {
                let g = st.agent.lock().await;
                g.as_ref().map(|a| a.clone())
            };
            if let Some(agent) = agent {
                // llm 事件 → chat.completion.chunk 格式的转发层
                let (tx_llm, mut rx_llm): (
                    tokio::sync::mpsc::UnboundedSender<agent_core::llm::SseEvent>,
                    tokio::sync::mpsc::UnboundedReceiver<agent_core::llm::SseEvent>,
                ) = tokio::sync::mpsc::unbounded_channel();
                let tx_fwd = tx.clone();
                let fwd_id = id.clone(); // id/model 已被外层 async move 捕获，转发 task 用 clone
                let fwd_model = model.clone();
                // 转发 task：llm 事件 → chat.completion.chunk。ErrorEvt 不立即转发
                // （延迟到主流程决定：补推全文时混推 error 会语义混乱）；统计已推 TextEvt 数。
                let fwd = tokio::spawn(async move {
                    let mut errored = false;
                    let mut pushed: usize = 0;
                    let mut err_msg: Option<String> = None;
                    while let Some(ev) = rx_llm.recv().await {
                        let out: Option<String> = match ev {
                            agent_core::llm::SseEvent::TextEvt { content } => {
                                pushed += 1;
                                Some(
                                    serde_json::json!({
                                        "id": &fwd_id,
                                        "object": "chat.completion.chunk",
                                        "created": created,
                                        "model": &fwd_model,
                                        "choices": [{"index": 0, "delta": {"content": content}, "finish_reason": null}]
                                    })
                                    .to_string(),
                                )
                            }
                            agent_core::llm::SseEvent::ThinkingEvt { content } => Some(
                                serde_json::json!({
                                    "id": &fwd_id,
                                    "object": "chat.completion.chunk",
                                    "created": created,
                                    "model": &fwd_model,
                                    "choices": [{"index": 0, "delta": {"reasoning_content": content}, "finish_reason": null}]
                                })
                                .to_string(),
                            ),
                            agent_core::llm::SseEvent::ErrorEvt { message } => {
                                errored = true;
                                err_msg = Some(message);
                                None // 延迟转发，避免与补推全文混推
                            }
                            agent_core::llm::SseEvent::DoneEvt | _ => None,
                        };
                        if let Some(data) = out {
                            let _ = tx_fwd.send(Ok(SseEvent::default().data(data)));
                        }
                    }
                    (errored, Some(pushed), err_msg)
                });
                let full = agent
                    .chat_stream(&user_text, &ctx.agent_id, &session_id, &ctx.allowed_ns, external_history.clone(), &tx_llm)
                    .await;
                // 关闭 tx_llm 并等待转发 task flush 完（防 finish 截断最后内容）
                drop(tx_llm);
                let (stream_errored, pushed, _err_msg) = match fwd.await {
                    Ok(r) => r,
                    Err(je) => {
                        // 转发 task panic/abort：pushed 未知（None）→ 保守视为已推（不补推防重复）
                        tracing::warn!(err = %je, "SSE 转发 task 异常结束");
                        (true, None, Some("SSE 转发任务异常".to_string()))
                    }
                };
                // pushed: Option<usize>（None=未知）；已推与否 = pushed.map_or(true, |p| p>0)
                let pushed_any = pushed.map_or(true, |p| p > 0);
                if stream_errored && pushed_any {
                    // 中途失败（已推部分内容）：error 事件（可区分失败/成功；中性措辞覆盖
                    // 认证/限流/连接/内部异常等所有来源）+ 内容提示不完整 + stop
                    let _ = tx.send(Ok(SseEvent::default()
                        .event("error")
                        .data("流式响应异常，本次回复可能不完整")));
                    let _ = tx.send(Ok(SseEvent::default().data(
                        serde_json::json!({
                            "id": &id,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": &model,
                            "choices": [{"index": 0, "delta": {"content": "\n\n⚠️ 流式响应异常，本次回复可能不完整。请重试。"}, "finish_reason": null}]
                        })
                        .to_string(),
                    )));
                    let _ = tx.send(Ok(SseEvent::default().data(
                        serde_json::json!({
                            "id": &id,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": &model,
                            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
                        })
                        .to_string(),
                    )));
                } else if !pushed_any {
                    // 未推任何内容（首包失败/流式未命中/正常 fallback）→ 伪流式补推 llm_loop
                    // 的完整结果（真实降级答案，诚实呈现——即使 full 是错误文本也如实展示）
                    let mut chars = full.chars();
                    loop {
                        let mut chunk = String::new();
                        for _ in 0..3 {
                            match chars.next() {
                                Some(c) => chunk.push(c),
                                None => break,
                            }
                        }
                        if chunk.is_empty() {
                            break;
                        }
                        let data = serde_json::json!({
                            "id": &id,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": &model,
                            "choices": [{"index": 0, "delta": {"content": chunk}, "finish_reason": null}]
                        })
                        .to_string();
                        if tx.send(Ok(SseEvent::default().data(data))).is_err() {
                            break; // 客户端断开立即退出
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    // 首包失败：补推内容后标注降级（error 事件，可区分、不伪装成功）
                    if stream_errored {
                        let _ = tx.send(Ok(SseEvent::default()
                            .event("error")
                            .data("流式响应异常，已切换普通模式返回。")));
                    }
                    let _ = tx.send(Ok(SseEvent::default().data(
                        serde_json::json!({
                            "id": &id,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": &model,
                            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
                        })
                        .to_string(),
                    )));
                } else {
                    // 真流式成功（已推完整内容）→ 仅终态 finish:stop
                    let _ = tx.send(Ok(SseEvent::default().data(
                        serde_json::json!({
                            "id": &id,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": &model,
                            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
                        })
                        .to_string(),
                    )));
                }
            } else {
                let _ = tx.send(Ok(SseEvent::default().data(
                    serde_json::json!({
                        "id": &id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": &model,
                        "choices": [{"index": 0, "delta": {"content": "Agent 未就绪"}, "finish_reason": null}]
                    })
                    .to_string(),
                )));
                // Agent 未就绪分支也发终态 finish_reason（客户端依赖 finish 终结）
                let _ = tx.send(Ok(SseEvent::default().data(
                    serde_json::json!({
                        "id": &id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": &model,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
                    })
                    .to_string(),
                )));
            }
            // [DONE]
            let _ = tx.send(Ok(SseEvent::default().data("[DONE]")));
        });
        return Sse::new(UnboundedReceiverStream::new(rx)).into_response();
    }

    axum::response::Json(serde_json::json!({
        "id": "chatcmpl-agent",
        "object": "chat.completion",
        "created": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs(),
        "model": req.model.unwrap_or_else(|| "agent-core".to_string()),
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": reply,
            },
            "finish_reason": "stop",
        }],
    })).into_response()
}

/// v1.2 P2-⑥（2026-11-07）：Memoria Web 自助凭证——返回调用者自己的 badge，
/// 供 PFAiX 设置页「Memoria 知识库」展示地址与 KEY（粘贴到 memoria 页面凭证栏，
/// 查看个人记忆与知识图谱）。登录态回显其 x-agent-key；安装态（2026-12-14 起）
/// 同样必须携带有效 x-agent-key 才能过 authenticate，这里回显的就是它，或登录后
/// 写入 auth_cache 的 badge（作用域=其个人 NS，与代理路径同权，无越权放大）。
/// 缺省开关下不再自动开户：安装态只带 x-user-tag 的请求在中间件即 401
/// （仅 `XTAG_REQUIRE_KEY=0` 紧急回滚时恢复旧自动开户）。
///
/// 有效调用者密钥由 `resolve_caller_memoria_key` 两级解析：
///   1) `auth_cache` 中已校验身份的 badge（登录成功或 `/api/register` 新注册后写入）；
///   2) 请求头 `x-agent-key`（`authenticate` 已据此成功鉴权）。
/// 原第三级「以 admin 身份代注册并取回 badge」已删，见 `resolve_caller_memoria_key`。
pub(crate) async fn handle_memoria_info(
    State(st): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    // 复用 collab 既有两级解析（auth_cache 里的 badge > 请求头 x-agent-key）。
    // 2026-12-14：原第三级「admin 兜底注册」已删；缺省开关下 auth_cache
    // 也不再混入自动开户回传的 badge，所以此处拿到的只会是调用者已通过
    // authenticate 校验的自身凭证。
    let key = crate::handlers::collab::resolve_caller_memoria_key(&st, &ctx.agent_id, &headers).await;
    let hint = if key.is_empty() {
        "尚未取得凭证——请先在设置页完成身份注册，再回来点「获取 KEY」"
    } else {
        ""
    };
    // NS 命名（v1.2 P2-⑥ 补）：授权首项 = registry canonical（如 agent/xukai），
    // legacy 授权列表可能带部门段，只取首项；admin 为 "*" 时回退主库由前端主库文案兜底。
    let ns = ctx
        .allowed_ns
        .iter()
        .map(|s| s.trim())
        .find(|s| !s.is_empty() && *s != "*")
        .map(|s| s.to_string())
        .unwrap_or_default();
    axum::response::Json(serde_json::json!({
        "agent_id": ctx.agent_id,
        "ns": ns,
        "key": key,
        "hint": hint,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_id_guard_rejects_reserved_gateway_prefix() {
        // gateway/ 为网关审批单保留前缀，聊天入口一律拒绝并返回错误码
        assert_eq!(
            validate_session_id("gateway/x"),
            Err("reserved-session-prefix"),
            "gateway/ 前缀应被拒绝并返回 reserved-session-prefix"
        );
        assert_eq!(
            validate_session_id("gateway/"),
            Err("reserved-session-prefix"),
            "裸 gateway/ 同样属于保留前缀"
        );
        // 非保留值按原有白名单规则：abc 通过
        assert_eq!(validate_session_id("abc"), Ok(()));
        // 空串按原规则（不能为空）拒绝
        assert_eq!(validate_session_id(""), Err("session_id 不能为空"));
    }
}
