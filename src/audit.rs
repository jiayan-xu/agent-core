//! 审计日志模块（P2-2 增强）
//!
//! 统一事件分类（AuthFail / BoundaryDeny / Approval* / McpRetry /
//! CheckpointResume / HarnessHit / ToolInvocation / IdentityChange），
//! 每条事件带 `trace_id`（同一请求链路可串联）+ `session_id`（可选）+ 已脱敏 detail。
//!
//! 落盘：
//! 1. 本地有界环形缓冲（`events`），供只读审计查询 API（`/api/admin/audit`）即时返回；
//! 2. 挂载后的本地耐久库 `audit_events.db`（best-effort）。
//!
//! 2026-12-21 移除向 Memoria `memory_observe` 的远程镜像：该载荷缺 `namespace`
//! 自上线起从未被接受，且没有消费方；Memoria 自身的 audit.db 已记录到达它的调用。
//!
//! 敏感字段（admin_key / api_key / token / password / secret 等）在写入前脱敏。

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};

use serde::Serialize;

/// 统一审计事件类型
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventType {
    /// 鉴权失败（x-agent-key / x-user-tag 不匹配、未注册）
    AuthFail,
    /// 边界/红线拒绝（check_tool 不允许）
    BoundaryDeny,
    /// 审批创建
    ApprovalCreated,
    /// 审批通过
    ApprovalApproved,
    /// 审批拒绝
    ApprovalRejected,
    /// MCP 调用重试 / 传输失败
    McpRetry,
    /// Checkpoint 恢复（崩溃续跑）
    CheckpointResume,
    /// Harness 命中（快速路径）
    HarnessHit,
    /// 工具调用（composer 执行）
    ToolInvocation,
    /// 身份变更（注册 / 调岗）
    IdentityChange,
    /// 分级审批：LLM judge 自动批准（detail 含工具/理由/模型/耗时）
    AutoApproval,
    /// 分级审批：自动批准写操作的撤销已执行
    UndoExecuted,
    /// 分级审批：自动批准写操作的撤销执行失败（记录保持可撤销）
    UndoFailed,
    /// 平台事件（assistant/a2a/外部上报等）：真实事件名直接落 event_type 列，
    /// 使 `/api/admin/audit?event=a2a.task.created` 按名过滤可命中。
    /// 因携带 String，枚举不再 Copy——按值传递或克隆即可。
    Custom(String),
}

impl AuditEventType {
    pub fn as_str(&self) -> &str {
        match self {
            AuditEventType::AuthFail => "auth_fail",
            AuditEventType::BoundaryDeny => "boundary_deny",
            AuditEventType::ApprovalCreated => "approval_created",
            AuditEventType::ApprovalApproved => "approval_approved",
            AuditEventType::ApprovalRejected => "approval_rejected",
            AuditEventType::McpRetry => "mcp_retry",
            AuditEventType::CheckpointResume => "checkpoint_resume",
            AuditEventType::HarnessHit => "harness_hit",
            AuditEventType::ToolInvocation => "tool_invocation",
            AuditEventType::IdentityChange => "identity_change",
            AuditEventType::AutoApproval => "auto_approval",
            AuditEventType::UndoExecuted => "undo_executed",
            AuditEventType::UndoFailed => "undo_failed",
            AuditEventType::Custom(name) => name,
        }
    }

    /// 由 `as_str` 的持久化字符串还原枚举（耐久库读回用）。
    /// 未知名称还原为 `Custom(name)` 而非丢弃——外部上报/新事件名在枚举缺失时
    /// 保持原名，读写往返无损。
    pub fn from_str(s: &str) -> Option<Self> {
        let known = match s {
            "auth_fail" => Some(AuditEventType::AuthFail),
            "boundary_deny" => Some(AuditEventType::BoundaryDeny),
            "approval_created" => Some(AuditEventType::ApprovalCreated),
            "approval_approved" => Some(AuditEventType::ApprovalApproved),
            "approval_rejected" => Some(AuditEventType::ApprovalRejected),
            "mcp_retry" => Some(AuditEventType::McpRetry),
            "checkpoint_resume" => Some(AuditEventType::CheckpointResume),
            "harness_hit" => Some(AuditEventType::HarnessHit),
            "tool_invocation" => Some(AuditEventType::ToolInvocation),
            "identity_change" => Some(AuditEventType::IdentityChange),
            "auto_approval" => Some(AuditEventType::AutoApproval),
            "undo_executed" => Some(AuditEventType::UndoExecuted),
            "undo_failed" => Some(AuditEventType::UndoFailed),
            _ => None,
        };
        known.or_else(|| {
            let name = s.trim();
            (!name.is_empty() && name.len() <= 64)
                .then(|| AuditEventType::Custom(name.to_string()))
        })
    }
}

/// 单条审计事件
#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    /// 发生时间（本地，YYYY-MM-DD HH:MM:SS）
    pub ts: String,
    /// 链路 trace_id（同一次请求内的事件共享，便于还原 LLM→边界→MCP→结果）
    pub trace_id: String,
    /// 触发 agent
    pub agent_id: String,
    /// 会话 id（可选）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// 事件类型
    pub event_type: AuditEventType,
    /// 已脱敏的事件详情
    pub detail: String,
}

/// 进程内自增序号，配合纳秒时间戳生成稳定且唯一的 trace_id
static TRACE_SEQ: AtomicU64 = AtomicU64::new(0);

/// 生成链路 trace_id（纳秒时间戳 + 自增序号，避免引入 uuid 依赖）
pub fn new_trace_id() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TRACE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{:016x}-{:08x}", nanos, seq)
}

/// 审计日志记录器
pub struct AuditLogger {
    /// 本地有界环形缓冲（只读查询 API 用）
    events: Mutex<VecDeque<AuditEvent>>,
    /// A3 (OpenClaw 吸收): 本地耐久审计元数据表（SQLite）。
    /// None 表示未挂载（如单测 / build_agent 之前）；挂载后即使 Memoria 不可用也有耐久副本。
    db: Mutex<Option<Connection>>,
}

const RING_CAPACITY: usize = 2000;

impl AuditLogger {
    /// 创建审计日志记录器（仅本地落盘，不持有远程连接）
    pub fn new() -> Self {
        AuditLogger {
            events: Mutex::new(VecDeque::with_capacity(RING_CAPACITY)),
            db: Mutex::new(None),
        }
    }

    /// A3: 挂载（或创建）本地耐久审计库 `audit_events.db`。
    /// 失败仅告警，不影响内存环形缓冲（best-effort 耐久层）。
    pub fn attach_db(&self, path: &str) {
        match Connection::open(path) {
            Ok(c) => {
                let _ = c.execute_batch(
                    "CREATE TABLE IF NOT EXISTS audit_events (
                        id           INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts           TEXT NOT NULL,
                        trace_id     TEXT NOT NULL,
                        agent_id     TEXT NOT NULL,
                        session_id   TEXT,
                        event_type   TEXT NOT NULL,
                        tool_call_id TEXT,
                        detail       TEXT,
                        meta         TEXT
                    );
                    CREATE INDEX IF NOT EXISTS idx_audit_trace ON audit_events(trace_id);
                    CREATE INDEX IF NOT EXISTS idx_audit_toolcall ON audit_events(tool_call_id);",
                );
                if let Ok(mut g) = self.db.lock() {
                    *g = Some(c);
                }
                tracing::info!("[audit] attached durable store: {}", path);
            }
            Err(e) => {
                tracing::error!("[audit] attach_db failed ({}): {}", path, e);
            }
        }
    }

    /// 本地落盘（脱敏 → 环形缓冲 → 耐久库）：同步、不涉及网络。
    fn persist_local(&self, mut ev: AuditEvent) -> AuditEvent {
        ev.detail = redact(&ev.detail);
        // 1) 本地环形缓冲（有界）
        if let Ok(mut buf) = self.events.lock() {
            if buf.len() >= RING_CAPACITY {
                buf.pop_front();
            }
            buf.push_back(ev.clone());
        }
        // 1.5) A3: 本地耐久库（SQLite，best-effort；失败忽略，不阻塞主流程）
        let tool_call_id = tool_call_hash(&ev);
        if let Ok(g) = self.db.lock() {
            if let Some(c) = g.as_ref() {
                let meta = serde_json::json!({
                    "agent_id": ev.agent_id,
                    "event_type": ev.event_type.as_str(),
                });
                let _ = c.execute(
                    "INSERT INTO audit_events \
                     (ts, trace_id, agent_id, session_id, event_type, tool_call_id, detail, meta) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        ev.ts,
                        ev.trace_id,
                        ev.agent_id,
                        ev.session_id,
                        ev.event_type.as_str(),
                        tool_call_id,
                        ev.detail,
                        meta.to_string(),
                    ],
                );
            }
        }
        ev
    }

    /// 记录一条事件（脱敏 → 入环 → 本地耐久库），仅本地落盘，不发送远程请求。
    pub async fn record_event(&self, ev: AuditEvent) {
        self.persist_local(ev);
    }

    /// 本地落盘（脱敏 → 入环 → 本地耐久库），不阻塞调用方、不发送远程请求。
    /// 保留独立入口供 memoria 不可达或引导候选路径触发的审计复用。
    pub fn record_event_detached(&self, ev: AuditEvent) {
        self.persist_local(ev);
    }

    /// 只读查询：按 trace_id / event_type 过滤，返回最近 limit 条
    pub fn recent_events(
        &self,
        trace_id: Option<&str>,
        event: Option<&str>,
        limit: usize,
    ) -> Vec<AuditEvent> {
        let buf = match self.events.lock() {
            Ok(b) => b,
            Err(_) => return Vec::new(),
        };
        let mut out: Vec<AuditEvent> = buf
            .iter()
            .filter(|e| {
                if let Some(t) = trace_id {
                    if e.trace_id != t {
                        return false;
                    }
                }
                if let Some(ev) = event {
                    if e.event_type.as_str() != ev {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();
        // 最新在前
        out.reverse();
        out.into_iter().take(limit).collect()
    }

    /// A3: 从本地耐久库读取最近 limit 条（Memoria 不可用时的兜底审计源）。
    /// 未挂载 db 时返回空。
    pub fn recent_from_db(&self, limit: usize) -> Vec<AuditEvent> {
        let guard = match self.db.lock() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        let c = match guard.as_ref() {
            Some(c) => c,
            None => return Vec::new(),
        };
        let mut stmt = match c.prepare(
            "SELECT ts, trace_id, agent_id, session_id, event_type, detail \
             FROM audit_events ORDER BY id DESC LIMIT ?1",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = stmt.query_map(params![limit as i64], |r| {
            let et_s: String = r.get(4)?;
            Ok(AuditEvent {
                ts: r.get(0)?,
                trace_id: r.get(1)?,
                agent_id: r.get(2)?,
                session_id: r.get(3)?,
                event_type: AuditEventType::from_str(&et_s)
                    .unwrap_or(AuditEventType::ToolInvocation),
                detail: r.get(5)?,
            })
        });
        match rows {
            Ok(iter) => iter.filter_map(|x| x.ok()).collect(),
            Err(_) => Vec::new(),
        }
    }

    // ── 类型化便捷构造器（detail 自动脱敏） ──

    pub async fn auth_fail(&self, agent_id: &str, detail: &str) {
        self.record_event(AuditEvent {
            ts: now_ts(),
            trace_id: new_trace_id(),
            agent_id: agent_id.to_string(),
            session_id: None,
            event_type: AuditEventType::AuthFail,
            detail: detail.to_string(),
        })
        .await;
    }

    /// 鉴权不可达审计（memoria 不可达未判定身份）：本地落盘（不阻塞调用方）。
    pub async fn auth_fail_detached(&self, agent_id: &str, detail: &str) {
        self.record_event_detached(AuditEvent {
            ts: now_ts(),
            trace_id: new_trace_id(),
            agent_id: agent_id.to_string(),
            session_id: None,
            event_type: AuditEventType::AuthFail,
            detail: detail.to_string(),
        });
    }

    /// 本地引导鉴权放行（2026-12-16）：memoria 不可达时托盘经回环调用服务编排路由。
    /// 本地落盘，不阻塞响应（memoria 不可达触发的审计路径）。
    pub async fn auth_bootstrap(&self, agent_id: &str, detail: &str) {
        self.record_event_detached(AuditEvent {
            ts: now_ts(),
            trace_id: new_trace_id(),
            agent_id: agent_id.to_string(),
            session_id: None,
            event_type: AuditEventType::Custom("auth_bootstrap".to_string()),
            detail: detail.to_string(),
        });
    }

    pub async fn boundary_deny(
        &self,
        agent_id: &str,
        tool: &str,
        reason: &str,
        trace_id: &str,
        session_id: Option<&str>,
    ) {
        self.record_event(AuditEvent {
            ts: now_ts(),
            trace_id: if trace_id.is_empty() {
                new_trace_id()
            } else {
                trace_id.to_string()
            },
            agent_id: agent_id.to_string(),
            session_id: session_id.map(|s| s.to_string()),
            event_type: AuditEventType::BoundaryDeny,
            detail: format!("tool={} | {}", tool, reason),
        })
        .await;
    }

    pub async fn approval_event(
        &self,
        kind: &str,
        agent_id: &str,
        tool: &str,
        detail: &str,
        trace_id: &str,
        session_id: Option<&str>,
    ) {
        let et = match kind {
            "approved" => AuditEventType::ApprovalApproved,
            "rejected" => AuditEventType::ApprovalRejected,
            _ => AuditEventType::ApprovalCreated,
        };
        self.record_event(AuditEvent {
            ts: now_ts(),
            trace_id: if trace_id.is_empty() {
                new_trace_id()
            } else {
                trace_id.to_string()
            },
            agent_id: agent_id.to_string(),
            session_id: session_id.map(|s| s.to_string()),
            event_type: et,
            detail: format!("tool={} | {}", tool, detail),
        })
        .await;
    }

    pub async fn mcp_retry(
        &self,
        agent_id: &str,
        source: &str,
        tool: &str,
        detail: &str,
        trace_id: &str,
        session_id: Option<&str>,
    ) {
        self.record_event(AuditEvent {
            ts: now_ts(),
            trace_id: if trace_id.is_empty() {
                new_trace_id()
            } else {
                trace_id.to_string()
            },
            agent_id: agent_id.to_string(),
            session_id: session_id.map(|s| s.to_string()),
            event_type: AuditEventType::McpRetry,
            detail: format!("source={} tool={} | {}", source, tool, detail),
        })
        .await;
    }

    pub async fn checkpoint_resume(
        &self,
        agent_id: &str,
        session_id: &str,
        state: &str,
        detail: &str,
    ) {
        self.record_event(AuditEvent {
            ts: now_ts(),
            trace_id: new_trace_id(),
            agent_id: agent_id.to_string(),
            session_id: Some(session_id.to_string()),
            event_type: AuditEventType::CheckpointResume,
            detail: format!("state={} | {}", state, detail),
        })
        .await;
    }

    pub async fn harness_hit(&self, agent_id: &str, session_id: &str, skill: &str) {
        self.record_event(AuditEvent {
            ts: now_ts(),
            trace_id: new_trace_id(),
            agent_id: agent_id.to_string(),
            session_id: Some(session_id.to_string()),
            event_type: AuditEventType::HarnessHit,
            detail: format!("skill={}", skill),
        })
        .await;
    }

    // ── 兼容旧调用（映射到统一事件） ──

    #[tracing::instrument(skip_all, fields(event_type = "policy_decision", agent_id = %agent_id, tool = %tool, allowed))]
    pub async fn log_decision(&self, agent_id: &str, tool: &str, params: &str, allowed: bool) {
        if !allowed {
            self.boundary_deny(agent_id, tool, params, "", None).await;
        } else {
            // 允许的策略决策也记录（ToolInvocation 语义近似）
            self.record_event(AuditEvent {
                ts: now_ts(),
                trace_id: new_trace_id(),
                agent_id: agent_id.to_string(),
                session_id: None,
                event_type: AuditEventType::ToolInvocation,
                detail: format!("allowed decision for {}", tool),
            })
            .await;
        }
    }

    #[tracing::instrument(skip_all, fields(event_type = "identity_change", agent_id = %agent_id, action = %action))]
    pub async fn log_identity(&self, agent_id: &str, action: &str, detail: &str) {
        self.record_event(AuditEvent {
            ts: now_ts(),
            trace_id: new_trace_id(),
            agent_id: agent_id.to_string(),
            session_id: None,
            event_type: AuditEventType::IdentityChange,
            detail: format!("{}={}", action, detail),
        })
        .await;
    }

    #[tracing::instrument(skip_all, fields(event_type = "tool_invocation", agent_id = %agent_id, tool = %tool, allowed))]
    pub async fn log_tool_call(
        &self,
        agent_id: &str,
        tool: &str,
        args: &serde_json::Value,
        allowed: bool,
    ) {
        let summary = summarize_args(args);
        self.record_event(AuditEvent {
            ts: now_ts(),
            trace_id: new_trace_id(),
            agent_id: agent_id.to_string(),
            session_id: None,
            event_type: if allowed {
                AuditEventType::ToolInvocation
            } else {
                AuditEventType::BoundaryDeny
            },
            detail: format!("tool={} | args={}", tool, summary),
        })
        .await;
    }
}

/// A3: 为「工具相关」事件生成内容哈希 tool_call_id（sha256）。
/// 用途：去重 / 关联重试调用；非工具事件（如 auth_fail / identity_change）返回 None。
fn tool_call_hash(ev: &AuditEvent) -> Option<String> {
    use AuditEventType::*;
    match ev.event_type {
        ToolInvocation | BoundaryDeny | ApprovalCreated | ApprovalApproved | ApprovalRejected => {
            let mut h = Sha256::new();
            let canon = format!(
                "{}|{}|{}|{}",
                ev.agent_id,
                ev.event_type.as_str(),
                ev.detail,
                ev.trace_id
            );
            h.update(canon.as_bytes());
            Some(format!("{:x}", h.finalize()))
        }
        _ => None,
    }
}

/// 本地时间戳（YYYY-MM-DD HH:MM:SS）
fn now_ts() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

/// 敏感字段脱敏（自由文本）
///
/// 修复 C9：原实现仅脱敏首个匹配且长 hex 密钥脱敏被注释掉，导致审计日志可能残存明文密钥。
/// 现改为：① 对文本中所有 `key="..."` / `key: "..."` 形式的敏感值全局替换；
///        ② 额外脱敏连续 >=32 位的十六进制串（典型 API key / token 形态）。
pub fn redact(text: &str) -> String {
    const SENSITIVE_KEYS: &[&str] = &[
        "admin_key",
        "api_key",
        "badge_token",
        "token",
        "password",
        "secret",
        "authorization",
        "access_key",
        "private_key",
        "x-api-key",
    ];
    let mut out = text.to_string();
    // ① 键值对形式：key="..." / key: "..." —— 全局替换所有出现
    for key in SENSITIVE_KEYS {
        let pat = key.to_lowercase();
        let mut from = 0usize;
        loop {
            let lower = out[from..].to_lowercase();
            let idx = match lower.find(&pat) {
                Some(i) => i,
                None => break,
            };
            let abs = from + idx;
            let rest = &out[abs + pat.len()..];
            let q1 = match rest.find('"') {
                Some(i) => i,
                None => break,
            };
            let after = &rest[q1 + 1..];
            let q2 = match after.find('"') {
                Some(i) => i,
                None => break,
            };
            let val_start = abs + pat.len() + q1 + 1;
            out.replace_range(val_start..val_start + q2, "***");
            // 替换后游标推进到新位置（"***" 长度为 3），避免越界/漏检
            from = val_start + 3;
            if from >= out.len() {
                break;
            }
        }
    }
    // ② 长十六进制密钥（>=32 位连续 hex）脱敏
    let chars: Vec<char> = out.chars().collect();
    let mut masked = String::with_capacity(out.len());
    let mut i = 0usize;
    let mut run_start: Option<usize> = None;
    while i < chars.len() {
        if chars[i].is_ascii_hexdigit() {
            if run_start.is_none() {
                run_start = Some(i);
            }
            i += 1;
        } else {
            if let Some(s) = run_start {
                let len = i - s;
                if len >= 32 {
                    masked.push_str("***");
                } else {
                    masked.extend(&chars[s..i]);
                }
                run_start = None;
            }
            masked.push(chars[i]);
            i += 1;
        }
    }
    if let Some(s) = run_start {
        let len = i - s;
        if len >= 32 {
            masked.push_str("***");
        } else {
            masked.extend(&chars[s..i]);
        }
    }
    masked
}

/// 参数摘要：限制长度 + 排除敏感字段
fn summarize_args(args: &serde_json::Value) -> String {
    const MAX_LEN: usize = 200;
    const SENSITIVE_KEYS: &[&str] = &[
        "admin_key",
        "api_key",
        "badge_token",
        "token",
        "password",
        "secret",
    ];

    let s = match args {
        serde_json::Value::Object(map) => {
            let mut clean = serde_json::Map::new();
            for (k, v) in map.iter() {
                if SENSITIVE_KEYS.contains(&k.as_str()) {
                    clean.insert(k.clone(), serde_json::Value::String("***".to_string()));
                } else {
                    clean.insert(k.clone(), v.clone());
                }
            }
            serde_json::to_string(&clean).unwrap_or_default()
        }
        _ => args.to_string(),
    };
    // 按「字符」而非「字节」截断，避免中文等多字节 UTF-8 被字节切片切到字符中间导致 panic
    if s.chars().count() > MAX_LEN {
        format!("{}…", s.chars().take(MAX_LEN).collect::<String>())
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_masks_api_key_value() {
        let raw = "call with api_key=\"deadbeefcafe0000\" and token=\"abc\"";
        let r = redact(raw);
        assert!(!r.contains("deadbeefcafe0000"), "api_key 值应被脱敏: {}", r);
        assert!(!r.contains("abc\""), "token 值应被脱敏: {}", r);
        assert!(r.contains("api_key"));
    }

    #[test]
    fn event_type_strings_stable() {
        assert_eq!(AuditEventType::AuthFail.as_str(), "auth_fail");
        assert_eq!(AuditEventType::BoundaryDeny.as_str(), "boundary_deny");
        assert_eq!(
            AuditEventType::CheckpointResume.as_str(),
            "checkpoint_resume"
        );
    }

    #[test]
    fn undo_failed_event_type_roundtrip() {
        assert_eq!(AuditEventType::UndoFailed.as_str(), "undo_failed");
        assert_eq!(
            AuditEventType::from_str("undo_failed"),
            Some(AuditEventType::UndoFailed)
        );
    }

    /// 本地引导审计（memoria 不可达触发）只落本地：`auth_bootstrap` 立即返回，
    /// 本地环形缓冲已有事件。
    #[tokio::test]
    async fn auth_bootstrap_is_non_blocking_and_records_locally() {
        let logger = AuditLogger::new();
        let t0 = std::time::Instant::now();
        logger
            .auth_bootstrap("tray-local", "path=/api/services/mem/restart reason=memoria_unreachable")
            .await;
        let elapsed = t0.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "auth_bootstrap 不得阻塞调用方，实际耗时 {elapsed:?}"
        );
        let events = logger.recent_events(None, Some("auth_bootstrap"), 10);
        assert_eq!(events.len(), 1, "本地环形缓冲应立即有 auth_bootstrap 事件");
        assert_eq!(events[0].agent_id, "tray-local");
    }

    /// 鉴权不可达（memory 不可达原因此触发的 auth_fail）只落本地：
    /// `auth_fail_detached` 立即返回，本地环形缓冲已有事件。
    #[tokio::test]
    async fn auth_fail_detached_is_non_blocking_and_records_locally() {
        let logger = AuditLogger::new();
        let t0 = std::time::Instant::now();
        logger
            .auth_fail_detached("tray-local", "Memoria 不可达，未能校验身份")
            .await;
        let elapsed = t0.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "不可达 auth_fail 不得阻塞调用方，实际耗时 {elapsed:?}"
        );
        let events = logger.recent_events(None, Some("auth_fail"), 10);
        assert_eq!(events.len(), 1, "本地环形缓冲应立即有 auth_fail 事件");
        assert_eq!(events[0].agent_id, "tray-local");
    }

    /// 计数版假 MCP：收到 `tools/call` 请求时计入返回的计数器，
    /// 其它请求（initialize 等）立即成功回复。用于断言审计不再发出远程工具调用。
    fn spawn_counting_delayed_tools_call(
        delay: std::time::Duration,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind counting fake");
        let addr = format!(
            "http://{}",
            listener.local_addr().expect("counting fake addr")
        );
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_srv = calls.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut stream) = conn else { break };
                let calls = calls_srv.clone();
                std::thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = stream.read(&mut tmp) else { return };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break p + 4;
                        }
                        if buf.len() > 64 * 1024 {
                            return;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]);
                    let mut content_length = 0usize;
                    for line in head.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let body_end = header_end + content_length;
                    while buf.len() < body_end {
                        let Ok(n) = stream.read(&mut tmp) else { return };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let is_tools_call = buf
                        .get(header_end..body_end)
                        .map(|b| b.windows(b"tools/call".len()).any(|w| w == b"tools/call"))
                        .unwrap_or(false);
                    if is_tools_call {
                        calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        std::thread::sleep(delay);
                    }
                    let payload = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"ok\":true}"}]}}"#;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(payload.as_bytes());
                    let _ = stream.flush();
                });
            }
        });
        (addr, calls)
    }

    /// 回归：`record_event` 与 `record_event_detached` 只落本地（环形缓冲 + 耐久库），
    /// 不再向假 memoria 发送任何 `memory_observe`（工具调用）请求。
    /// 改写前旧实现会发出请求（计数为 2），本测试为红；删除远程转发后转绿：
    /// `AuditLogger` 不再持有任何客户端，假服务器仅作哨兵。
    #[tokio::test]
    async fn record_event_and_detached_send_no_memory_observe() {
        let (_addr, calls) = spawn_counting_delayed_tools_call(std::time::Duration::from_millis(0));
        let logger = AuditLogger::new();
        let db_path = std::env::temp_dir().join(format!(
            "agent-core-audit-regression-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        logger.attach_db(&db_path.to_string_lossy());

        logger
            .record_event(AuditEvent {
                ts: now_ts(),
                trace_id: "regression-sync".into(),
                agent_id: "tray-local".into(),
                session_id: None,
                event_type: AuditEventType::AuthFail,
                detail: "regression-sync".into(),
            })
            .await;
        logger.record_event_detached(AuditEvent {
            ts: now_ts(),
            trace_id: "regression-detached".into(),
            agent_id: "tray-local".into(),
            session_id: None,
            event_type: AuditEventType::AuthFail,
            detail: "regression-detached".into(),
        });

        // 留出窗口让旧实现的后台任务/同步调用把请求发到假服务器。
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "审计事件不得再发送 memory_observe 请求"
        );
        assert_eq!(
            logger.recent_events(None, Some("auth_fail"), 10).len(),
            2,
            "本地环形缓冲应保留两条事件"
        );
        assert_eq!(
            logger.recent_from_db(10).len(),
            2,
            "本地耐久库应落盘两条事件"
        );
        drop(logger);
        let _ = std::fs::remove_file(&db_path);
    }

    #[test]
    fn ring_buffer_query_by_trace() {
        // recent_events 只读本地缓冲，不涉及网络
        let logger = AuditLogger::new();
        // 直接验证 recent_events 过滤逻辑
        let tid = "trace-001";
        logger.events.lock().unwrap().push_back(AuditEvent {
            ts: now_ts(),
            trace_id: tid.to_string(),
            agent_id: "a".into(),
            session_id: None,
            event_type: AuditEventType::HarnessHit,
            detail: "skill=x".into(),
        });
        let got = logger.recent_events(Some(tid), None, 10);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].event_type, AuditEventType::HarnessHit);
        let none = logger.recent_events(Some("nope"), None, 10);
        assert!(none.is_empty());
    }
}
