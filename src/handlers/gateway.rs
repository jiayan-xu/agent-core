//! R1 网关 HTTP handler（`/api/tool/execute`，受保护路由）。
//! 管线：鉴权(中间件) → 分级 → GATEWAY_ALLOW_WRITE 门 → 边界 → 危险判定(审批/拒绝)
//! → call_tool_routed 执行 → 三态响应。
//! ADR-016（2026-09-03 修订）：执行路径仍无 LLM；仅审批分级允许一次可配置的
//! 廉价 judge 调用（[gateway_approval] mode=llm_auto），fail-safe 落人工，全程审计。

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use std::sync::Arc;

use crate::auth::AuthContext;
use agent_core::boundary::BlockLevel;
use agent_core::gateway::{
    execution_to_json, gateway_allow_write, gateway_enabled, get_execution, new_execution_id,
    new_trace_id, record_execution, update_status, GatewayExecution, GatewayStatus,
};
use crate::state::AppState;

#[derive(Deserialize)]
pub(crate) struct ToolExecuteBody {
    pub tool: String,
    pub arguments: serde_json::Value,
    pub persona_id: Option<String>,
    pub session_id: Option<String>,
    pub trace_id: Option<String>,
    #[allow(dead_code)]
    pub idempotency_key: Option<String>,
}

fn err_json(status: StatusCode, code: &str, message: &str) -> axum::response::Response {
    (
        status,
        Json(serde_json::json!({ "error": { "code": code, "message": message } })),
    )
        .into_response()
}

fn precheck_error_message(problems: &[crate::arg_precheck::ArgProblem]) -> String {
    problems
        .iter()
        .map(|p| {
            if p.field == "$" {
                p.message.clone()
            } else {
                format!("[{}] {}", p.field, p.message)
            }
        })
        .collect::<Vec<_>>()
        .join("；")
}

pub(crate) async fn handle_tool_execute(
    State(st): State<Arc<AppState>>,
    axum::Extension(auth): axum::Extension<AuthContext>,
    Json(body): Json<ToolExecuteBody>,
) -> axum::response::Response {
    if !gateway_enabled() {
        return err_json(StatusCode::NOT_FOUND, "gateway-disabled", "GATEWAY_ENABLED=0");
    }
    let agent = {
        let guard = st.agent.lock().await;
        match guard.clone() {
            Some(a) => a,
            None => {
                return err_json(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "agent-not-ready",
                    "agent 未就绪",
                )
            }
        }
    };

    if body.tool.trim().is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "invalid-params", "tool 不能为空");
    }
    if let Err(problems) = crate::arg_precheck::precheck_tool_args(&body.tool, &body.arguments) {
        let message = precheck_error_message(&problems);
        return err_json(StatusCode::BAD_REQUEST, "invalid-params", &message);
    }
    let persona = body.persona_id.clone().unwrap_or_else(|| "default".into());
    let session_id = body
        .session_id
        .clone()
        .unwrap_or_else(|| format!("gateway/{}", auth.agent_id));
    let trace_id = body.trace_id.clone().unwrap_or_else(new_trace_id);
    let execution_id = new_execution_id();

    // ── 工具分级（与 chat 循环同源：classifier.classify）──
    // C1a 地板兜底（2026-09-03 补）：manage_whitelist 同在 write/dangerous 两静态集，
    // classify 顺序返回 write，GATEWAY_ALLOW_WRITE=0 下被写门 403，dangerous floor
    // （HARD_DANGEROUS 精确集，check_tool 内黄线之源）在网关层漏判——按 C1a 注释
    // "危险工具无论分类器如何都进黄线"的意图，在分级处显式升级。
    let tool_level = {
        let boundary = agent.boundary.lock().await;
        let level = if boundary.is_dangerous_floor(&body.tool) {
            "dangerous".to_string()
        } else {
            boundary
                .classifier
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .classify(&body.tool)
                .to_string()
        };
        level
    };

    // ── GATEWAY_ALLOW_WRITE 门（默认仅只读）──
    if tool_level == "write" && !gateway_allow_write() {
        return err_json(
            StatusCode::FORBIDDEN,
            "write-disabled",
            "GATEWAY_ALLOW_WRITE=0：网关当前仅放行只读工具",
        );
    }

    // ── 外部调用方权限底座：网关 caller 不在进程内权限链上（链只注册了 agent-core 自身），
    // 按灰度开关授予 Read/Write 底座后再生效（幂等；审批/红线不受影响）──
    {
        let boundary = agent.boundary.lock().await;
        let floor = if tool_level == "write" && gateway_allow_write() {
            agent_core::boundary::PermissionLevel::Write
        } else {
            agent_core::boundary::PermissionLevel::Read
        };
        let registered = match boundary.perm_chain.lock() {
            Ok(mut chain) => {
                chain.register(&auth.agent_id, None, floor);
                true
            }
            Err(_) => false,
        };
        drop(boundary);
        let _ = registered;
    }

    // ── 边界检查（按本次调用实际触碰的命名空间，而非调用方全量授权域）──
    // 2026-08-22 修复：此前传 auth.allowed_ns（经 dept_ops 增强后必 >1 个），
    // check_cross_ns 只要 >1 就拒——外部调用方任何工具都触发「跨 N 命名空间
    // 聚合需审批」→ 网关对外部调用方完全不可用。对齐 chat 循环语义
    // （current_ns_paths = 本次调用生效的 ns）：取 arguments.namespace；
    // 无该参数的工具不存在跨域信号，授权层已把关，传 None 放行。
    //
    // 2026-08-22 安全修复（D2-b 内测发现泄漏）：网关执行身份为 admin（"*"），
    // 若不校验「请求的 ns ⊆ 调用方授权域」，任何调用方可借网关 admin 身份
    // 读任意他人命名空间（实测 dsh-slot 越权读 d2b-user-a 成功）。故先做
    // 包含校验（与 memoria check_ns_access 同规则：相等/双向前缀），再走
    // 跨域聚合计数审批。
    let mut ns: Vec<String> = Vec::new();
    let check = {
        let boundary = agent.boundary.lock().await;
        for key in ["namespace", "ns"] {
            if let Some(v) = body.arguments.get(key).and_then(|v| v.as_str()) {
                ns.extend(
                    v.split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty()),
                );
            }
        }
        ns.sort();
        ns.dedup();
        // ① 越权校验：请求的每个 ns 必须被调用方授权域覆盖
        for n in &ns {
            let covered = auth.allowed_ns.iter().any(|g| {
                g == "*" || g == n || n.starts_with(&format!("{g}/")) || g.starts_with(&format!("{n}/"))
            });
            if !covered {
                return err_json(
                    StatusCode::FORBIDDEN,
                    "namespace-not-authorized",
                    &format!(
                        "边界拒绝：命名空间 '{}' 不在调用方 '{}' 授权范围内",
                        n, auth.agent_id
                    ),
                );
            }
        }
        boundary.check_tool(
            &body.tool,
            &body.arguments,
            &auth.agent_id,
            "user",
            &agent.config.parent_permission,
            if ns.is_empty() { None } else { Some(ns.as_slice()) },
        )
    };
    // ── 「需审批」类边界拒绝 → 转 202 审批流（对齐 chat 循环 AWAITING_APPROVAL）──
    // 2026-08-22 R2：boundary 的审批守卫（如 manage_whitelist「需要审批，请等待
    // 审批人确认」）以 allow=false + reason 携带审批意图返回，此前被 403 短路，
    // 网关的审批全链路永远走不到。凡 reason 含「审批」即转 202 创建审批请求。
    let needs_approval = !check.allow && check.reason.contains("审批");
    // 分级审批：judge 拒绝/quota 满时把理由带进审批单（见下方 llm_auto 分支）
    let mut check_reason_auto = String::new();
    // llm_auto 模式下的只读动作旁路：manage_whitelist query / dry_run 预览属读操作，
    // 整工具在 dangerous 集导致查询也被拦进审批（judge 白烧 + 配额白扣 + before_state
    // 抓取失败）。仅 llm_auto 生效——human_all 模式行为保持零变化。
    let llm_auto_readonly_bypass = agent.config.gateway_approval.llm_auto_enabled()
        && {
            let policy = agent_core::gateway_approval::AutoPolicy::from_config(
                &agent.config.gateway_approval,
            );
            policy.in_auto_zone(&body.tool, &body.arguments)
        }
        && (body
            .arguments
            .get("dry_run")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || body.tool.eq_ignore_ascii_case("manage_whitelist")
                && body
                    .arguments
                    .get("action")
                    .and_then(|a| a.as_str())
                    .map(|a| a.eq_ignore_ascii_case("query"))
                    .unwrap_or(false));
    if !check.allow && !needs_approval {
        return err_json(
            StatusCode::FORBIDDEN,
            "boundary-rejected",
            &format!("边界拒绝：{}", check.reason),
        );
    }

    // ── 危险判定（dangerous 分级或红线）：进入人工审批，绝不直接执行 ──
    let is_dangerous = tool_level == "dangerous";
    if (is_dangerous || check.level == Some(BlockLevel::Red) || needs_approval)
        && !llm_auto_readonly_bypass
    {
        // ── 分级审批（2026-09-03）：T1 自动区 LLM judge；Red/硬人工名单永远人工 ──
        // judge 失败/超时/超 quota → fail-safe 落人工（理由附审批单）。
        if check.level != Some(BlockLevel::Red)
            && agent.config.gateway_approval.llm_auto_enabled()
        {
            let policy = agent_core::gateway_approval::AutoPolicy::from_config(
                &agent.config.gateway_approval,
            );
            let quota_used = agent
                .approval_manager
                .sqlite_store()
                .and_then(|s| s.lock().ok())
                .map(|s| s.count_auto_today(&auth.agent_id))
                .unwrap_or(u32::MAX);
            let quota_ok = quota_used < agent.config.gateway_approval.daily_quota;
            let in_auto_zone = policy.in_auto_zone(&body.tool, &body.arguments);
            // ── 白名单写操作快速通道（ADR-018）：确定性规则，先于 judge 判定 ──
            let fastlane_decision = agent_core::gateway_approval::decide_whitelist_fastlane(
                &body.tool,
                &body.arguments,
                &auth.agent_id,
                &agent.config.gateway_approval,
                in_auto_zone,
                quota_used,
                check.level == Some(BlockLevel::Red),
            );
            let mut skip_judge_for_human = false;
            match fastlane_decision {
                agent_core::gateway_approval::FastlaneDecision::Auto(reason) => {
                    let verdict = agent_core::gateway_approval::RiskVerdict {
                        auto: true,
                        reason,
                        model: "rule:whitelist-fastlane".to_string(),
                        elapsed_ms: 0,
                    };
                    return execute_auto_approved(
                        agent.clone(),
                        auth.agent_id.clone(),
                        body.tool.clone(),
                        body.arguments.clone(),
                        ns.clone(),
                        auth.allowed_ns.clone(),
                        session_id.clone(),
                        execution_id.clone(),
                        trace_id.clone(),
                        verdict,
                        true, // 规则快速通道：执行结果才发调用方通知
                    )
                    .await;
                }
                agent_core::gateway_approval::FastlaneDecision::Human(reason) => {
                    check_reason_auto =
                        format!("{} | 快速通道转人工: {}", check.reason, reason);
                    skip_judge_for_human = true;
                }
                agent_core::gateway_approval::FastlaneDecision::NotApplicable => {}
            }
            if !skip_judge_for_human && in_auto_zone {
                if quota_ok {
                    // judge 选型：[gateway_approval].judge > 主 [llm] 第一个
                    // fallback（快模型）> 主 provider。分类任务要快，思考型主模型易超时。
                    let judge_override = agent
                        .config
                        .gateway_approval
                        .judge
                        .clone()
                        .or_else(|| agent.config.llm.fallbacks.first().cloned());
                    let verdict = agent_core::gateway_approval::judge_risk_with(
                        &agent.llm,
                        judge_override.as_ref(),
                        &body.tool,
                        &body.arguments,
                        agent.config.gateway_approval.judge_timeout_ms,
                    )
                    .await;
                    if verdict.auto {
                        return execute_auto_approved(
                            agent.clone(),
                            auth.agent_id.clone(),
                            body.tool.clone(),
                            body.arguments.clone(),
                            ns.clone(),
                            auth.allowed_ns.clone(),
                            session_id.clone(),
                            execution_id.clone(),
                            trace_id.clone(),
                            verdict,
                            false, // 既有 judge 自动批准：保持原行为，不发快速通道通知
                        )
                        .await;
                    }
                    check_reason_auto = format!(
                        "{} | LLM判定转人工: {}",
                        check.reason, verdict.reason
                    );
                } else {
                    check_reason_auto = format!(
                        "{} | 每日自动批准配额已满({}/{}),转人工",
                        check.reason, quota_used, agent.config.gateway_approval.daily_quota
                    );
                }
            }
        }

        if !agent.config.human_approval {
            return err_json(
                StatusCode::FORBIDDEN,
                "no-approver",
                "危险工具且未启用人工审批通道（human_approval=false），硬拒绝",
            );
        }
        let approval_id = agent
            .approval_manager
            .create_request_for_session(
                &body.tool,
                &body.arguments,
                &if check_reason_auto.is_empty() {
                    format!("[gateway:{}] {}", auth.agent_id, check.reason)
                } else {
                    format!("[gateway:{}] {}", auth.agent_id, check_reason_auto)
                },
                "dashboard-admin", // D6：批准只在 dashboard 审批台，网关不自批
                &auth.agent_id,
                &session_id,
                // R2：批准后按调用方授权域恢复执行——参数带 ns 用之；
                // 无 ns 参数的工具（如 manage_whitelist）传调用方全量授权域，
                // 空列表会被源级门控以「不在授权范围」拒绝
                Some(if ns.is_empty() { auth.allowed_ns.clone() } else { ns.clone() }),
                Some(execution_id.clone()), // R2：批准后回写网关执行终态
            )
            .await;
        let operation_hash = agent
            .approval_manager
            .get_pending(&approval_id)
            .await
            .map(|p| p.operation_hash);
        record_execution(GatewayExecution {
            execution_id: execution_id.clone(),
            caller_agent_id: auth.agent_id.clone(),
            tool_name: body.tool.clone(),
            status: GatewayStatus::AwaitingApproval,
            approval_id: Some(approval_id.clone()),
            operation_hash: operation_hash.clone(),
            trace_id: trace_id.clone(),
            result: None,
            error: None,
            created_at: chrono::Utc::now().timestamp(),
            updated_at: chrono::Utc::now().timestamp(),
        });
        return (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({
                "status": "pending_approval",
                "execution_id": execution_id,
                "approval_id": approval_id,
                "operation_hash": operation_hash,
                "approver": "dashboard-admin",
                "poll": { "path": format!("/api/tool/execute/{}", execution_id), "after_ms": 2000 },
                "trace_id": trace_id,
            })),
        )
            .into_response();
    }

    // ── 只读/普通写：直接执行（call_tool_routed 内部含配额/killswitch/审计）──
    record_execution(GatewayExecution {
        execution_id: execution_id.clone(),
        caller_agent_id: auth.agent_id.clone(),
        tool_name: body.tool.clone(),
        status: GatewayStatus::Executing,
        approval_id: None,
        operation_hash: None,
        trace_id: trace_id.clone(),
        result: None,
        error: None,
        created_at: chrono::Utc::now().timestamp(),
        updated_at: chrono::Utc::now().timestamp(),
    });
    let ns = auth.allowed_ns.clone();
    match agent
        .call_tool_routed(&body.tool, &persona, &body.arguments, &ns, &trace_id, None)
        .await
    {
        Ok(result) => {
            update_status(
                &execution_id,
                GatewayStatus::Executed,
                Some(result.clone()),
                None,
            );
            // P1 平台化审计：外部 MCP 客户端经网关的调用同样落 AuditLogger
            agent
                .audit_logger
                .log_tool_call(&auth.agent_id, &body.tool, &body.arguments, true)
                .await;
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "status": "executed",
                    "execution_id": execution_id,
                    "tool": body.tool,
                    "result": result,
                    "trace_id": trace_id,
                })),
            )
                .into_response()
        }
        Err(e) => {
            update_status(
                &execution_id,
                GatewayStatus::Failed,
                None,
                Some(e.clone()),
            );
            // P1 平台化审计：失败调用同样留痕（allowed=true 表示经授权后执行）
            agent
                .audit_logger
                .log_tool_call(&auth.agent_id, &body.tool, &body.arguments, true)
                .await;
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "status": "failed",
                    "execution_id": execution_id,
                    "error": e,
                    "trace_id": trace_id,
                })),
            )
                .into_response()
        }
    }
}

pub(crate) async fn handle_tool_execute_get(
    Path(execution_id): Path<String>,
) -> axum::response::Response {
    if !gateway_enabled() {
        return err_json(StatusCode::NOT_FOUND, "gateway-disabled", "GATEWAY_ENABLED=0");
    }
    match get_execution(&execution_id) {
        Some(e) => (StatusCode::OK, Json(execution_to_json(&e))).into_response(),
        None => err_json(StatusCode::NOT_FOUND, "not-found", "执行不存在或已过期"),
    }
}

// ── 分级审批辅助（2026-09-03）────────────────────────────────────────────

/// 从 args 取规范化 plate（纯函数，便于单测；与 arg_precheck 归一化同口径）。
fn normalized_plate_from_args(args: &serde_json::Value) -> Option<String> {
    let normalized = crate::arg_precheck::norm_str_value(args.get("plate"));
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

/// T1 工具改前状态抓取（撤销依据）。首批 manage_whitelist 行级；其余 None。
async fn capture_before_state(
    agent: &Arc<agent_core::agent::AgentCore>,
    tool: &str,
    args: &serde_json::Value,
    allowed_ns: &[String],
) -> Option<serde_json::Value> {
    // 工具名判定走共享谓词（去首尾空白 + ASCII 忽略大小写），不把正确性押在
    // 调用方不变量上：空白变体同样能抓到改前状态。内部 query 也传去空白后的
    // tool，避免空白变体在 call_tool_routed 解析阶段失败；不转小写——大小写
    // 变体交给既有解析/纠错路径，且 to_lowercase 可能对非 ASCII 做 Unicode 折叠。
    if !agent_core::gateway_approval::is_whitelist_tool_name(tool) {
        return None;
    }
    let tool = tool.trim();
    let plate = normalized_plate_from_args(args)?;
    // confirmed=true 过受控写红线（boundary 对 manage_whitelist 全动作黄线，query 也拦）
    let q = serde_json::json!({"action": "query", "plate": plate, "confirmed": true});
    // allowed_ns 不能为空：源级门控拒空授权域（网关 R2 同坑）
    let res = agent
        .call_tool_routed(tool, "default", &q, allowed_ns, "", None)
        .await
        .ok()?;
    let text = res;
    // manage_whitelist query 返回 JSON 文本（dashboard skill 包装）
    let v: serde_json::Value = serde_json::from_str(text.trim()).ok()?;
    let in_list = v.get("in_whitelist").and_then(|x| x.as_bool()).unwrap_or(false);
    Some(serde_json::json!({
        "found": in_list,
        "company": v.get("company").and_then(|x| x.as_str()).unwrap_or(""),
        "waste_type": v.get("waste_type").and_then(|x| x.as_str()).unwrap_or(""),
        "raw": v,
    }))
}

/// 工具返回文本是否表示工具级失败：JSON-RPC 顶层 Ok 只说明调用成功，
/// 工具业务结果里的 `isError == true` 或 `success == false` 视为失败；
/// 非 JSON 文本与其他形状一律按非失败处理（保持既有路径）。
fn auto_write_result_indicates_failure(text: &str) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return false;
    };
    let Some(obj) = v.as_object() else {
        return false;
    };
    obj.get("isError").and_then(|x| x.as_bool()) == Some(true)
        || obj.get("success").and_then(|x| x.as_bool()) == Some(false)
}

/// 失败载荷的日志摘要：只取错误码/消息字段的前 200 字符，不落整段正文。
fn auto_write_failure_detail(text: &str) -> String {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return String::new();
    };
    let pick = |key: &str| -> Option<String> {
        let field = v.get(key)?;
        match field {
            serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
            serde_json::Value::Object(o) => o
                .get("code")
                .and_then(|x| x.as_str())
                .or_else(|| o.get("message").and_then(|x| x.as_str()))
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string),
            _ => None,
        }
    };
    ["code", "error", "message"]
        .iter()
        .find_map(|k| pick(k))
        .unwrap_or_default()
        .chars()
        .take(200)
        .collect()
}

/// 回填自动批准工具结果：成功载荷写 response_json 并标 executed_at；
/// 工具级失败载荷只告警、不写两列（记录保持无 response 的 AutoApproved，executed=false）。
fn record_auto_write_result(
    store: &agent_core::approval_store::ApprovalStore,
    approval_id: &str,
    tool: &str,
    text: &str,
) {
    if auto_write_result_indicates_failure(text) {
        let detail = auto_write_failure_detail(text);
        tracing::warn!(
            approval_id = %approval_id,
            tool = %tool,
            detail = %detail,
            "自动批准工具返回失败载荷，未写 response_json/executed_at（保持未执行）"
        );
        return;
    }
    if let Err(e) = store.set_auto_response(
        approval_id,
        &text.chars().take(4000).collect::<String>(),
    ) {
        tracing::error!(
            approval_id = %approval_id,
            error = %e,
            "自动批准记录写 response 失败"
        );
    }
    // 成功执行立刻写 executed_at：撤销接口据此校验「执行成功过才可撤销」
    if let Err(e) = store.mark_auto_executed(approval_id) {
        tracing::error!(
            approval_id = %approval_id,
            error = %e,
            "自动批准记录写 executed_at 失败"
        );
    }
}

/// 自动批准调用返回后的通知类别（纯函数）：工具级失败载荷按 Failure 发且不带撤销路径
/// （撤销接口对未执行记录返回 409 not-executed，不能误导调用方去点撤销），
/// 其余（成功载荷与非 JSON 文本）按 Success 发并附撤销路径。
fn auto_write_notice_outcome(
    text: &str,
    approval_id: String,
    execution_id: Option<String>,
) -> NoticeOutcome {
    if auto_write_result_indicates_failure(text) {
        NoticeOutcome::Failure {
            approval_id,
            execution_id,
        }
    } else {
        let undo_path = Some(format!("/api/tool/auto-writes/{}/undo", approval_id));
        NoticeOutcome::Success {
            approval_id,
            undo_path,
        }
    }
}

/// 自动批准执行路径：权威表记录（AutoApproved + before_state + judge 元数据）
/// → 注入 confirmed=true 执行 → 审计 → 200（带 undo 路径）。
#[allow(clippy::too_many_arguments)]
async fn execute_auto_approved(
    agent: Arc<agent_core::agent::AgentCore>,
    caller: String,
    tool: String,
    arguments: serde_json::Value,
    ns: Vec<String>,
    allowed_ns: Vec<String>,
    session_id: String,
    execution_id: String,
    trace_id: String,
    verdict: agent_core::gateway_approval::RiskVerdict,
    // 是否规则快速通道触发（显式控制流，不用展示用 model 字符串判断）；
    // true 时执行完成后发调用方通知，既有 judge 自动批准传 false 保持原行为。
    fastlane_notice: bool,
) -> axum::response::Response {
    let t_auto = std::time::Instant::now();
    let approval_id = format!(
        "auto_{}_{}_{}",
        chrono::Utc::now().timestamp_millis(),
        tool,
        &format!("{:08x}", rand::Rng::gen::<u32>(&mut rand::thread_rng())) // 防同毫秒并发碰撞（ocr 安全审查）
    );
    let before_state = capture_before_state(&agent, &tool, &arguments, &allowed_ns).await;
    let before_json = before_state.as_ref().map(|b| b.to_string());
    let judge_meta = serde_json::json!({
        "model": verdict.model, "judge_ms": verdict.elapsed_ms,
    })
    .to_string();
    if let Some(store) = agent.approval_manager.sqlite_store() {
        match store.lock() {
            Ok(g) => {
                if let Err(e) = g.insert_auto_approval(
                    &approval_id,
                    &session_id,
                    &caller,
                    &tool,
                    &serde_json::to_string(&arguments).unwrap_or_default(),
                    &verdict.reason,
                    &judge_meta,
                    before_json.as_deref(),
                ) {
                    tracing::error!(
                        approval_id = %approval_id,
                        error = %e,
                        "自动批准记录写入审批权威表失败"
                    );
                }
            }
            Err(e) => tracing::error!(
                approval_id = %approval_id,
                error = %e,
                "审批权威表锁不可用，自动批准记录未写入"
            ),
        }
    }
    agent
        .audit_logger
        .record_event(agent_core::audit::AuditEvent {
            ts: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            trace_id: agent_core::audit::new_trace_id(),
            agent_id: caller.clone(),
            session_id: None,
            event_type: agent_core::audit::AuditEventType::AutoApproval,
            detail: format!(
                "[auto-approve] {} reason={} model={} judge_ms={} args={}",
                tool,
                verdict.reason,
                verdict.model,
                verdict.elapsed_ms,
                serde_json::to_string(&arguments).unwrap_or_default().chars().take(300).collect::<String>()
            ),
        })
        .await;
    record_execution(GatewayExecution {
        execution_id: execution_id.clone(),
        caller_agent_id: caller.clone(),
        tool_name: tool.clone(),
        status: GatewayStatus::Executing,
        approval_id: Some(approval_id.clone()),
        operation_hash: None,
        trace_id: trace_id.clone(),
        result: None,
        error: None,
        created_at: chrono::Utc::now().timestamp(),
        updated_at: chrono::Utc::now().timestamp(),
    });
    // 与审批恢复执行同语义：confirmed 注入（受控写红线）
    let mut exec_args = arguments.clone();
    if let Some(obj) = exec_args.as_object_mut() {
        obj.insert("confirmed".to_string(), serde_json::json!(true));
    }
    let exec_ns: Vec<String> = if ns.is_empty() { allowed_ns } else { ns };
    let result = agent
        .call_tool_routed(&tool, "default", &exec_args, &exec_ns, "", None)
        .await;
    match &result {
        Ok(text) => {
            if let Some(store) = agent.approval_manager.sqlite_store() {
                match store.lock() {
                    Ok(g) => record_auto_write_result(&g, &approval_id, &tool, text),
                    Err(e) => tracing::error!(
                        approval_id = %approval_id,
                        error = %e,
                        "审批权威表锁不可用，自动批准执行结果未回填"
                    ),
                }
            }
            agent_core::gateway::update_status(
                &execution_id,
                GatewayStatus::Executed,
                Some(text.clone()),
                None,
            );
            if fastlane_notice {
                spawn_whitelist_result_notice(
                    Arc::clone(&agent),
                    agent.config.gateway_approval.clone(),
                    caller.clone(),
                    arguments.clone(),
                    auto_write_notice_outcome(
                        text,
                        approval_id.clone(),
                        Some(execution_id.clone()),
                    ),
                );
            }
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "status": "executed",
                    "auto_approved": true,
                    "approval_id": approval_id,
                    "risk_reason": verdict.reason,
                    "judge_model": verdict.model,
                    "undo": { "path": format!("/api/tool/auto-writes/{}/undo", approval_id) },
                    "result": text,
                    "execution_id": execution_id,
                    "trace_id": trace_id,
                    "elapsed_ms": t_auto.elapsed().as_millis() as u64,
                })),
            )
                .into_response()
        }
        Err(e) => {
            agent_core::gateway::update_status(
                &execution_id,
                GatewayStatus::Failed,
                None,
                Some(e.clone()),
            );
            if fastlane_notice {
                tracing::error!(
                    target: "agent.gateway.fastlane",
                    approval_id = %approval_id,
                    execution_id = %execution_id,
                    error = %redacted_error_log_text(e),
                    "白名单快速通道执行失败"
                );
                spawn_whitelist_result_notice(
                    Arc::clone(&agent),
                    agent.config.gateway_approval.clone(),
                    caller.clone(),
                    arguments.clone(),
                    NoticeOutcome::Failure {
                        approval_id: approval_id.clone(),
                        execution_id: Some(execution_id.clone()),
                    },
                );
            }
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "status": "failed",
                    "auto_approved": true,
                    "approval_id": approval_id,
                    "error": e,
                    "execution_id": execution_id,
                })),
            )
                .into_response()
        }
    }
}

// ── 白名单快速通道 / 人工回落结果通知（ADR-018）────────────────────────────

/// 通知后台任务在途上限（计数器 + limit；RAII Permit 在任务结束/Drop 时归还）。
pub(crate) struct NoticeLimiter {
    limit: usize,
    in_flight: std::sync::atomic::AtomicUsize,
}

pub(crate) struct NoticePermit<'a> {
    limiter: &'a NoticeLimiter,
}

impl Drop for NoticePermit<'_> {
    fn drop(&mut self) {
        self.limiter
            .in_flight
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl NoticeLimiter {
    pub(crate) const fn new(limit: usize) -> Self {
        Self {
            limit,
            in_flight: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub(crate) fn limit(&self) -> usize {
        self.limit
    }

    pub(crate) fn try_acquire(&self) -> Option<NoticePermit<'_>> {
        let mut cur = self
            .in_flight
            .load(std::sync::atomic::Ordering::SeqCst);
        loop {
            if cur >= self.limit {
                return None;
            }
            match self.in_flight.compare_exchange_weak(
                cur,
                cur + 1,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            ) {
                Ok(_) => return Some(NoticePermit { limiter: self }),
                Err(actual) => cur = actual,
            }
        }
    }
}

/// 生产在途通知上限（并发通知堆积封顶；满时 try_acquire 失败 warn 丢弃）。
const FASTLANE_NOTICE_MAX_IN_FLIGHT: usize = 16;
static FASTLANE_NOTICE_LIMITER: NoticeLimiter =
    NoticeLimiter::new(FASTLANE_NOTICE_MAX_IN_FLIGHT);

/// 调用方结果通知（构造时已过 privacy 脱敏；发送经可注入闭包，便于单测）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FastlaneNotice {
    pub to: String,
    pub title: String,
    pub body: String,
}

/// 结果类别。设计约束：正文只来自请求原始参数与结果摘要，禁止加入工具返回文本；
/// `Failure` 不携带内部错误原文（原始错误只记服务端日志，避免持久化进调用方收件箱）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NoticeOutcome {
    Success {
        approval_id: String,
        undo_path: Option<String>,
    },
    Failure {
        approval_id: String,
        execution_id: Option<String>,
    },
    Rejected {
        approval_id: String,
        reason: Option<String>,
    },
}

fn truncate_notice_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// 外发通知副本脱敏：与发给模型前同一个 `privacy::mask_text`。
pub(crate) fn mask_notice_text(text: &str) -> String {
    agent_core::privacy::mask_text(text).unwrap_or_else(|| text.to_string())
}

/// 失败日志文本：先过脱敏，再截断到 500 字符，避免内部错误原文整段落盘。
pub(crate) fn redacted_error_log_text(err: &str) -> String {
    truncate_notice_chars(&mask_notice_text(err), 500)
}

impl FastlaneNotice {
    fn envelope(&self) -> serde_json::Value {
        serde_json::json!({
            // PFAiX 私信页/通讯录聊天浮层只拉 types=message；kind 保留供程序过滤。
            "type": "message",
            "subject": self.title,
            "body": self.body,
            "content": self.body,
            "from_agent": "agent-core",
            "kind": "whitelist-write-result",
        })
    }
}

/// 正文只来自请求原始参数（动作/车牌）+ 结果摘要 + undo 路径/approval_id，
/// 禁止加入工具返回文本；标题与正文各自过注入的脱敏函数（生产传 `mask_notice_text`，
/// 单测传假脱敏器，避免直接触真实隐私映射）。
pub(crate) fn build_whitelist_notice_with<M>(
    to: &str,
    args: &serde_json::Value,
    outcome: &NoticeOutcome,
    mask: M,
) -> FastlaneNotice
where
    M: Fn(&str) -> String,
{
    let action = agent_core::gateway_approval::norm_str_value(args.get("action"));
    let plate = agent_core::gateway_approval::norm_str_value(args.get("plate"));
    let (result_text, reference) = match outcome {
        NoticeOutcome::Success {
            approval_id,
            undo_path,
        } => {
            let reference = match undo_path
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
            {
                Some(path) => format!("撤销路径：{}\napproval_id：{}", path, approval_id),
                None => format!("approval_id：{}", approval_id),
            };
            ("成功".to_string(), reference)
        }
        NoticeOutcome::Failure {
            approval_id,
            execution_id,
        } => {
            let mut reference = format!("approval_id：{}", approval_id);
            if let Some(eid) = execution_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                reference.push_str(&format!("\n执行号：{}", eid));
            }
            reference.push_str("\n如数据状态存疑，请联系管理员凭 approval_id 核对或撤销");
            ("失败：执行未完成".to_string(), reference)
        }
        NoticeOutcome::Rejected {
            approval_id,
            reason,
        } => {
            let r = reason.as_deref().unwrap_or("").trim();
            let text = if r.is_empty() {
                "审批被驳回".to_string()
            } else {
                format!("审批被驳回：{}", truncate_notice_chars(r, 200))
            };
            (text, format!("approval_id：{}", approval_id))
        }
    };
    let title = mask("白名单写操作结果通知");
    let body = mask(&format!(
        "动作：{}\n车牌：{}\n结果：{}\n{}",
        action, plate, result_text, reference
    ));
    FastlaneNotice {
        to: to.to_string(),
        title,
        body,
    }
}

/// 尽力而为发送：失败/超时只记 warn 并返回 false，不向上抛错也不改主结果。
pub(crate) async fn deliver_notice_best_effort<F, Fut>(notice: FastlaneNotice, send: F) -> bool
where
    F: FnOnce(String, serde_json::Value) -> Fut + Send,
    Fut: std::future::Future<Output = Result<String, String>> + Send,
{
    if notice.to.trim().is_empty() {
        tracing::warn!(target: "agent.gateway.fastlane", "结果通知收件人为空，跳过发送");
        return false;
    }
    let to = notice.to.clone();
    let envelope = notice.envelope();
    match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        send(to.clone(), envelope),
    )
    .await
    {
        Ok(Ok(_)) => true,
        Ok(Err(e)) => {
            tracing::warn!(target: "agent.gateway.fastlane", to = %to, error = %e, "结果通知投递失败（不影响主结果）");
            false
        }
        Err(_) => {
            tracing::warn!(target: "agent.gateway.fastlane", to = %to, "结果通知投递超时（不影响主结果）");
            false
        }
    }
}

/// 通知门控 + 构造 + 发送（单测入口；开关未开返回 None 且不调用 sender / mask）。
pub(crate) async fn notify_whitelist_result_with<F, Fut, M>(
    cfg: &agent_core::gateway_approval::GatewayApprovalConfig,
    to: &str,
    args: &serde_json::Value,
    outcome: NoticeOutcome,
    mask: M,
    send: F,
) -> Option<bool>
where
    F: FnOnce(String, serde_json::Value) -> Fut + Send,
    Fut: std::future::Future<Output = Result<String, String>> + Send,
    M: Fn(&str) -> String + Send,
{
    if !cfg.fastlane_notify_enabled() {
        return None;
    }
    let notice = build_whitelist_notice_with(to, args, &outcome, mask);
    Some(deliver_notice_best_effort(notice, send).await)
}

/// 后台脱离发送（tokio::spawn，不阻塞响应、不在持锁时 await 网络）。
pub(crate) fn spawn_whitelist_result_notice(
    agent: Arc<agent_core::agent::AgentCore>,
    cfg: agent_core::gateway_approval::GatewayApprovalConfig,
    to: String,
    args: serde_json::Value,
    outcome: NoticeOutcome,
) {
    if !cfg.fastlane_notify_enabled() {
        return;
    }
    let Some(permit) = FASTLANE_NOTICE_LIMITER.try_acquire() else {
        tracing::warn!(
            target: "agent.gateway.fastlane",
            to = %to,
            limit = FASTLANE_NOTICE_LIMITER.limit(),
            "结果通知在途任务已达上限，丢弃本次通知"
        );
        return;
    };
    tokio::spawn(async move {
        let _permit = permit;
        notify_whitelist_result_with(
            &cfg,
            &to,
            &args,
            outcome,
            mask_notice_text,
            move |to, envelope| async move { agent.collab_send_raw(&to, &envelope).await },
        )
        .await;
    });
}

/// GET /api/tool/auto-writes?limit=50 —— 近期自动批准记录（含改前状态/撤销标记）
pub(crate) async fn handle_auto_writes_list(
    State(st): State<Arc<crate::state::AppState>>,
    axum::Extension(auth): axum::Extension<crate::auth::AuthContext>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> axum::response::Response {
    let agent = {
        let guard = st.agent.lock().await;
        match guard.clone() {
            Some(a) => a,
            None => return err_json(StatusCode::SERVICE_UNAVAILABLE, "agent-not-ready", "agent 未就绪"),
        }
    };
    let limit = q
        .get("limit")
        .and_then(|x| x.parse::<usize>().ok())
        .unwrap_or(50)
        .min(200);
    // caller scoping：非 admin 只看自己的自动批准记录（ocr R8 安全审查）
    let is_admin = auth.allowed_ns.iter().any(|ns| ns == "*");
    let rows = agent
        .approval_manager
        .sqlite_store()
        .and_then(|s| s.lock().ok())
        .map(|s| s.list_auto_approvals(limit))
        .unwrap_or_default();
    let rows: Vec<serde_json::Value> = if is_admin {
        rows
    } else {
        rows.into_iter()
            .filter(|r| r.get("agent_id").and_then(|a| a.as_str()) == Some(auth.agent_id.as_str()))
            .collect()
    };
    Json(serde_json::json!({"count": rows.len(), "items": rows})).into_response()
}

/// 撤销在途集合（进程内，按 approval_id 互斥）。RAII 守卫 Drop 时移除，
/// 任何返回/异常路径都会释放，不会把记录永久卡在 undo-in-progress。
static UNDO_IN_FLIGHT: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashSet<String>>,
> = std::sync::OnceLock::new();

fn undo_in_flight_set() -> &'static std::sync::Mutex<std::collections::HashSet<String>> {
    UNDO_IN_FLIGHT.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}

struct UndoInFlightGuard {
    approval_id: String,
}

impl UndoInFlightGuard {
    fn try_acquire(approval_id: &str) -> Option<Self> {
        let mut set = undo_in_flight_set()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if set.insert(approval_id.to_string()) {
            Some(Self {
                approval_id: approval_id.to_string(),
            })
        } else {
            None
        }
    }
}

impl Drop for UndoInFlightGuard {
    fn drop(&mut self) {
        let mut set = undo_in_flight_set()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        set.remove(&self.approval_id);
    }
}

/// 撤销前置校验（纯函数）：放行或返回 (状态码, 错误码, 文案)。
/// executed != true → 409 not-executed（`executed` 由存储层按 executed_at 或非空
/// response_json 计算，兼容升级前旧记录）；已撤销 → 409 already-undone；
/// 在途 → 409 undo-in-progress。
pub(crate) fn check_auto_write_undo(
    rec: &serde_json::Value,
    in_flight: bool,
) -> Result<(), (StatusCode, &'static str, &'static str)> {
    if rec.get("undone_by").and_then(|x| x.as_str()).is_some() {
        return Err((StatusCode::CONFLICT, "already-undone", "该操作已被撤销过"));
    }
    if in_flight {
        return Err((
            StatusCode::CONFLICT,
            "undo-in-progress",
            "该操作正在撤销中，请稍后重试",
        ));
    }
    if rec.get("executed").and_then(|x| x.as_bool()) != Some(true) {
        return Err((
            StatusCode::CONFLICT,
            "not-executed",
            "该操作尚未执行成功，无法撤销",
        ));
    }
    Ok(())
}

fn read_auto_approval(
    agent: &agent_core::agent::AgentCore,
    approval_id: &str,
) -> Option<serde_json::Value> {
    match read_auto_approval_reread(agent.approval_manager.sqlite_store(), approval_id) {
        ApprovalReread::Found(rec) => Some(rec),
        ApprovalReread::Missing | ApprovalReread::Unavailable(_) => None,
    }
}

/// 撤销标记失败后重读自动批准记录的三态：读到记录 / 记录确实不存在 / 读不到
/// （存储不可用、锁错误、SQL 错误）。
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum ApprovalReread {
    Found(serde_json::Value),
    Missing,
    Unavailable(String),
}

/// 产出三态重读结果：拿不到存储、锁不可用（如中毒）或 SQL 出错一律归 Unavailable，
/// 只有存储可用且确实查无记录才归 Missing。
pub(crate) fn read_auto_approval_reread(
    store: Option<&std::sync::Arc<std::sync::Mutex<agent_core::approval_store::ApprovalStore>>>,
    approval_id: &str,
) -> ApprovalReread {
    let Some(store) = store else {
        return ApprovalReread::Unavailable("approval store unavailable".to_string());
    };
    let guard = match store.lock() {
        Ok(g) => g,
        Err(e) => {
            return ApprovalReread::Unavailable(format!(
                "approval store lock unavailable: {}",
                e
            ))
        }
    };
    match guard.try_get_auto_approval(approval_id) {
        Ok(Some(rec)) => ApprovalReread::Found(rec),
        Ok(None) => ApprovalReread::Missing,
        Err(e) => ApprovalReread::Unavailable(e),
    }
}

/// 逆操作成功但 mark_undone 失败后的返回分类（纯函数）：重读发现 `undone_by`
/// 已有值 → 并发请求已先完成（409 already-undone）；记录确实不存在 → 404 not-found；
/// 其余（读到但未撤销，或重读本身失败：存储/锁/SQL 不可用）→ 500 undo-mark-failed。
pub(crate) fn classify_undo_mark_failure(
    rec_after: ApprovalReread,
) -> (StatusCode, &'static str, &'static str) {
    match rec_after {
        ApprovalReread::Found(rec)
            if rec.get("undone_by").and_then(|x| x.as_str()).is_some() =>
        {
            (
                StatusCode::CONFLICT,
                "already-undone",
                "该操作已被撤销过",
            )
        }
        ApprovalReread::Missing => (
            StatusCode::NOT_FOUND,
            "not-found",
            "自动批准记录不存在",
        ),
        ApprovalReread::Found(_) | ApprovalReread::Unavailable(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "undo-mark-failed",
            "逆操作已执行成功但标记撤销失败（需人工对账）",
        ),
    }
}

/// POST /api/tool/auto-writes/{id}/undo —— 一键撤销（人发起的纠正动作，直接执行+审计）
pub(crate) async fn handle_auto_write_undo(
    State(st): State<Arc<crate::state::AppState>>,
    axum::Extension(auth): axum::Extension<crate::auth::AuthContext>,
    Path(approval_id): Path<String>,
) -> axum::response::Response {
    let agent = {
        let guard = st.agent.lock().await;
        match guard.clone() {
            Some(a) => a,
            None => return err_json(StatusCode::SERVICE_UNAVAILABLE, "agent-not-ready", "agent 未就绪"),
        }
    };
    let rec = read_auto_approval(&agent, &approval_id);
    let Some(rec) = rec else {
        return err_json(StatusCode::NOT_FOUND, "not-found", "自动批准记录不存在");
    };
    // caller scoping：只能撤销自己的自动批准（admin 例外）
    let is_admin = auth.allowed_ns.iter().any(|ns| ns == "*");
    if !is_admin {
        let owner = rec.get("agent_id").and_then(|a| a.as_str()).unwrap_or("");
        if owner != auth.agent_id {
            return err_json(StatusCode::FORBIDDEN, "not-owner", "只能撤销自己的自动批准记录");
        }
    }
    // 在途登记 + 拿到守卫后重新读取记录再做前置校验（修先读后拿守卫的竞态）；
    // 未执行 / 已撤销 / 在途一律 409。
    // 守卫为本函数内局部变量：成功、失败、提前返回都经 Drop 移除在途标记。
    let flight_guard = UndoInFlightGuard::try_acquire(&approval_id);
    let rec = match read_auto_approval(&agent, &approval_id) {
        Some(r) => r,
        None => {
            return err_json(StatusCode::NOT_FOUND, "not-found", "自动批准记录不存在")
        }
    };
    if !is_admin {
        let owner = rec.get("agent_id").and_then(|a| a.as_str()).unwrap_or("");
        if owner != auth.agent_id {
            return err_json(StatusCode::FORBIDDEN, "not-owner", "只能撤销自己的自动批准记录");
        }
    }
    if let Err((status, code, msg)) =
        check_auto_write_undo(&rec, flight_guard.is_none())
    {
        return err_json(status, code, msg);
    }
    let _flight_guard = flight_guard;
    let tool = rec.get("tool_name").and_then(|x| x.as_str()).unwrap_or("");
    let args = rec.get("arguments").cloned().unwrap_or(serde_json::Value::Null);
    let before = rec.get("before_state");
    let undo_args = agent_core::gateway_approval::build_undo_for(tool, &args, before);
    let Some(undo_args) = undo_args else {
        return err_json(
            StatusCode::BAD_REQUEST,
            "not-undoable",
            "该工具/操作暂不支持自动撤销（无改前快照或无逆操作）",
        );
    };
    // 撤销是人工发起的纠正：直接执行（undo 参数已带 confirmed），全程审计。
    // 先执行逆操作，成功后才 mark_undone；失败记 UndoFailed 审计并返回 502，
    // 记录保持可撤销（可修正后重试）。
    let result = agent
        .call_tool_routed(tool, "default", &undo_args, &auth.allowed_ns.clone(), "", None)
        .await;
    let undo_args_summary: String = serde_json::to_string(&undo_args)
        .unwrap_or_default()
        .chars()
        .take(300)
        .collect();
    match result {
        Ok(text) => {
            // 逆操作已执行成功；必须成功标记撤销才算完成。失败后重读记录三态分类：
            // 并发已标记 → 409 already-undone；记录确实不存在 → 404 not-found；
            // 其余（读到未撤销或重读本身失败：存储/锁/SQL 不可用）→ 500 undo-mark-failed。
            // 均打 error 日志并记 UndoFailed 审计（带逆操作结果摘要与重读状态/原因，
            // 便于人工对账）；不得返回 200。
            let mark_result: Result<(), String> = match agent.approval_manager.sqlite_store() {
                Some(store) => match store.lock() {
                    Ok(g) => g.mark_undone(&approval_id, &format!("undo-ref:{}", approval_id)),
                    Err(e) => Err(format!("approval store lock unavailable: {}", e)),
                },
                None => Err("approval store unavailable".to_string()),
            };
            if let Err(e) = mark_result {
                let rec_after =
                    read_auto_approval_reread(agent.approval_manager.sqlite_store(), &approval_id);
                let (reread_kind, reread_reason) = match &rec_after {
                    ApprovalReread::Found(_) => ("found", String::new()),
                    ApprovalReread::Missing => ("missing", String::new()),
                    ApprovalReread::Unavailable(reason) => ("unavailable", reason.clone()),
                };
                let (status, code, msg) = classify_undo_mark_failure(rec_after);
                let undo_result_summary: String = text.chars().take(300).collect();
                tracing::error!(
                    approval_id = %approval_id,
                    tool = %tool,
                    undo_result = %undo_result_summary,
                    status = status.as_u16(),
                    code = code,
                    reread = reread_kind,
                    reread_reason = %reread_reason,
                    error = %e,
                    "逆操作已执行成功但标记撤销失败（需人工对账）"
                );
                agent
                    .audit_logger
                    .record_event(agent_core::audit::AuditEvent {
                        ts: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                        trace_id: agent_core::audit::new_trace_id(),
                        agent_id: auth.agent_id.clone(),
                        session_id: None,
                        event_type: agent_core::audit::AuditEventType::UndoFailed,
                        detail: format!(
                            "[undo-mark-failed] auto={} tool={} args={} 逆操作已执行成功但标记撤销失败（需人工对账） result={} err={} code={} reread={} reread_reason={}",
                            approval_id,
                            tool,
                            undo_args_summary,
                            undo_result_summary,
                            e.chars().take(300).collect::<String>(),
                            code,
                            reread_kind,
                            reread_reason.chars().take(300).collect::<String>()
                        ),
                    })
                    .await;
                return err_json(status, code, msg);
            }
            agent
                .audit_logger
                .record_event(agent_core::audit::AuditEvent {
                    ts: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                    trace_id: agent_core::audit::new_trace_id(),
                    agent_id: auth.agent_id.clone(),
                    session_id: None,
                    event_type: agent_core::audit::AuditEventType::UndoExecuted,
                    detail: format!(
                        "[undo] auto={} tool={} args={}",
                        approval_id, tool, undo_args_summary
                    ),
                })
                .await;
            Json(serde_json::json!({
                "ok": true, "undone": approval_id, "undo_args": undo_args, "result": text
            }))
            .into_response()
        }
        Err(e) => {
            agent
                .audit_logger
                .record_event(agent_core::audit::AuditEvent {
                    ts: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                    trace_id: agent_core::audit::new_trace_id(),
                    agent_id: auth.agent_id.clone(),
                    session_id: None,
                    event_type: agent_core::audit::AuditEventType::UndoFailed,
                    detail: format!(
                        "[undo-failed] auto={} tool={} args={} err={}",
                        approval_id,
                        tool,
                        undo_args_summary,
                        e.chars().take(300).collect::<String>()
                    ),
                })
                .await;
            err_json(StatusCode::BAD_GATEWAY, "undo-failed", &e)
        }
    }
}

#[cfg(test)]
mod tests {
    /// 预检必须在「tool 不能为空」之后、工具分级 / check_tool / create_request_for_session 之前。
    /// 不下手起假 AppState：test_support::build_state 的 agent 字段为 None，
    /// handle_tool_execute 在预检之前就返回 503；带完整 AgentCore 的假环境成本过高。
    /// 故用源码顺序断言锁定网关接线位置。
    fn strip_comment_lines(src: &str) -> String {
        src.lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn whitelist_arg_precheck_wired_before_approval() {
        const SOURCE: &str = include_str!("gateway.rs");
        let prod_owned = SOURCE
            .split(concat!("#[cfg(", "test)]"))
            .next()
            .expect("production part");
        let prod_stripped = strip_comment_lines(prod_owned);
        let prod = prod_stripped.as_str();
        let empty_check = prod
            .find(concat!("body.tool.trim()", ".is_empty()"))
            .expect("tool empty check");
        let precheck = prod
            .find(concat!("precheck_tool_args", "("))
            .expect("gateway must call precheck_tool_args");
        let check_tool = prod
            .find(concat!("check_tool", "("))
            .expect("check_tool call site");
        let judge = prod
            .find(concat!("judge_risk_with", "("))
            .expect("judge_risk_with call site");
        let approval = prod
            .find(concat!("create_request_for_session", "("))
            .expect("create_request_for_session call site");
        assert!(
            empty_check < precheck,
            "precheck must run after tool-empty check (empty={empty_check}, precheck={precheck})"
        );
        assert!(
            precheck < check_tool,
            "precheck must run before check_tool (precheck={precheck}, check_tool={check_tool})"
        );
        assert!(
            precheck < judge,
            "precheck must run before judge_risk_with (precheck={precheck}, judge={judge})"
        );
        assert!(
            precheck < approval,
            "precheck must run before create_request_for_session (precheck={precheck}, approval={approval})"
        );
        let window: String = prod[precheck..].chars().take(400).collect();
        assert!(
            window.contains(concat!("\"invalid-", "params\"")),
            "precheck failure must return invalid-params"
        );
    }

    #[test]
    fn normalized_plate_from_args_handles_array_and_whitespace() {
        assert_eq!(
            super::normalized_plate_from_args(&serde_json::json!({"plate":[" 苏B ","12345 "]})),
            Some("苏B12345".to_string())
        );
        assert_eq!(
            super::normalized_plate_from_args(&serde_json::json!({"plate":" 苏B12345 "})),
            Some("苏B12345".to_string())
        );
        assert_eq!(
            super::normalized_plate_from_args(&serde_json::json!({"plate":[]})),
            None
        );
        assert_eq!(
            super::normalized_plate_from_args(&serde_json::json!({})),
            None
        );
    }

    #[test]
    fn precheck_error_message_prefixes_field_paths() {
        let problems = vec![
            crate::arg_precheck::ArgProblem {
                field: "plate".to_string(),
                message: "车牌格式不正确：苏B1234。应为 省份简称加字母加 5 到 6 位字母数字，如 苏B12345".to_string(),
            },
            crate::arg_precheck::ArgProblem {
                field: "$".to_string(),
                message: "顶层缺参".to_string(),
            },
            crate::arg_precheck::ArgProblem {
                field: "plates[2]".to_string(),
                message: "参数含未还原的脱敏占位符（车牌1）".to_string(),
            },
        ];
        let msg = super::precheck_error_message(&problems);
        assert_eq!(
            msg,
            "[plate] 车牌格式不正确：苏B1234。应为 省份简称加字母加 5 到 6 位字母数字，如 苏B12345；顶层缺参；[plates[2]] 参数含未还原的脱敏占位符（车牌1）"
        );
    }

    // ── ADR-018 白名单快速通道接线与通知 ────────────────────────────────

    /// 假脱敏器：接线用例一律注入它，不触真实 privacy 映射；
    /// 真实脱敏只保留下方一条专门用例。
    fn fake_mask(text: &str) -> String {
        text.replace("苏B12345", "「车牌FAKE」")
    }

    fn notice_on_cfg() -> agent_core::gateway_approval::GatewayApprovalConfig {
        agent_core::gateway_approval::GatewayApprovalConfig {
            mode: "llm_auto".to_string(),
            whitelist_fastlane: true,
            fastlane_callers: vec!["u_admin01".to_string()],
            fastlane_notify: true,
            ..Default::default()
        }
    }

    fn notice_args() -> serde_json::Value {
        serde_json::json!({
            "action": "add",
            "plate": "苏B12345",
            "company_name": "示例环境科技有限公司",
            "waste_type": "示例废料SW00",
        })
    }

    #[test]
    fn whitelist_fastlane_decision_wired_before_judge() {
        const SOURCE: &str = include_str!("gateway.rs");
        let prod_owned = SOURCE
            .split(concat!("#[cfg(", "test)]"))
            .next()
            .expect("production part");
        let prod_stripped = strip_comment_lines(prod_owned);
        let prod = prod_stripped.as_str();
        let decide = prod
            .find(concat!("decide_whitelist_fastlane", "("))
            .expect("gateway must call decide_whitelist_fastlane");
        let judge = prod
            .find(concat!("judge_risk_with", "("))
            .expect("judge_risk_with call site");
        let auto_arm = prod
            .find(concat!("FastlaneDecision::", "Auto("))
            .expect("Auto arm");
        let human_arm = prod
            .find(concat!("FastlaneDecision::", "Human("))
            .expect("Human arm");
        let na_arm = prod
            .find(concat!("FastlaneDecision::", "NotApplicable"))
            .expect("NotApplicable arm");
        let rule_tag = prod
            .find(concat!("\"rule:whitelist-", "fastlane\""))
            .expect("deterministic verdict model tag");
        let red_guard = prod
            .find(concat!("check.level != Some(BlockLevel::", "Red)"))
            .expect("red level guard in entry branch");
        let gate_rel = prod[red_guard..]
            .find(concat!("llm_auto_", "enabled()"))
            .expect("llm_auto gate inside red-guarded entry branch");
        let llm_gate = red_guard + gate_rel;
        assert!(
            decide < judge,
            "fastlane decision must run before judge_risk_with (decide={decide}, judge={judge})"
        );
        assert!(
            decide < auto_arm && decide < human_arm && decide < na_arm,
            "all fastlane arms follow decide"
        );
        assert!(
            auto_arm < rule_tag && rule_tag < judge,
            "Auto arm constructs deterministic verdict before judge path (auto={auto_arm}, tag={rule_tag}, judge={judge})"
        );
        assert!(
            human_arm < judge && na_arm < judge,
            "Human/NotApplicable arms precede judge block"
        );
        assert!(
            llm_gate < decide,
            "fastlane sits inside the existing llm_auto entry branch (gate={llm_gate}, decide={decide})"
        );
        assert!(
            prod.contains(concat!("check.level != Some(BlockLevel::", "Red)")),
            "Red level still bypasses the llm_auto branch"
        );
        // 总开关关闭时：NotApplicable 臂不提前返回，随后进入原 judge 代码
        let skip_guard = prod
            .find(concat!("!skip_judge_", "for_human"))
            .expect("NotApplicable must fall through into original judge");
        assert!(
            decide < skip_guard && skip_guard < judge,
            "NotApplicable falls through to unchanged judge block (decide={decide}, guard={skip_guard}, judge={judge})"
        );
        assert!(
            prod.contains(concat!("if !skip_judge_for_human && ", "in_auto_zone")),
            "judge block must stay guarded by in_auto_zone"
        );
        assert!(
            !prod.contains(concat!("verdict.model == \"rule:whitelist-", "fastlane\"")),
            "fastlane notification control flow must use an explicit parameter, not display model string"
        );
        let calls: Vec<usize> = prod
            .match_indices(concat!("execute_auto_approved", "("))
            .map(|(i, _)| i)
            .filter(|&i| !prod[..i].ends_with("fn "))
            .collect();
        assert_eq!(
            calls.len(),
            2,
            "two execute_auto_approved call sites expected (definition excluded), got {}",
            calls.len()
        );
        let arg_after_verdict = |start: usize| -> bool {
            let end = prod[start..]
                .find(".await")
                .map(|e| start + e)
                .expect("execute_auto_approved call await");
            let slice = strip_comment_lines(&prod[start..end]);
            let vpos = slice.find("verdict,").expect("verdict argument");
            let tail = slice[vpos + "verdict,".len()..].trim_start();
            let word: String = tail.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
            match word.as_str() {
                "true" => true,
                "false" => false,
                other => panic!("unexpected fastlane_notice argument: {other}"),
            }
        };
        let args: Vec<bool> = calls.iter().map(|&c| arg_after_verdict(c)).collect();
        assert_eq!(
            args.iter().filter(|b| **b).count(),
            1,
            "exactly one call must pass true"
        );
        assert_eq!(
            args.iter().filter(|b| !**b).count(),
            1,
            "exactly one call must pass false"
        );
        let true_call = calls[args.iter().position(|b| *b).expect("true call")];
        let false_call = calls[args.iter().position(|b| !*b).expect("false call")];
        let true_ctx_start = prod[..true_call]
            .rfind(concat!("FastlaneDecision::", "Auto("))
            .expect("true call must be in FastlaneDecision::Auto arm");
        assert!(
            !prod[true_ctx_start..true_call].contains("judge_risk_with("),
            "true call must be inside FastlaneDecision::Auto branch before judge"
        );
        let judge_idx = prod
            .find(concat!("judge_risk_with", "("))
            .expect("judge_risk_with call site");
        assert!(
            judge_idx < false_call,
            "false call must be after judge_risk_with (judge={judge_idx}, call={false_call})"
        );
        let false_window = &prod[false_call.saturating_sub(800)..false_call];
        assert!(
            false_window.contains(concat!("judge_risk_with", "(")),
            "false call context window must include judge_risk_with"
        );
        assert!(
            false_window.contains("if verdict.auto"),
            "false call context window must be the judge auto-approved branch"
        );
    }

    #[test]
    fn undo_precondition_pure_function_branches() {
        let ok_rec = serde_json::json!({
            "approval_id": "auto_ok",
            "undone_by": null,
            "executed_at": 1700000000.0,
            "executed": true
        });
        assert_eq!(super::check_auto_write_undo(&ok_rec, false), Ok(()));

        let not_exec = serde_json::json!({
            "approval_id": "auto_noexec",
            "undone_by": null,
            "executed_at": null,
            "executed": false
        });
        assert_eq!(
            super::check_auto_write_undo(&not_exec, false),
            Err((
                axum::http::StatusCode::CONFLICT,
                "not-executed",
                "该操作尚未执行成功，无法撤销"
            ))
        );

        let undone = serde_json::json!({
            "approval_id": "auto_done",
            "undone_by": "undo-ref:auto_done",
            "executed_at": 1700000000.0,
            "executed": true
        });
        assert_eq!(
            super::check_auto_write_undo(&undone, false),
            Err((
                axum::http::StatusCode::CONFLICT,
                "already-undone",
                "该操作已被撤销过"
            ))
        );

        assert_eq!(
            super::check_auto_write_undo(&ok_rec, true),
            Err((
                axum::http::StatusCode::CONFLICT,
                "undo-in-progress",
                "该操作正在撤销中，请稍后重试"
            ))
        );
    }

    /// A1：旧记录只写过 response_json（无 executed_at）也要能通过撤销前置校验。
    #[test]
    fn undo_precondition_accepts_legacy_response_only_record() {
        let store = agent_core::approval_store::ApprovalStore::open_memory().unwrap();
        store
            .insert_auto_approval(
                "auto_legacy_resp_1",
                "gateway/u_test01",
                "示例同事",
                "manage_whitelist",
                r#"{"action":"add","plate":"苏B12345"}"#,
                "规则快速通道",
                "{}",
                Some(r#"{"before":true}"#),
            )
            .unwrap();
        store
            .set_auto_response("auto_legacy_resp_1", r#"{"ok":true}"#)
            .unwrap();
        let rec = store
            .get_auto_approval("auto_legacy_resp_1")
            .expect("应取到记录");
        assert_eq!(
            rec.get("executed_at"),
            Some(&serde_json::Value::Null),
            "旧记录无 executed_at: {}",
            rec
        );
        assert_eq!(
            rec.get("executed").and_then(|v| v.as_bool()),
            Some(true),
            "旧记录 response 非空应视为执行成功过: {}",
            rec
        );
        assert_eq!(
            super::check_auto_write_undo(&rec, false),
            Ok(()),
            "旧记录只写 response 也应放行撤销"
        );
    }

    /// A-1（r16 v3）：JSON-RPC Ok 的文本载荷里 isError 真 / success 假视为工具级失败；
    /// success 真与非 JSON 文本不算失败。
    #[test]
    fn auto_write_result_indicates_failure_classifies_payloads() {
        assert!(
            super::auto_write_result_indicates_failure(r#"{"isError":true,"message":"失败"}"#),
            "isError=true 应判工具级失败"
        );
        assert!(
            super::auto_write_result_indicates_failure(r#"{"success":false,"error":"失败"}"#),
            "success=false 应判工具级失败"
        );
        assert!(
            !super::auto_write_result_indicates_failure(r#"{"success":true,"total":1}"#),
            "success=true 不应判失败"
        );
        assert!(
            !super::auto_write_result_indicates_failure("纯文本成功回执"),
            "非 JSON 文本不判失败"
        );
    }

    /// A-1（r16 v4）：工具级失败载荷的通知按 Failure 发出（带执行号、不带撤销路径），
    /// 成功载荷与非 JSON 文本仍按 Success 发出（带撤销路径）。
    #[test]
    fn auto_write_notice_outcome_classifies_tool_failure_payload() {
        let fail = super::auto_write_notice_outcome(
            r#"{"isError":true,"message":"工具级失败"}"#,
            "auto_notice_fail1".to_string(),
            Some("ex_notice_fail1".to_string()),
        );
        assert_eq!(
            fail,
            super::NoticeOutcome::Failure {
                approval_id: "auto_notice_fail1".to_string(),
                execution_id: Some("ex_notice_fail1".to_string()),
            },
            "isError=true 载荷应发 Failure 且带执行号，不带撤销路径"
        );
        let fail_success_false = super::auto_write_notice_outcome(
            r#"{"success":false,"error":"失败"}"#,
            "auto_notice_fail2".to_string(),
            Some("ex_notice_fail2".to_string()),
        );
        assert_eq!(
            fail_success_false,
            super::NoticeOutcome::Failure {
                approval_id: "auto_notice_fail2".to_string(),
                execution_id: Some("ex_notice_fail2".to_string()),
            },
            "success=false 载荷应发 Failure 且带执行号，不带撤销路径"
        );
        let ok = super::auto_write_notice_outcome(
            r#"{"success":true,"total":1}"#,
            "auto_notice_ok".to_string(),
            Some("ex_notice_ok".to_string()),
        );
        assert_eq!(
            ok,
            super::NoticeOutcome::Success {
                approval_id: "auto_notice_ok".to_string(),
                undo_path: Some("/api/tool/auto-writes/auto_notice_ok/undo".to_string()),
            },
            "成功载荷应发 Success 并带撤销路径"
        );
        let plain = super::auto_write_notice_outcome(
            "纯文本成功回执",
            "auto_notice_plain".to_string(),
            None,
        );
        assert_eq!(
            plain,
            super::NoticeOutcome::Success {
                approval_id: "auto_notice_plain".to_string(),
                undo_path: Some("/api/tool/auto-writes/auto_notice_plain/undo".to_string()),
            },
            "非 JSON 文本应发 Success 并带撤销路径"
        );
    }

    /// A-1（r16 v3）：工具级失败载荷只告警不落库，记录保持 executed=false（不可撤销）。
    #[test]
    fn auto_write_result_failure_payload_leaves_executed_false() {
        let store = agent_core::approval_store::ApprovalStore::open_memory().unwrap();
        store
            .insert_auto_approval(
                "auto_tool_fail_1",
                "gateway/u_test01",
                "示例同事",
                "manage_whitelist",
                r#"{"action":"add","plate":"苏B12345"}"#,
                "规则快速通道",
                "{}",
                Some(r#"{"before":true}"#),
            )
            .unwrap();
        super::record_auto_write_result(
            &store,
            "auto_tool_fail_1",
            "manage_whitelist",
            r#"{"isError":true,"message":"工具级失败"}"#,
        );
        let rec = store
            .get_auto_approval("auto_tool_fail_1")
            .expect("应取到记录");
        assert_eq!(
            rec.get("executed").and_then(|v| v.as_bool()),
            Some(false),
            "只走失败分支时 executed 必须仍为 false: {}",
            rec
        );
        assert!(
            rec.get("executed_at").map_or(true, |v| v.is_null()),
            "失败分支不得写 executed_at: {}",
            rec
        );
        let listed = store.list_auto_approvals(10);
        let row = listed
            .iter()
            .find(|r| r.get("approval_id").and_then(|v| v.as_str()) == Some("auto_tool_fail_1"))
            .expect("列表应包含记录");
        assert!(
            row.get("response").map_or(true, |v| v.is_null()),
            "失败分支不得写 response_json: {}",
            row
        );
    }

    /// A-2（r16 v3/v4）：mark_undone 失败后按重读三态分类：并发已标记 409、
    /// 记录确实不存在 404、其余（读到未撤销或读不到）一律 500 undo-mark-failed。
    #[test]
    fn classify_undo_mark_failure_three_branches() {
        let undone = serde_json::json!({"approval_id": "auto_x", "undone_by": "undo-ref:auto_x"});
        assert_eq!(
            super::classify_undo_mark_failure(super::ApprovalReread::Found(undone)),
            (
                axum::http::StatusCode::CONFLICT,
                "already-undone",
                "该操作已被撤销过"
            ),
            "重读发现 undone_by 有值应返回 409 already-undone"
        );
        assert_eq!(
            super::classify_undo_mark_failure(super::ApprovalReread::Missing),
            (
                axum::http::StatusCode::NOT_FOUND,
                "not-found",
                "自动批准记录不存在"
            ),
            "重读确认记录不存在应返回 404 not-found"
        );
        let still = serde_json::json!({"approval_id": "auto_y", "undone_by": null});
        let (status, code, _) =
            super::classify_undo_mark_failure(super::ApprovalReread::Found(still));
        assert_eq!(
            (status, code),
            (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "undo-mark-failed"
            ),
            "读到记录但 undone_by 为空应返回 500 undo-mark-failed"
        );
        let (status, code, _) = super::classify_undo_mark_failure(
            super::ApprovalReread::Unavailable("approval store lock unavailable".to_string()),
        );
        assert_eq!(
            (status, code),
            (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "undo-mark-failed"
            ),
            "重读本身失败（存储/锁/SQL 不可用）必须返回 500 undo-mark-failed，不得判 404"
        );
    }

    /// A-2（r16 v4）：三态重读 helper 在拿不到存储时产出 Unavailable（不是 Missing），
    /// 存储可用时区分 Found 与 Missing。
    #[test]
    fn read_auto_approval_reread_distinguishes_unavailable_from_missing() {
        assert!(
            matches!(
                super::read_auto_approval_reread(None, "auto_absent"),
                super::ApprovalReread::Unavailable(_)
            ),
            "拿不到存储必须产出 Unavailable，不得产出 Missing"
        );

        let store = std::sync::Arc::new(std::sync::Mutex::new(
            agent_core::approval_store::ApprovalStore::open_memory().unwrap(),
        ));
        {
            let guard = store.lock().unwrap();
            guard
                .insert_auto_approval(
                    "auto_reread_found",
                    "gateway/u_test01",
                    "示例同事",
                    "manage_whitelist",
                    r#"{"action":"add","plate":"苏B12345"}"#,
                    "规则快速通道",
                    "{}",
                    Some(r#"{"before":true}"#),
                )
                .unwrap();
        }
        assert!(
            matches!(
                super::read_auto_approval_reread(Some(&store), "auto_reread_found"),
                super::ApprovalReread::Found(_)
            ),
            "存储可用且记录存在应产出 Found"
        );
        assert!(
            matches!(
                super::read_auto_approval_reread(Some(&store), "auto_reread_absent"),
                super::ApprovalReread::Missing
            ),
            "存储可用且记录不存在应产出 Missing"
        );
    }

    /// 2026-12-17 补覆盖缺口：Mutex<ApprovalStore> 锁中毒时 read_auto_approval_reread 必须归 Unavailable
    /// （理由指向锁不可用），classify_undo_mark_failure 落 500 undo-mark-failed，不得把中毒
    /// 当成 Missing 判 404；同时锁内即使有记录也不得用 into_inner() 吞毒恢复。
    #[test]
    fn read_auto_approval_reread_poisoned_lock_is_unavailable_not_missing() {
        let store = std::sync::Arc::new(std::sync::Mutex::new(
            agent_core::approval_store::ApprovalStore::open_memory().unwrap(),
        ));
        {
            let guard = store.lock().unwrap();
            guard
                .insert_auto_approval(
                    "auto_poison_seed",
                    "gateway/u_test01",
                    "示例同事",
                    "manage_whitelist",
                    r#"{"action":"add","plate":"苏B12345"}"#,
                    "规则快速通道",
                    "{}",
                    Some(r#"{"before":true}"#),
                )
                .unwrap();
        }
        let poison_target = std::sync::Arc::clone(&store);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = poison_target.lock().unwrap();
            panic!("intentional poison for reread test");
        }));
        assert!(panicked.is_err(), "夹具应通过持锁 panic 使互斥锁中毒");
        assert!(store.is_poisoned(), "互斥锁应已处于中毒状态");

        let reread = super::read_auto_approval_reread(Some(&store), "auto_poison_seed");
        match &reread {
            super::ApprovalReread::Unavailable(reason) => {
                assert!(
                    reason.contains("approval store lock unavailable"),
                    "Unavailable 理由应指向锁不可用，实际: {reason}"
                );
            }
            other => panic!(
                "锁中毒必须归 Unavailable（不得把中毒当 Missing/Found），实际: {other:?}"
            ),
        }
        let (status, code, msg) = super::classify_undo_mark_failure(reread);
        assert_eq!(
            (status, code),
            (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "undo-mark-failed"
            ),
            "锁中毒重读应分类为 500 undo-mark-failed"
        );
        assert!(
            msg.contains("人工对账"),
            "undo-mark-failed 文案应提示人工对账，实际: {msg}"
        );

        // 源码断言：read_auto_approval_reread 的生产实现不得用 into_inner() 吞毒恢复。
        const SOURCE: &str = include_str!("gateway.rs");
        let prod = SOURCE
            .split(concat!("#[cfg(", "test)]"))
            .next()
            .expect("production part");
        let start = prod
            .find(concat!("fn read_auto_approval_reread", "("))
            .expect("read_auto_approval_reread definition");
        let after = &prod[start..];
        let end = after
            .find("\n}\r\n")
            .or_else(|| after.find("\n}\n"))
            .expect("read_auto_approval_reread body end");
        let body = &after[..end];
        assert!(
            !body.contains("into_inner"),
            "read_auto_approval_reread 不得用 into_inner() 吞掉锁中毒恢复: {body}"
        );
    }

    /// 2026-12-17 补覆盖缺口：try_get_auto_approval 遇 SQL 出错必须返回 Err（带 get_auto_approval 前缀，
    /// 不吞成 Ok(None)）；经 read_auto_approval_reread 消费后归 Unavailable，分类落 500 undo-mark-failed。
    #[test]
    fn read_auto_approval_reread_sql_error_is_unavailable() {
        let path = std::env::temp_dir().join(format!(
            "reread_sql_err_{}_{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_file(&path);
        let p = path.to_string_lossy().to_string();
        let store = std::sync::Arc::new(std::sync::Mutex::new(
            agent_core::approval_store::ApprovalStore::open(&p)
                .expect("文件库应可打开并初始化 schema"),
        ));
        {
            let conn = rusqlite::Connection::open(&path).expect("第二条连接应可打开同一文件库");
            conn.execute_batch("DROP TABLE approvals;")
                .expect("第二条连接删表应成功（构造 SQL 错误）");
        }

        let err = store
            .lock()
            .expect("未中毒互斥锁应可获取")
            .try_get_auto_approval("auto_sql_err_1")
            .expect_err("approvals 表缺失时 try_get_auto_approval 必须返回 Err 而不是 Ok(None)");
        assert!(
            err.contains("get_auto_approval"),
            "Err 文案应带 get_auto_approval 前缀: {err}"
        );
        assert!(
            err.contains("no such table") && err.contains("approvals"),
            "Err 文案应带底层 SQL 信息（no such table: approvals）: {err}"
        );

        let reread = super::read_auto_approval_reread(Some(&store), "auto_sql_err_1");
        match &reread {
            super::ApprovalReread::Unavailable(reason) => {
                assert_eq!(
                    reason, &err,
                    "read_auto_approval_reread 应原样透传 try_get_auto_approval 的 Err 文案"
                );
                assert!(
                    reason.contains("get_auto_approval") && reason.contains("approvals"),
                    "Unavailable 理由应带 SQL 错误信息: {reason}"
                );
            }
            other => panic!(
                "SQL 出错必须归 Unavailable（不得当成 Missing/Found），实际: {other:?}"
            ),
        }
        let (status, code, msg) = super::classify_undo_mark_failure(reread);
        assert_eq!(
            (status, code),
            (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "undo-mark-failed"
            ),
            "SQL 出错重读应分类为 500 undo-mark-failed"
        );
        assert!(
            msg.contains("人工对账"),
            "undo-mark-failed 文案应提示人工对账，实际: {msg}"
        );
        drop(store);
        let _ = std::fs::remove_file(&path);
    }

    fn pending_for_test(
        session_id: &str,
        execution_id: Option<&str>,
    ) -> agent_core::approval::PendingApproval {
        agent_core::approval::PendingApproval {
            approval_id: "ap_custom_1".to_string(),
            tool_name: "manage_whitelist".to_string(),
            arguments: notice_args(),
            description: "测试".to_string(),
            approver_id: "dashboard-admin".to_string(),
            requester_id: "u_admin01".to_string(),
            status: agent_core::approval::ApprovalStatus::Pending,
            created_at: 0.0,
            operation_hash: "hash_custom_1".to_string(),
            session_id: session_id.to_string(),
            allowed_ns: None,
            execution_id: execution_id.map(str::to_string),
        }
    }

    #[test]
    fn rejected_gateway_approval_custom_session_id_notifies() {
        let cfg = notice_on_cfg();
        // 自定义 session_id + execution_id：带执行号即恢复执行，驳回会通知
        let mut p = pending_for_test("partner/custom-session", Some("ex_custom_1"));
        assert!(
            crate::handlers::approval::should_resume_gateway_approval(&p),
            "带 execution_id 的网关审批单批准后应恢复执行"
        );
        assert!(crate::handlers::approval::is_gateway_approval_notice(&p));
        assert!(
            crate::handlers::approval::should_notify_approval_result(&p, &cfg),
            "自定义 session_id 的网关审批单被驳回后也应触发通知"
        );

        // session_id 以 gateway/ 开头且 execution_id=None（补列前旧单形态）：前缀回退仍恢复执行，通知为真
        p.session_id = "gateway/u_test01".to_string();
        p.execution_id = None;
        assert!(crate::handlers::approval::should_resume_gateway_approval(&p));
        assert!(crate::handlers::approval::is_gateway_approval_notice(&p));
        assert!(crate::handlers::approval::should_notify_approval_result(&p, &cfg));

        // 两者都没有的普通审批单：两个判据都为假
        p.session_id = "chat/session".to_string();
        p.execution_id = None;
        assert!(!crate::handlers::approval::should_resume_gateway_approval(&p));
        assert!(!crate::handlers::approval::is_gateway_approval_notice(&p));
        assert!(!crate::handlers::approval::should_notify_approval_result(&p, &cfg));

        // 总开关关闭时不通知
        let mut off = cfg.clone();
        off.whitelist_fastlane = false;
        p.session_id = "gateway/u_test01".to_string();
        p.execution_id = Some("ex_custom_1".to_string());
        assert!(!crate::handlers::approval::should_notify_approval_result(&p, &off));
    }

    /// R4-1 审批结果通知五条件逐一翻假：总开关 / mode / 调用方名单 / 白名单工具 / 网关链路。
    #[test]
    fn approval_result_notice_requires_all_five_conditions() {
        let cfg = notice_on_cfg();
        let base = pending_for_test("gateway/u_test01", Some("ex_1"));
        assert!(crate::handlers::approval::should_notify_approval_result(&base, &cfg));

        let mut human_all = cfg.clone();
        human_all.mode = "human_all".to_string();
        assert!(!crate::handlers::approval::should_notify_approval_result(&base, &human_all));

        let mut other_caller = cfg.clone();
        other_caller.fastlane_callers = vec!["u_other".to_string()];
        assert!(!crate::handlers::approval::should_notify_approval_result(&base, &other_caller));

        let mut wildcard = cfg.clone();
        wildcard.fastlane_callers = vec!["*_u_admin01".to_string()];
        let mut wild_p = base.clone();
        wild_p.requester_id = "管理员_u_admin01".to_string();
        assert!(crate::handlers::approval::should_notify_approval_result(&wild_p, &wildcard));

        let mut off = cfg.clone();
        off.whitelist_fastlane = false;
        assert!(!crate::handlers::approval::should_notify_approval_result(&base, &off));

        let mut non_whitelist = base.clone();
        non_whitelist.tool_name = "query_entrance".to_string();
        assert!(!crate::handlers::approval::should_notify_approval_result(&non_whitelist, &cfg));

        let mut non_gateway = base.clone();
        non_gateway.session_id = "chat/session".to_string();
        non_gateway.execution_id = None;
        assert!(!crate::handlers::approval::should_notify_approval_result(&non_gateway, &cfg));
    }

    /// 真实 SQLite 审批权威表往返：网关单的 execution_id 与 allowed_ns 落库并在
    /// hydrate_from_record 原样还原；恢复执行判据与驳回通知判据都为真。
    #[tokio::test]
    async fn hydrated_gateway_approval_keeps_resume_and_rejected_notice() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "fastlane_r3_hydrate_{}_{}",
            std::process::id(),
            stamp
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let db_path = dir.join("checkpoints.db").to_string_lossy().to_string();
        let approval_id;
        {
            let store = agent_core::approval_store::ApprovalStore::open(&db_path)
                .expect("open temp approvals sqlite");
            let am = agent_core::approval::ApprovalManager::new_with_sqlite(Some(store), None);
            approval_id = am
                .create_request_for_session(
                    "manage_whitelist",
                    &notice_args(),
                    "R3 hydrate 测试",
                    "dashboard-admin",
                    "u_test01",
                    "gateway/u_test01",
                    Some(vec!["agent/u_test01".to_string()]),
                    Some("ex_gateway_before_restart".to_string()),
                )
                .await;
            let before = am
                .get_pending(&approval_id)
                .await
                .expect("pending before reopen");
            assert_eq!(
                before.execution_id.as_deref(),
                Some("ex_gateway_before_restart")
            );
        }
        let hydrated = {
            let store2 = agent_core::approval_store::ApprovalStore::open(&db_path)
                .expect("reopen temp approvals sqlite");
            let am2 = agent_core::approval::ApprovalManager::new_with_sqlite(Some(store2), None);
            am2.get_pending(&approval_id)
                .await
                .expect("hydrated pending after reopen")
        };
        assert_eq!(
            hydrated.execution_id.as_deref(),
            Some("ex_gateway_before_restart"),
            "execution_id 已落库并在 hydrate 还原"
        );
        assert_eq!(hydrated.session_id, "gateway/u_test01", "session_id 已落库并保留");
        assert_eq!(
            hydrated.allowed_ns,
            Some(vec!["agent/u_test01".to_string()]),
            "allowed_ns 已落库并在 hydrate 还原"
        );
        assert!(
            crate::handlers::approval::should_resume_gateway_approval(&hydrated),
            "重启后批准仍应进入恢复执行"
        );
        assert!(crate::handlers::approval::is_gateway_approval_notice(&hydrated));
        let mut cfg = notice_on_cfg();
        cfg.fastlane_callers = vec!["u_test01".to_string()];
        assert!(
            crate::handlers::approval::should_notify_approval_result(&hydrated, &cfg),
            "重启后驳回仍应通知原调用方"
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            !dir.exists(),
            "临时目录应在 sqlite 连接释放后被清理: {}",
            dir.display()
        );
    }

    /// 源码接线断言：批准分支与驳回分支都引用同一个审批结果通知谓词和同一个发送函数。
    /// 只锁接线，不验证运行时行为。
    #[test]
    fn human_fallback_notification_hooked_in_approval_respond() {
        const APPROVAL_SRC: &str = include_str!("approval.rs");
        let prod = strip_comment_lines(APPROVAL_SRC);
        // 1 处定义加 2 处调用（批准分支、驳回分支）。
        let pred_calls = prod
            .matches("should_notify_approval_result(")
            .count();
        assert!(
            pred_calls >= 3,
            "approved and rejected branches must both use the shared result-notice predicate (count={pred_calls})"
        );
        let send_calls = prod
            .matches("spawn_whitelist_result_notice(")
            .count();
        assert!(
            send_calls >= 2,
            "approved and rejected branches must both use the shared send function (count={send_calls})"
        );
    }

    /// 行为断言：失败日志文本经过真实脱敏入口。全局脱敏开启时合成车牌不出现；
    /// 被关闭时回退原文（与通知正文同一语义）。测试构建只写临时目录。
    #[test]
    fn redacted_error_log_text_masks_synthetic_plate_when_enabled() {
        let out = super::redacted_error_log_text("写入失败 苏B12345");
        if agent_core::privacy::disabled() {
            assert!(out.contains("苏B12345"), "全局脱敏关闭时应回退原文: {out}");
        } else {
            assert!(!out.contains("苏B12345"), "失败日志文本不得含合成车牌: {out}");
            assert!(out.contains("「车牌"), "车牌应替换为脱敏占位符: {out}");
        }
    }

    /// 行为断言：失败日志文本经过脱敏入口并截断到 500 字符（与全局脱敏开关无关的截断部分）。
    #[test]
    fn redacted_error_log_text_truncates_to_500_chars() {
        let long = "误".repeat(1200);
        assert_eq!(super::redacted_error_log_text(&long).chars().count(), 500);
        let short = "执行被拒绝";
        assert_eq!(super::redacted_error_log_text(short), short);
    }

    #[test]
    fn failure_notice_is_generic_without_undo_path() {
        let args = notice_args();
        let with_exec = super::NoticeOutcome::Failure {
            approval_id: "auto_r4_2_manage_whitelist".to_string(),
            execution_id: Some("ex_r4_2_123".to_string()),
        };
        let notice = super::build_whitelist_notice_with("u_admin01", &args, &with_exec, fake_mask);
        let sent = format!("{}\n{}", notice.title, notice.body);
        assert!(!sent.contains("/undo"), "失败通知不得带 undo 路径: {sent}");
        assert!(
            sent.contains("auto_r4_2_manage_whitelist"),
            "失败通知含 approval_id: {sent}"
        );
        assert!(
            sent.contains("执行号") && sent.contains("ex_r4_2_123"),
            "带执行号时正文含执行号: {sent}"
        );
        assert!(sent.contains("失败：执行未完成"), "含通用失败文案: {sent}");
        assert!(
            sent.contains("如数据状态存疑，请联系管理员凭 approval_id 核对或撤销"),
            "含人工核对文案: {sent}"
        );
        let no_exec = super::NoticeOutcome::Failure {
            approval_id: "auto_r4_2_no_exec".to_string(),
            execution_id: None,
        };
        let notice2 = super::build_whitelist_notice_with("u_admin01", &args, &no_exec, fake_mask);
        let sent2 = format!("{}\n{}", notice2.title, notice2.body);
        assert!(!sent2.contains("执行号"), "无执行号时正文不含执行号字样: {sent2}");
        assert!(sent2.contains("auto_r4_2_no_exec"));
        assert!(!sent2.contains("/undo"));
    }

    /// 源码接线断言（不是行为测试，也不做花括号配对）：两处失败日志各自位于功能开启
    /// 条件的块内，且日志调用用到 redacted_error_log_text。按「日志之后到发送函数之间」
    /// 定位，不依赖首个 tracing::error! 出现在哪里。它是粗粒度的接线检查，防不住兄弟块
    /// 与大规模重排。脱敏与截断的行为由上面两个纯函数用例覆盖。
    #[test]
    fn failure_log_wiring_inside_notice_gate_source_assertion() {
        const GW_SRC: &str = include_str!("gateway.rs");
        let gw_prod = strip_comment_lines(
            GW_SRC
                .split(concat!("#[cfg(", "test)]"))
                .next()
                .expect("gateway production part"),
        );
        let send = concat!("spawn_whitelist_result_notice", "(");
        // 日志必须还在门控块内部：从门控那一行到日志之间，左花括号多于右花括号。
        fn inside_gate(prod: &str, log_at: usize, gate: &str) -> bool {
            match prod[..log_at].rfind(gate) {
                Some(g) => {
                    let between = &prod[g..log_at];
                    between.matches('{').count() > between.matches('}').count()
                }
                None => false,
            }
        }
        let wired = gw_prod.match_indices("tracing::error!").any(|(log_at, _)| {
            gw_prod[log_at..].find(send).is_some_and(|rel| {
                let seg = &gw_prod[log_at..log_at + rel + send.len()];
                seg.contains("redacted_error_log_text")
                    && inside_gate(&gw_prod, log_at, concat!("if fastlane_", "notice {"))
            })
        });
        assert!(
            wired,
            "gateway failure log must sit inside the if fastlane_notice block and use redacted_error_log_text"
        );
        const APPROVAL_SRC: &str = include_str!("approval.rs");
        let ap_prod = strip_comment_lines(APPROVAL_SRC);
        let n_wired = ap_prod.match_indices("tracing::error!").any(|(log_at, _)| {
            ap_prod[log_at..].find(send).is_some_and(|rel| {
                let seg = &ap_prod[log_at..log_at + rel + send.len()];
                seg.contains("redacted_error_log_text") && inside_gate(&ap_prod, log_at, "if notify_result {")
            })
        });
        assert!(
            n_wired,
            "approval failure log must sit inside the if notify_result block and use redacted_error_log_text"
        );
    }

    #[test]
    fn notice_limiter_caps_in_flight_and_releases_on_drop() {
        let lim = super::NoticeLimiter::new(2);
        let p1 = lim.try_acquire().expect("1st slot");
        let p2 = lim.try_acquire().expect("2nd slot");
        assert!(lim.try_acquire().is_none(), "limit 2 must reject 3rd in-flight");
        drop(p1);
        let p3 = lim.try_acquire().expect("released slot can be acquired again");
        drop((p2, p3));
        let p4 = lim.try_acquire().expect("all permits released after drop");
        drop(p4);
        const SRC: &str = include_str!("gateway.rs");
        let prod = strip_comment_lines(SRC.split(concat!("#[cfg(", "test)]")).next().unwrap());
        assert!(
            prod.contains(concat!("FASTLANE_NOTICE_LIMITER", ".try_acquire()")),
            "production spawn path must use the static in-flight limiter"
        );
    }

    #[test]
    fn gateway_reachable_action_variants_never_reach_fastlane_auto() {
        let cfg = agent_core::gateway_approval::GatewayApprovalConfig {
            mode: "llm_auto".to_string(),
            whitelist_fastlane: true,
            fastlane_callers: vec!["u_admin01".to_string()],
            fastlane_notify: true,
            ..Default::default()
        };
        let policy = agent_core::gateway_approval::AutoPolicy::from_config(&cfg);
        let base = serde_json::json!({
            "plate": "苏B12345",
            "company_name": "示例环境科技有限公司",
            "waste_type": "示例废料SW00",
        });
        let with_action = |action: serde_json::Value| {
            let mut v = base.clone();
            v["action"] = action;
            v
        };
        // 真实可达链路由 precheck_tool_args + AutoPolicy::in_auto_zone 把关：
        // - 数组 action（["add"]/["ADD"]）：in_auto_zone 只读 as_str → 假（["ADD"] 也被 precheck 拒）；
        // - 大写 "ADD"：precheck 拒（合法动作只认小写）；
        // - 带空白且大写 " Add "：precheck 归一化 trim 后为 "Add" 仍非白名单 → 拒；
        // - 带空白小写 " add "：precheck trim 后通过，但 in_auto_zone 对含空白小写串不在动作名单 → 假。
        let cases = [
            (with_action(serde_json::json!(["add"])), "array lowercase"),
            (with_action(serde_json::json!(["ADD"])), "array uppercase"),
            (with_action(serde_json::json!("ADD")), "uppercase"),
            (with_action(serde_json::json!(" Add ")), "spaced capital"),
            (with_action(serde_json::json!(" add ")), "spaced lowercase"),
        ];
        for (args, label) in cases {
            let precheck_ok = crate::arg_precheck::precheck_tool_args("manage_whitelist", &args).is_ok();
            let in_zone = policy.in_auto_zone("manage_whitelist", &args);
            let decision = agent_core::gateway_approval::decide_whitelist_fastlane(
                "manage_whitelist",
                &args,
                "u_admin01",
                &cfg,
                in_zone,
                0,
                false,
            );
            assert!(
                !(precheck_ok && in_zone
                    && matches!(decision, agent_core::gateway_approval::FastlaneDecision::Auto(_))),
                "{label} 不得在真实链路到达 Auto"
            );
            assert!(
                !precheck_ok || !in_zone,
                "{label} 必须至少被 precheck 或 in_auto_zone 拦下: precheck_ok={precheck_ok} in_zone={in_zone}"
            );
        }
    }

    #[tokio::test]
    async fn whitelist_notice_masks_plate_and_includes_reference() {
        let args = notice_args();
        let ok = super::NoticeOutcome::Success {
            approval_id: "auto_1_manage_whitelist_deadbeef".to_string(),
            undo_path: Some("/api/tool/auto-writes/auto_1_manage_whitelist_deadbeef/undo".to_string()),
        };
        let notice = super::build_whitelist_notice_with("u_admin01", &args, &ok, fake_mask);
        let sent_text = format!("{}\n{}", notice.title, notice.body);
        assert!(
            !sent_text.contains("苏B12345"),
            "合成车牌不得出现在发送文本里: {sent_text}"
        );
        assert!(
            sent_text.contains("「车牌"),
            "车牌应替换为脱敏占位符: {sent_text}"
        );
        assert!(notice.body.contains("add"), "正文含动作: {}", notice.body);
        assert!(notice.body.contains("成功"), "正文含结果: {}", notice.body);
        assert!(
            notice.body.contains("/api/tool/auto-writes/auto_1_manage_whitelist_deadbeef/undo"),
            "成功通知含 undo 路径: {}",
            notice.body
        );
        assert!(
            notice.body.contains("auto_1_manage_whitelist_deadbeef"),
            "成功通知含 approval_id: {}",
            notice.body
        );
        assert_eq!(notice.to, "u_admin01");

        let rejected = super::build_whitelist_notice_with(
            "u_admin01",
            &args,
            &super::NoticeOutcome::Rejected {
                approval_id: "ap_reject_1".to_string(),
                reason: Some("疑似批量操作".to_string()),
            },
            fake_mask,
        );
        assert!(rejected.body.contains("审批被驳回"), "{}", rejected.body);
        assert!(rejected.body.contains("疑似批量操作"), "{}", rejected.body);
        assert!(rejected.body.contains("ap_reject_1"), "{}", rejected.body);
    }

    /// 真实脱敏专门用例：privacy 测试隔离已合并，dev 与 test profile 的测试构建只写临时目录。
    /// 按全局脱敏开关断言：开启时脱敏；被关闭时回退原文（ADR 已披露，不静默跳过）。
    #[tokio::test]
    async fn whitelist_notice_real_privacy_masks_synthetic_plate() {
        let args = notice_args();
        let outcome = super::NoticeOutcome::Failure {
            approval_id: "auto_real_manage_whitelist".to_string(),
            execution_id: None,
        };
        let notice = super::build_whitelist_notice_with(
            "u_admin01",
            &args,
            &outcome,
            super::mask_notice_text,
        );
        let sent = format!("{}\n{}", notice.title, notice.body);
        let mask_disabled = agent_core::privacy::disabled();
        if mask_disabled {
            assert!(
                sent.contains("苏B12345"),
                "全局脱敏关闭时应回退原文（ADR 已披露）: {sent}"
            );
        } else {
            assert!(
                !sent.contains("苏B12345"),
                "合成车牌不得出现在发送文本里: {sent}"
            );
            assert!(sent.contains("「车牌"), "车牌应替换为脱敏占位符: {sent}");
        }
    }

    #[tokio::test]
    async fn whitelist_notice_send_failure_does_not_change_outcome() {
        let cfg = notice_on_cfg();
        let args = notice_args();
        let outcome = super::NoticeOutcome::Success {
            approval_id: "auto_3_manage_whitelist_deadbeef".to_string(),
            undo_path: Some("/api/tool/auto-writes/auto_3_manage_whitelist_deadbeef/undo".to_string()),
        };
        let snapshot = outcome.clone();
        let got = super::notify_whitelist_result_with(
            &cfg,
            "u_admin01",
            &args,
            outcome.clone(),
            fake_mask,
            |_to, _env| async { Err::<String, String>("模拟投递失败".to_string()) },
        )
        .await;
        assert_eq!(got, Some(false), "发送失败只返回 false，不向上抛错");
        assert_eq!(outcome, snapshot, "发送失败不改变结果本身");
    }

    #[tokio::test]
    async fn whitelist_notice_only_when_switch_on() {
        let args = notice_args();
        let outcome = super::NoticeOutcome::Success {
            approval_id: "auto_4_manage_whitelist_deadbeef".to_string(),
            undo_path: Some("/api/tool/auto-writes/auto_4_manage_whitelist_deadbeef/undo".to_string()),
        };
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let off = agent_core::gateway_approval::GatewayApprovalConfig {
            whitelist_fastlane: false,
            fastlane_callers: vec!["u_admin01".to_string()],
            fastlane_notify: true,
            ..Default::default()
        };
        let c = calls.clone();
        let got = super::notify_whitelist_result_with(
            &off,
            "u_admin01",
            &args,
            outcome.clone(),
            fake_mask,
            move |_to, _env| {
                let c = c.clone();
                async move {
                    c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok::<String, String>("sent".to_string())
                }
            },
        )
        .await;
        assert_eq!(got, None, "总开关关闭不发通知");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        let mut muted = notice_on_cfg();
        muted.fastlane_notify = false;
        let c = calls.clone();
        let got = super::notify_whitelist_result_with(
            &muted,
            "u_admin01",
            &args,
            outcome.clone(),
            fake_mask,
            move |_to, _env| {
                let c = c.clone();
                async move {
                    c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok::<String, String>("sent".to_string())
                }
            },
        )
        .await;
        assert_eq!(got, None, "通知子开关关闭不发通知");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(String, serde_json::Value)>::new()));
        let cap = captured.clone();
        let on = notice_on_cfg();
        let got = super::notify_whitelist_result_with(
            &on,
            "u_admin01",
            &args,
            outcome,
            fake_mask,
            move |to, env| {
                let cap = cap.clone();
                async move {
                    cap.lock().unwrap().push((to, env));
                    Ok::<String, String>("sent".to_string())
                }
            },
        )
        .await;
        assert_eq!(got, Some(true), "总开关与通知子开关都开启才发送");
        let cap = captured.lock().unwrap();
        assert_eq!(cap.len(), 1, "仅发送一封");
        assert_eq!(cap[0].0, "u_admin01");
        assert_eq!(cap[0].1["type"], "message");
        assert_eq!(cap[0].1["kind"], "whitelist-write-result");
        let text = serde_json::to_string(&cap[0].1).unwrap();
        assert!(!text.contains("苏B12345"), "发送信封不得含明文车牌: {text}");
        assert!(text.contains("「车牌"), "车牌应为脱敏占位符: {text}");
    }
    #[test]
    fn debug_default_mask_path_is_temp_not_production() {
        let path = agent_core::privacy::debug_default_mask_path();
        let rendered = path.to_string_lossy().to_string();
        let lower = rendered.to_ascii_lowercase();
        assert!(
            path.starts_with(std::env::temp_dir()),
            "默认 mask_map 路径应在临时目录下，got: {rendered}"
        );
        assert!(
            !lower.starts_with("d:\\"),
            "默认 mask_map 路径不应以 D:\\ 开头，got: {rendered}"
        );
        assert!(
            !lower.contains("pfaix_agents"),
            "默认 mask_map 路径不应包含 pfaix_agents，got: {rendered}"
        );
    }
}
