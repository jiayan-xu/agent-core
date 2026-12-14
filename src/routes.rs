//! 路由装配（从 src/main.rs 拆出，P7 重构）。
//!
//! `build_router` 聚合全部 HTTP 路由：公开（豁免鉴权）+ 受保护（auth_middleware）+
//! CORS + trace 中间件。纯搬移 + `pub(crate)`，零行为变更（路由表与 handler 一一对应）。

use std::sync::Arc;

use axum::middleware::from_fn_with_state;
use axum::routing::{delete, get, post, put};
use axum::Router;
use tower_http::cors::CorsLayer;

use crate::auth::auth_middleware;
use crate::bootstrap::trace_middleware;
use crate::handlers::admin::*;
use crate::handlers::approval::*;
use crate::handlers::assistants::*;
use crate::handlers::chat::*;
use crate::handlers::collab::*;
use crate::handlers::evolve::*;
use crate::handlers::gateway::{handle_auto_write_undo, handle_auto_writes_list, handle_tool_execute, handle_tool_execute_get};
use crate::handlers::identity::*;
use crate::handlers::meetings::*;
use crate::handlers::meetings_group::{handle_meeting_ask, handle_meeting_invite, handle_meetings_create};
use crate::handlers::platform::*;
use crate::handlers::services::*;
use crate::handlers::system::*;
use crate::state::AppState;

/// 组装完整应用路由（公开 + 受保护 + CORS + trace）。
/// `state` 在最后 `.with_state` 被消费；auth_middleware 在组装前 clone。
pub(crate) fn build_router(state: Arc<AppState>, cors: CorsLayer) -> Router {
    let public = Router::new()
        .route("/", get(handle_index))
        .route("/logo.png", get(handle_logo))
        .route("/health", get(handle_health))
        .route("/api/config", get(handle_config))
        .route("/api/register", post(handle_register))
        .route("/api/register_user", post(handle_register_user))
        .route("/api/login", post(handle_login))
        .route("/api/approval/pending", get(handle_approval_pending))
        .route("/api/approval/history", get(handle_approval_history))
        .route("/api/approval/{id}/respond", post(handle_approval_respond))
        .route("/api/approval/{id}/dingtalk-notify", post(handle_approval_dingtalk_notify))
        .route("/api/approval/dingtalk-oa-url", get(handle_approval_dingtalk_oa_url))
        .route("/approval-console", get(handle_approval_console))
        .route("/api/ops/briefing", get(handle_ops_briefing))
        // ── P3 平台治理（2026-10-19，从 dashboard 迁出） ──
        .route("/api/registry", get(handle_registry_list))
        .route("/api/registry/{id}", get(handle_registry_entry))
        .route("/api/platform/agent-card/{id}", get(handle_agent_card))
        .route("/api/platform/agent-card/{id}/mint", post(handle_mint_card))
        .route("/api/platform/sandbox-levels", get(handle_sandbox_levels))
        .route("/api/platform/sandbox/{id}/{level}", post(handle_set_sandbox))
        .route("/api/platform/approve/{id}", post(handle_approve))
        .route("/api/platform/revoke/{id}", post(handle_revoke))
        .route("/api/platform/audit", get(handle_audit_log))
        .route("/updates/pfaix/latest.json", get(handle_updates_latest))
        .route("/updates/pfaix/{file}", get(handle_updates_static))
        // /v1 别名：PFAiX 的 getAgentCoreBaseUrl() 返回带 /v1 的 base，
        // lanManifestUrl 直接拼接导致请求 /v1/updates/...——旧版客户端无法改，
        // 服务端同时挂别名兼容（review/修复：检查更新 401 根因）
        .route("/v1/updates/pfaix/latest.json", get(handle_updates_latest))
        .route("/v1/updates/pfaix/{file}", get(handle_updates_static))
        // 活页通道：跑批侧镜像的数据页（wte/model/screen + hhv-data），壳端活页优先内嵌兜底
        .route("/pages/{*file}", get(handle_pages_static))
        // ── P2 服务编排（2026-10-22）：只读状态公开，托盘/看板无需凭据即可渲染 ──
        // 只暴露 key/name/port/running/uptime；pid/错误详情走 /api/services/detail（受保护）。
        .route("/api/services", get(handle_services_public))
        // ── Personal Assistant Platform Phase 0（2026-10-23）──
        // 本地助手持 opaque scoped token 调用；用户管理路由在 protected 侧。
        // ── Phase 1.5（2026-10-26）：发现端点——同事智能体拿门牌即可自取 API 契约 ──
        .route("/.well-known/assistant-platform", get(crate::handlers::discovery::handle_assistant_discovery))
        .route("/api/assistants/me", get(handle_assistant_me))
        .route("/api/assistants/heartbeat", post(handle_assistant_heartbeat))
        .route("/api/assistants/token/revoke", post(handle_assistant_token_revoke))
        .route("/api/assistants/token/refresh", post(handle_assistant_token_refresh))
        .route("/api/agent/memory", post(handle_assistant_memory_write))
        .route("/api/agent/context", get(handle_assistant_context))
        // ── Phase 4：Resource Gateway——MCP 工具代理（只读白名单+限流） ──
        .route("/api/agent/tools/call", post(handle_agent_tools_call))
        .route("/api/agent/tools", get(handle_agent_tools_list))
        // P4-2：写工具审批轮询/执行（approved 后单次执行）
        .route("/api/agent/tools/approvals/{id}", get(handle_agent_tool_approval_poll))
        .route("/api/a2a/tasks", post(handle_a2a_task_create))
        .route("/api/a2a/tasks/{id}", get(handle_a2a_task_get))
        .route("/api/a2a/tasks/{id}/status", post(handle_a2a_task_update))
        .route("/api/a2a/messages", post(handle_a2a_message_create))
        .route("/api/a2a/inbox", get(handle_a2a_inbox))
        .route("/api/a2a/inbox/stream", get(handle_a2a_inbox_stream))
        // ── Phase 3：artifact（引用传递，本体本地受控目录）──
        // 上传单独放宽 body 限制到 50MB+1（axum 默认 2MB；store 侧再校验精确上限）
        .nest(
            "/api/a2a/artifacts",
            Router::new()
                .route("/", post(handle_artifact_upload).get(handle_artifact_list))
                .route("/{id}", get(handle_artifact_get))
                .route("/{id}/content", get(handle_artifact_content))
                .layer(axum::extract::DefaultBodyLimit::max(
                    crate::assistant_platform::AssistantPlatformStore::ARTIFACT_MAX_BYTES + 1024,
                )),
        );

    let protected = Router::new()
        // 身份验证原语：dashboard 等组件校验 (agent_id, badge) 有效性（2026-11-23）
        .route("/api/auth/verify", get(handle_auth_verify))
        .route("/api/chat", post(handle_chat))
        .route("/api/chat/stream", get(handle_chat_stream))
        .nest(
            "/api/sessions",
            Router::new()
                .route("/", get(handle_sessions))
                .route("/{id}", get(handle_session_load).delete(handle_session_delete)),
        )
        .route("/api/admin/degrade", get(handle_admin_degrade))
        .route("/api/admin/killswitch", post(handle_admin_killswitch))
        .route("/api/metrics", get(handle_metrics))
        .route("/api/services/detail", get(handle_services_list))
        .route("/api/services/tick", post(handle_services_tick))
        .route("/api/services/{key}/start", post(handle_service_start))
        .route("/api/services/{key}/stop", post(handle_service_stop))
        .route("/api/services/{key}/restart", post(handle_service_restart))
        // ── Personal Assistant Platform Phase 0/1：用户侧 binding 管理 ──
        .route("/api/assistants/bindings", post(handle_assistant_binding_create).get(handle_assistant_binding_list))
        .route("/api/assistants/bindings/{id}/revoke", post(handle_assistant_binding_revoke))
        .route("/api/assistants/bindings/{id}/tokens", post(handle_assistant_token_issue))
        .route("/api/assistants/bindings/{id}/scopes", put(handle_assistant_binding_scopes))
        .route("/api/assistants/events", get(handle_assistant_events))
        // ── Phase 1：可见性 / 助手摘要目录 / 交接 brief ──
        .route("/api/assistants/visibility", get(handle_assistant_visibility_get).put(handle_assistant_visibility_set))
        .route("/api/assistants/directory", get(handle_assistant_directory))
        .route("/api/assistants/handover-brief", post(handle_assistant_handover_brief))
        .route(
            "/api/admin/quota",
            get(handle_admin_quota_get).put(handle_admin_quota_put),
        )
        .route("/api/admin/audit", get(handle_admin_audit))
        .route("/api/admin/audit/event", post(handle_admin_audit_event))
        .route(
            "/api/admin/harness/activate",
            post(handle_admin_harness_activate),
        )
        .route("/api/admin/consolidate", post(handle_admin_consolidate))
        .route("/api/admin/consolidate_eval", post(handle_admin_consolidate_eval))
        .route("/api/admin/prompt_evolve", post(handle_admin_prompt_evolve))
        .route("/api/admin/agent/repair", post(handle_agent_repair))
        .route(
            "/api/admin/agent/rotate_badge",
            post(handle_agent_rotate_badge),
        )
        .route("/api/agent/events", axum::routing::get(handle_agent_events))
        .route("/api/save-config", post(handle_save_config))
        .route("/api/collab/inbox", get(handle_collab_inbox))
        .route("/api/collab/send", post(handle_collab_send))
        .route("/api/collab/approval", post(handle_collab_approval))
        .route("/api/collab/delete", post(handle_collab_delete))
        .route("/api/collab/peers", get(handle_collab_peers))
        .route("/api/collab/profile", get(handle_collab_profile))
        .route("/api/memory/feedback", post(handle_memory_feedback))
        .route("/api/memoria-info", get(handle_memoria_info))
        .route("/api/tool/execute", post(handle_tool_execute))
        .route("/api/tool/execute/{id}", get(handle_tool_execute_get))
        .route("/api/tool/auto-writes", get(handle_auto_writes_list))
        .route("/api/tool/auto-writes/{id}/undo", post(handle_auto_write_undo))
        .route("/v1/chat/completions", post(handle_v1_chat))
        .route("/api/persona", post(handle_persona_create).get(handle_persona_list))
        .route("/api/persona/{id}", delete(handle_persona_delete).get(handle_persona_get))
        .route("/api/persona/{id}/goal", post(handle_persona_goal_push))
        .route("/api/session/persona", post(handle_session_persona_bind))
        .route("/api/documents/archive", post(handle_documents_archive))
        .route("/api/roundtable", post(handle_panel_discuss))
        .route("/api/meetings", get(handle_meetings_list).post(handle_meetings_create))
        .route("/api/meetings/{id}", delete(handle_meeting_delete))
        .route("/api/meetings/{id}/stream", get(handle_meeting_stream))
        .route("/api/meetings/{id}/heartbeat", post(handle_meeting_heartbeat))
        .route("/api/meetings/{id}/message", post(handle_meeting_message))
        .route("/api/meetings/{id}/end", post(handle_meeting_end))
        .route("/api/meetings/{id}/ask", post(handle_meeting_ask))
        .route("/api/meetings/{id}/invite", post(handle_meeting_invite))
        // ── Personal Assistant Platform Phase 2：会议助手成员（临时 scope） ──
        .route("/api/meetings/{id}/assistants", post(handle_meeting_assistant_invite).get(handle_meeting_assistants_list))
        .route("/api/meetings/{id}/assistants/remove", post(handle_meeting_assistant_remove))
        .route("/api/meetings/{id}/brief", post(handle_meeting_brief))
        .route("/api/evolve", post(handle_code_evolve))
        .route("/api/meta-evolution/run", post(handle_meta_evolution_run))
        .route("/api/meta-evolution/status", get(handle_meta_evolution_status))
        .layer(from_fn_with_state(state.clone(), auth_middleware));

    public
        .merge(protected)
        .layer(cors)
        .layer(axum::middleware::from_fn(trace_middleware))
        .with_state(state)
}

/// 局域网 PFAiX 更新通道专用最小路由（2026-09-10）。
///
/// 背景：安全加固后主服务只绑 127.0.0.1，但 PFAiX 客户端（lan.rs / shell-dist）
/// 内置回退列表敲的是局域网地址（192.168.1.171:9753 等）——同事检查更新全部失败。
/// 本路由只暴露更新清单与安装包（本身即全员分发的产物，无敏感数据）+ 公开注册 +
/// 活页 /pages（数据页镜像，与 dashboard:8000 同为 LAN 明文运行数据），
/// 其余路径一律 403；管理 API 仍仅回环可达（见 main.rs 绑定校验）。
/// 绑定地址清单由 bootstrap 从 PFAIX_LAN_UPDATE_BINDS 读取（默认与客户端回退列表一致）。
pub(crate) fn build_updates_only_router(state: std::sync::Arc<crate::state::AppState>) -> Router {
    Router::new()
        // NS 注册是同事入职唯一入口且本为公开端点：局域网分发场景必须可注册，
        // 否则 WiFi/局域网同事永远建不了协作身份（2026-09-14 张三案：LAN 门禁挡注册）。
        // 其余业务 API 仍仅本机 127.0.0.1 全量开放。
        .route("/api/register", post(handle_register))
        .route(
            "/updates/pfaix/latest.json",
            get(handle_updates_latest),
        )
        .route("/updates/pfaix/{file}", get(handle_updates_static))
        .route(
            "/v1/updates/pfaix/latest.json",
            get(handle_updates_latest),
        )
        .route("/v1/updates/pfaix/{file}", get(handle_updates_static))
        // 活页通道（2026-10-10）：领导机/同事机经 LAN 拿跑批刷新的数据页
        .route("/pages/{*file}", get(handle_pages_static))
        .fallback(|| async {
            (
                axum::http::StatusCode::FORBIDDEN,
                "updates-only endpoint",
            )
        })
        .with_state(state)
}

#[cfg(test)]
mod auth_verify_route_tests {
    // 拼接构造，避免锚点字面量在本测试内自匹配（include_str! 含测试自身）
    const ROUTE: &str =
        concat!(".route(", "\"/api/auth/verify\"", ", get(handle_auth_verify))");

    #[test]
    fn auth_verify_route_is_registered_exactly_once() {
        let source: &str = include_str!("routes.rs");
        assert_eq!(source.matches(ROUTE).count(), 1);
    }

    #[test]
    fn auth_verify_route_sits_behind_auth_middleware() {
        let source: &str = include_str!("routes.rs");
        let public_at = source
            .find("let public = Router::new()")
            .expect("public router");
        let protected_at = source
            .find("let protected = Router::new()")
            .expect("protected router");
        let middleware_at = source
            .find(".layer(from_fn_with_state(state.clone(), auth_middleware))")
            .expect("auth middleware on protected router");
        let route_at = source.find(ROUTE).expect("auth/verify route");

        // 声明在 protected 组内（protected_at..middleware_at），后续整体套 auth_middleware
        assert!(
            route_at > protected_at && route_at < middleware_at,
            "route must be declared on the protected router, got route={route_at} protected={protected_at} middleware={middleware_at}"
        );
        // public 组内不得出现同一路由（否则匿名可验证，绕过语义复发）
        assert!(
            source[public_at..protected_at].find(ROUTE).is_none(),
            "auth/verify must not be registered on the public router"
        );
    }
}
