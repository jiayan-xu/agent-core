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
use crate::handlers::plan::*;
use crate::handlers::platform::*;
use crate::handlers::services::*;
use crate::handlers::system::*;
use crate::state::AppState;

/// 组装完整应用路由（公开 + 受保护 + CORS + trace）。
/// `state` 在最后 `.with_state` 被消费；auth_middleware 在组装前 clone。
/// 主路由是否只绑回环取决于配置；`lan_guard` 保证不论监听地址怎么配，管理接口
/// 只接受对端地址为回环的请求（经本机端口转发或本机其他进程发出的请求同样是
/// 回环对端，守卫不是身份认证），非回环对端只能访问放行清单里的只读路径，
/// 导航注册表对非回环对端只下发导航所需的字段，其余 403（浏览器预检由 CORS
/// 层先答，到不了守卫）；取不到对端地址按非回环处理。局域网注册自 2026-12-24
/// 起关闭，入网改走 office_proxy 会话引导加管理员批准。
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
        // ── PFAiX 计划提醒（月度/季度提醒，protected 组，office_proxy /agent/plan/* 转发）──
        .route("/api/plan/items", get(handle_plan_items))
        .route("/api/plan/summary", get(handle_plan_summary))
        .route("/api/plan/items/{id}/status", post(handle_plan_status))
        .route("/api/plan/rules", get(handle_plan_rules_get).put(handle_plan_rules_put))
        .route("/api/plan/adhoc", post(handle_plan_adhoc))
        .layer(from_fn_with_state(state.clone(), auth_middleware));

    public
        .merge(protected)
        .layer(axum::middleware::from_fn(crate::lan_guard::lan_guard))
        .layer(cors)
        .layer(axum::middleware::from_fn(trace_middleware))
        .with_state(state)
}

/// 局域网 PFAiX 更新通道专用最小路由（2026-09-10）。
///
/// 主路由是否只绑回环取决于配置；生产监听可能是通配地址，同事机经局域网地址
/// 访问本端口。本函数自己没挂 `lan_guard`：只挂更新清单与安装包（全员分发的
/// 产物，无敏感数据）、活页 /pages（数据页镜像）与注册拒绝，其余路径走本函数
/// 自己的 fallback 403；它的放行集合与主路由守卫的只读放行清单不是同一套。
/// 主路由的管理接口只接受对端地址为回环的请求（经本机端口转发或本机其他进程
/// 发出的请求同样是回环对端，守卫不是身份认证），这条限制由主路由的
/// `lan_guard` 负责，不在本路由上；浏览器预检（`OPTIONS`）由外层 CORS 层先答，
/// 到不了守卫。
/// 局域网注册自 2026-12-24 起关闭：`/api/register` 返回升级指引（旧客户端
/// 需要 200 与 `RegisterResponse` 形状），入网改走 office_proxy 会话引导加
/// 管理员批准。
/// 绑定地址清单由 bootstrap 从 PFAIX_LAN_UPDATE_BINDS 读取（默认与客户端回退列表一致）。
pub(crate) fn build_updates_only_router(state: std::sync::Arc<crate::state::AppState>) -> Router {
    Router::new()
        // 2026-12-24：局域网注册关闭，改挂拒绝处理函数返回升级指引。
        .route("/api/register", post(handle_register_rejected))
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

/// 2026-12-24：主路由对端地址守卫接线与局域网注册关闭的源码静态护栏。
/// 锚点用 concat! 分段拼接，避免测试模块自身字面量自匹配。
#[cfg(test)]
mod lan_guard_route_tests {
    const SOURCE: &str = include_str!("routes.rs");

    const MERGE_ANCHOR: &str = concat!(".merge(", "protected)");
    const GUARD_ANCHOR: &str = concat!(
        ".layer(axum::middleware::from_fn(",
        "crate::lan_guard::lan_guard))"
    );
    const CORS_ANCHOR: &str = concat!(".layer(", "cors)");
    const UPDATES_FN_ANCHOR: &str = concat!("pub(crate) fn ", "build_updates_only_router(");
    const TEST_CFG_ANCHOR: &str = concat!("#[cfg(", "test)]");

    #[test]
    fn lan_guard_layer_sits_between_merge_and_cors() {
        assert_eq!(
            SOURCE.matches(MERGE_ANCHOR).count(),
            1,
            "锚点失效：public merge 语句缺失或被改写"
        );
        assert_eq!(
            SOURCE.matches(GUARD_ANCHOR).count(),
            1,
            "主路由必须且只能挂一层 lan_guard"
        );
        assert_eq!(
            SOURCE.matches(CORS_ANCHOR).count(),
            1,
            "锚点失效：CORS 层缺失或被改写"
        );
        let merge_at = SOURCE.find(MERGE_ANCHOR).expect("merge anchor");
        let guard_at = SOURCE.find(GUARD_ANCHOR).expect("lan_guard layer");
        let cors_at = SOURCE.find(CORS_ANCHOR).expect("cors layer");
        assert!(
            merge_at < guard_at && guard_at < cors_at,
            "lan_guard 必须接在 merge 之后、CORS 层之前 (merge={merge_at}, guard={guard_at}, cors={cors_at})"
        );
    }

    fn updates_only_router_body() -> String {
        assert_eq!(
            SOURCE.matches(UPDATES_FN_ANCHOR).count(),
            1,
            "护栏锚点失效：build_updates_only_router 定义缺失或被改名"
        );
        let start = SOURCE.find(UPDATES_FN_ANCHOR).expect("updates-only router");
        let rest = &SOURCE[start..];
        let end = rest.find(TEST_CFG_ANCHOR).expect("test module anchor");
        rest[..end].to_string()
    }

    #[test]
    fn updates_only_router_rejects_register_with_guidance_handler() {
        let body = updates_only_router_body();
        let rejected = concat!("post(", "handle_register_rejected", ")");
        let legacy = concat!("post(", "handle_register", ")");
        let route = concat!(".route(\"/api/register\", post(", "handle_register_rejected))");
        assert!(
            body.contains(rejected),
            "局域网受限路由的 /api/register 必须改挂 handle_register_rejected"
        );
        assert!(
            body.contains(route),
            "受限路由函数体里必须出现完整的 /api/register 挂载语句"
        );
        assert!(
            !body.contains(legacy),
            "局域网受限路由不得再挂 handle_register"
        );
    }

    const BOOTSTRAP: &str = include_str!("bootstrap.rs");

    /// 守卫取不到对端地址时拒绝，主监听若不挂对端地址，所有请求都会 403。
    #[test]
    fn main_listener_attaches_peer_address_for_the_guard() {
        let assemble = concat!("build_router(state.clone(), ", "cors)");
        let serve = concat!(
            "app.into_make_service_with_connect_info",
            "::<std::net::SocketAddr>()"
        );
        assert_eq!(
            BOOTSTRAP.matches(assemble).count(),
            1,
            "护栏锚点失效：主路由装配语句缺失或被改写"
        );
        assert_eq!(
            BOOTSTRAP.matches(serve).count(),
            1,
            "主路由必须经 into_make_service_with_connect_info 提供对端地址，否则守卫拒绝所有请求"
        );
    }
}

/// PFAiX 计划提醒六条路由的源码锚点护栏（照 auth_verify_route_tests 范式）。
/// 锚点用 concat! 分段拼接，避免测试自身字面量自匹配。
#[cfg(test)]
mod plan_route_tests {
    const SOURCE: &str = include_str!("routes.rs");

    const ANCHORS: &[(&str, &str)] = &[
        (
            "items",
            concat!(".route(", "\"/api/plan/items\"", ", get(handle_plan_items))"),
        ),
        (
            "summary",
            concat!(".route(", "\"/api/plan/summary\"", ", get(handle_plan_summary))"),
        ),
        (
            "status",
            concat!(".route(", "\"/api/plan/items/{id}/status\"", ", post(handle_plan_status))"),
        ),
        (
            "rules",
            concat!(
                ".route(",
                "\"/api/plan/rules\"",
                ", get(handle_plan_rules_get).put(handle_plan_rules_put))"
            ),
        ),
        (
            "adhoc",
            concat!(".route(", "\"/api/plan/adhoc\"", ", post(handle_plan_adhoc))"),
        ),
    ];

    #[test]
    fn plan_routes_are_registered_once_behind_auth_middleware() {
        let public_at = SOURCE
            .find("let public = Router::new()")
            .expect("public router");
        let protected_at = SOURCE
            .find("let protected = Router::new()")
            .expect("protected router");
        let middleware_at = SOURCE
            .find(".layer(from_fn_with_state(state.clone(), auth_middleware))")
            .expect("auth middleware on protected router");
        for (name, anchor) in ANCHORS {
            assert_eq!(SOURCE.matches(anchor).count(), 1, "plan route {name} 须恰好挂一次");
            let at = SOURCE.find(anchor).expect("plan route position");
            assert!(
                at > protected_at && at < middleware_at,
                "plan route {name} 必须挂在 protected 组内"
            );
            assert!(
                SOURCE[public_at..protected_at].find(anchor).is_none(),
                "plan route {name} 不得出现在 public 组"
            );
        }
    }

    #[test]
    fn bootstrap_spawns_plan_loop_after_agent_ready() {
        let bootstrap = include_str!("bootstrap.rs");
        let spawn = concat!("handlers::plan::", "spawn_plan_loop(reg_state.clone())");
        assert_eq!(bootstrap.matches(spawn).count(), 1);
        let agent_ready = bootstrap
            .find("*reg_state.agent.lock().await = Some(Arc::new(agent));")
            .expect("agent ready anchor");
        let loop_at = bootstrap.find(spawn).expect("spawn plan loop");
        assert!(loop_at > agent_ready, "调度循环须在 agent 就绪后启动");
    }

    #[test]
    fn plan_init_never_exits_process() {
        let bootstrap = include_str!("bootstrap.rs");
        let start = bootstrap.find(concat!("let ", "plan_base =")).expect("plan init start");
        let tail = &bootstrap[start..];
        let end = tail.find("rt.block_on(").expect("runtime block after plan init");
        let init = &tail[..end];
        assert_eq!(
            init.matches(concat!("PlanRuntime::", "open(&plan_base)")).count(),
            1
        );
        assert!(
            !init.contains(concat!("process::", "exit")),
            "plan 初始化失败不得终止 agent-core 进程"
        );
    }
}
