//! 服务编排 handler（P2，2026-10-22）。
//!
//! 端点：
//! - `GET  /api/services`         **公开**，精简状态（key/name/port/running/uptime）。
//!   托盘/看板必须能无凭据读取——这正是「托盘退化为纯面板」的前提；
//!   故只暴露端口与存活，不含 pid / last_error / fail_count（那些走 detail）。
//! - `GET  /api/services/detail`  受保护且另需管理员密钥或托盘本地身份，完整状态（含 pid/错误/失败次数）。
//! - `POST /api/services/{key}/start|stop|restart`  受保护且另需管理员密钥或托盘本地身份（能启停本机服务，高危）。
//! - `POST /api/services/tick`    受保护且另需管理员密钥或托盘本地身份，手动跑一轮保活（运维/自检）。
//!
//! `enabled=false` 表示 `agent.toml` 没配 `[[services]]`，编排未启用；
//! 此时托盘仍是唯一管理者，行为与 P2 之前完全一致。

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::response::IntoResponse;
use axum::Json;
use serde_json::json;

use crate::state::AppState;

/// 公开精简状态：只给「叫什么、在哪个端口、活着没、跑了多久」。
pub(crate) async fn handle_services_public(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let items: Vec<serde_json::Value> = state
        .services
        .status()
        .await
        .into_iter()
        .map(|s| {
            json!({
                "key": s.key,
                "name": s.name,
                "port": s.port,
                "running": s.running,
                "uptime_sec": s.uptime_sec,
                "restart": s.restart,
            })
        })
        .collect();
    Json(json!({
        "enabled": !state.services.is_empty(),
        "count": items.len(),
        "services": items,
    }))
}

/// 受保护完整状态：含 pid / managed_alive / last_error / fail_count。
pub(crate) async fn handle_services_list(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    if !crate::handlers::approval::is_admin_or_tray(&headers, &state).await {
        return (
            axum::http::StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "需要管理员权限"})),
        )
            .into_response();
    }
    let items = state.services.status().await;
    Json(json!({
        "enabled": !state.services.is_empty(),
        "count": items.len(),
        "services": items,
    }))
    .into_response()
}

pub(crate) async fn handle_service_start(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    if !crate::handlers::approval::is_admin_or_tray(&headers, &state).await {
        return (
            axum::http::StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "需要管理员权限"})),
        )
            .into_response();
    }
    match state.services.start(&key).await {
        Ok(m) => Json(json!({ "ok": true, "key": key, "message": m })).into_response(),
        Err(e) => Json(json!({ "ok": false, "key": key, "message": e })).into_response(),
    }
}

pub(crate) async fn handle_service_stop(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    if !crate::handlers::approval::is_admin_or_tray(&headers, &state).await {
        return (
            axum::http::StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "需要管理员权限"})),
        )
            .into_response();
    }
    match state.services.stop(&key).await {
        Ok(m) => Json(json!({ "ok": true, "key": key, "message": m })).into_response(),
        Err(e) => Json(json!({ "ok": false, "key": key, "message": e })).into_response(),
    }
}

pub(crate) async fn handle_service_restart(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    if !crate::handlers::approval::is_admin_or_tray(&headers, &state).await {
        return (
            axum::http::StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "需要管理员权限"})),
        )
            .into_response();
    }
    match state.services.restart(&key).await {
        Ok(m) => Json(json!({ "ok": true, "key": key, "message": m })).into_response(),
        Err(e) => Json(json!({ "ok": false, "key": key, "message": e })).into_response(),
    }
}

pub(crate) async fn handle_services_tick(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    if !crate::handlers::approval::is_admin_or_tray(&headers, &state).await {
        return (
            axum::http::StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "需要管理员权限"})),
        )
            .into_response();
    }
    let actions = state.services.tick().await;
    Json(json!({ "ok": true, "actions": actions })).into_response()
}

#[cfg(test)]
mod admin_gate_tests {
    use super::*;
    use crate::test_support::{assert_safe_server, build_state, FAKE_ADMIN_KEY, TAG_ID, TEST_KEY};
    use axum::extract::Path;
    use axum::response::IntoResponse;

    fn headers(pairs: &[(&str, &str)]) -> axum::http::HeaderMap {
        let mut h = axum::http::HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                axum::http::HeaderName::from_bytes(k.as_bytes()).expect("header name"),
                axum::http::HeaderValue::from_str(v).expect("header value"),
            );
        }
        h
    }

    fn plain_badge() -> axum::http::HeaderMap {
        headers(&[("x-agent-id", TAG_ID), ("x-agent-key", TEST_KEY)])
    }

    fn wrong_tray() -> axum::http::HeaderMap {
        headers(&[
            ("x-agent-id", "tray-local"),
            ("x-agent-key", "wrong-tray-key"),
        ])
    }

    fn admin() -> axum::http::HeaderMap {
        headers(&[("x-agent-key", FAKE_ADMIN_KEY)])
    }

    async fn body_text(resp: axum::response::Response) -> String {
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("read response body");
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[tokio::test]
    async fn handle_service_stop_requires_admin_or_tray() {
        let env = build_state("http://127.0.0.1:1").await;
        assert_safe_server(&env.st).await;

        let resp = handle_service_stop(
            State(env.st.clone()),
            Path("ox".to_string()),
            plain_badge(),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);

        let resp = handle_service_stop(
            State(env.st.clone()),
            Path("ox".to_string()),
            wrong_tray(),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);

        let resp = handle_service_stop(
            State(env.st.clone()),
            Path("ox".to_string()),
            admin(),
        )
        .await
        .into_response();
        assert_eq!(
            resp.status(),
            axum::http::StatusCode::OK,
            "admin 头应放行"
        );
        assert!(
            body_text(resp).await.contains("\"ok\":false"),
            "服务表为空时 stop 应回 ok=false"
        );
    }

    #[tokio::test]
    async fn handle_service_restart_requires_admin_or_tray() {
        let env = build_state("http://127.0.0.1:1").await;
        assert_safe_server(&env.st).await;

        let resp = handle_service_restart(
            State(env.st.clone()),
            Path("ox".to_string()),
            plain_badge(),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);
        assert!(
            body_text(resp).await.contains("\"error\""),
            "403 响应体应含 error 字段"
        );

        let resp = handle_service_restart(
            State(env.st.clone()),
            Path("ox".to_string()),
            wrong_tray(),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);

        let resp = handle_service_restart(
            State(env.st.clone()),
            Path("ox".to_string()),
            admin(),
        )
        .await
        .into_response();
        assert_eq!(
            resp.status(),
            axum::http::StatusCode::OK,
            "admin 头应放行"
        );
    }

    #[tokio::test]
    async fn handle_services_tick_requires_admin_or_tray() {
        let env = build_state("http://127.0.0.1:1").await;
        assert_safe_server(&env.st).await;

        let resp = handle_services_tick(State(env.st.clone()), plain_badge())
            .await
            .into_response();
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);

        let resp = handle_services_tick(State(env.st.clone()), admin())
            .await
            .into_response();
        assert_eq!(
            resp.status(),
            axum::http::StatusCode::OK,
            "admin 头应放行"
        );
    }

    #[tokio::test]
    async fn handle_service_start_requires_admin_or_tray() {
        let env = build_state("http://127.0.0.1:1").await;
        assert_safe_server(&env.st).await;

        let resp = handle_service_start(
            State(env.st.clone()),
            Path("ox".to_string()),
            plain_badge(),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);

        let resp = handle_service_start(
            State(env.st.clone()),
            Path("ox".to_string()),
            admin(),
        )
        .await
        .into_response();
        assert_eq!(
            resp.status(),
            axum::http::StatusCode::OK,
            "admin 头应放行"
        );
    }

    #[tokio::test]
    async fn handle_services_list_detail_requires_admin_or_tray() {
        let env = build_state("http://127.0.0.1:1").await;
        assert_safe_server(&env.st).await;

        let resp = handle_services_list(State(env.st.clone()), plain_badge())
            .await
            .into_response();
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);

        let resp = handle_services_list(State(env.st.clone()), admin())
            .await
            .into_response();
        assert_eq!(
            resp.status(),
            axum::http::StatusCode::OK,
            "admin 头应放行"
        );
    }

    /// 静态守卫：五个服务编排处理函数都必须过 is_admin_or_tray。
    #[test]
    fn service_handlers_all_check_admin_or_tray() {
        const SOURCE: &str = include_str!("services.rs");
        // concat! 拼接锚点，避免 include_str! 把本测试字面量也计入
        let gate_needle: &str = concat!("is_admin_or_tray(&headers, &", "state)");
        assert_eq!(
            SOURCE.matches(gate_needle).count(),
            5,
            "五个服务编排处理函数都必须过 is_admin_or_tray"
        );
    }
}
