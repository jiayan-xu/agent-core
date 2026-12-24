//! 平台治理 handler（P3 解耦，2026-10-19）。
//!
//! Phase 1：只读（GET registry / agent-card / sandbox-levels / audit）
//! Phase 2：写操作（POST approve / revoke / mint / sandbox）
//! 从 dashboard 迁出，agent-core 为唯一平台网关（10-10 规范 §3）。

use std::path::PathBuf;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;

use crate::auth::authenticate;
use crate::handlers::approval::is_admin;
use crate::state::AppState;

use std::sync::Arc;

type HmacSha256 = Hmac<Sha256>;

// ── 固定路径常量（部署机固定，迁移时改这里）──
const REGISTRY_FILE: &str = r"C:\Users\user\pfaix-platform\apps.json";
const AUDIT_FILE: &str = r"C:\Users\user\pfaix-platform\audit_log.jsonl";
const PLATFORM_KEY_FILE: &str = r"C:\Users\user\.svc-secrets\pfaix-platform.env";

fn registry_path() -> PathBuf {
    if let Ok(p) = std::env::var("PFAIX_REGISTRY_FILE") {
        return PathBuf::from(p);
    }
    PathBuf::from(REGISTRY_FILE)
}

fn read_full() -> Result<Value, String> {
    let content = std::fs::read_to_string(registry_path())
        .map_err(|e| format!("registry: {e}"))?;
    serde_json::from_str(&content).map_err(|e| format!("parse: {e}"))
}

fn write_full(data: &Value) -> Result<(), String> {
    let path = registry_path();
    let tmp = path.with_extension("json.tmp");
    let content = serde_json::to_string_pretty(data).map_err(|e| format!("ser: {e}"))?;
    std::fs::write(&tmp, content.as_bytes()).map_err(|e| format!("tmp: {e}"))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("rename: {e}"))
}

fn audit(action: &str, entry_id: &str, actor: &str, detail: &str) {
    use std::io::Write;
    let line = json!({
        "ts": chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "action": action, "entry_id": entry_id, "actor": actor,
        "detail": detail.chars().take(200).collect::<String>(),
    });
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true).append(true).open(AUDIT_FILE) {
        let _ = writeln!(f, "{line}");
    }
}

fn load_platform_key() -> String {
    if let Ok(content) = std::fs::read_to_string(PLATFORM_KEY_FILE) {
        for line in content.lines() {
            if let Some(v) = line.strip_prefix("PFAIX_PLATFORM_KEY=") {
                return v.trim().to_string();
            }
        }
    }
    String::new()
}

fn sign_hmac(canonical: &str, key: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(key.as_bytes()).expect("hmac");
    mac.update(canonical.as_bytes());
    mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

// ═══ 沙箱策略 ═══
const READ_TOOLS: &[&str] = &[
    "hhv_health", "hhv_list_configs", "hhv_list_jobs", "hhv_job_status", "hhv_get_result",
    "ops_signals", "ops_efficiency", "ops_heatvalue", "ops_runparams",
];
const WRITE_TOOLS: &[&str] = &["hhv_run", "ops_pipeline", "ops_playbook"];

fn sandbox_tools(level: i64) -> Vec<&'static str> {
    match level {
        0 => vec![],
        1 => READ_TOOLS.to_vec(),
        _ => { let mut v = READ_TOOLS.to_vec(); v.extend_from_slice(WRITE_TOOLS); v }
    }
}
fn sandbox_net(level: i64) -> &'static str {
    match level { 0 => "none", 1 => "loopback", 2 => "lan", _ => "full" }
}
fn sandbox_desc(level: i64) -> &'static str {
    match level {
        0 => "观察（仅探活）", 1 => "试用（只读 MCP + 回环）",
        2 => "受信（白名单工具 + 局域网）", _ => "生产（全量 + 审计）",
    }
}

// ═══ 鉴权 ═══
async fn check_admin(
    headers: &HeaderMap, st: &Arc<AppState>,
) -> Result<String, (StatusCode, Json<Value>)> {
    match authenticate(headers, st).await {
        Ok((caller, _, _)) => {
            if is_admin(headers, st).await { Ok(caller) }
            else { Err((StatusCode::FORBIDDEN, Json(json!({"error": "admin required"})))) }
        }
        Err(_) => Err((StatusCode::UNAUTHORIZED, Json(json!({"error": "auth failed"})))),
    }
}

/// 修改注册表中某条目的 lifecycle 字段（统一入口，单次 mutable）。
fn modify_lifecycle(data: &mut Value, id: &str, fields: Vec<(&str, Value)>) -> Result<(), String> {
    let arr_key = if data.get("entries").is_some() { "entries" } else { "apps" };
    let idx = data.get(arr_key).and_then(|v| v.as_array())
        .and_then(|a| a.iter().position(|e|
            e.get("id").and_then(|v| v.as_str()) == Some(id)))
        .ok_or_else(|| format!("entry not found: {id}"))?;
    if let Some(entry) = data.get_mut(arr_key)
        .and_then(|v| v.as_array_mut())
        .and_then(|a| a.get_mut(idx)) {
        let obj = entry.as_object_mut().ok_or("entry not object")?;
        let lc = obj.entry("lifecycle").or_insert_with(|| json!({}));
        let lc_obj = lc.as_object_mut().ok_or("lifecycle not object")?;
        for (k, v) in fields {
            lc_obj.insert(k.to_string(), v);
        }
        Ok(())
    } else {
        Err("internal: index out of range".into())
    }
}

/// 在注册表某条目上设置一个顶层字段（如 agent_card）。
fn set_entry_field(data: &mut Value, id: &str, key: &str, value: Value) -> Result<(), String> {
    let arr_key = if data.get("entries").is_some() { "entries" } else { "apps" };
    let idx = data.get(arr_key).and_then(|v| v.as_array())
        .and_then(|a| a.iter().position(|e|
            e.get("id").and_then(|v| v.as_str()) == Some(id)))
        .ok_or_else(|| format!("entry not found: {id}"))?;
    if let Some(entry) = data.get_mut(arr_key)
        .and_then(|v| v.as_array_mut())
        .and_then(|a| a.get_mut(idx)) {
        let obj = entry.as_object_mut().ok_or("entry not object")?;
        obj.insert(key.to_string(), value);
        Ok(())
    } else {
        Err("internal: index out of range".into())
    }
}

// ═══ Phase 1: 只读 ═══

/// 非回环对端可见的条目字段。客户端扩展导航只读这些；`url` 与 `port` 是客户端打开应用要用的
/// 地址，原样下发，其中可能含本机地址。
const LAN_ENTRY_FIELDS: &[&str] = &["id", "name", "type", "url", "port", "nav", "appearance"];

/// 非回环对端只保留下发导航所需的字段。条目里的平台凭据、责任人姓名与端点清单不下发。
/// 拿不到对象形态的条目时按空表处理：裁剪不了的内容一律不下发。
fn project_entries_for_lan(entries: &mut serde_json::Value) {
    let Some(list) = entries.as_array_mut() else {
        *entries = serde_json::Value::Array(Vec::new());
        return;
    };
    // 非对象元素说不上保留哪些字段，直接丢弃。
    list.retain(serde_json::Value::is_object);
    for entry in list.iter_mut() {
        if let Some(obj) = entry.as_object_mut() {
            obj.retain(|key, _| LAN_ENTRY_FIELDS.contains(&key.as_str()));
        }
    }
}

/// 按对端决定下发范围：回环对端原样返回，其余（含取不到对端地址）只留导航字段。
fn entries_for_peer(
    mut entries: serde_json::Value,
    peer: Option<std::net::IpAddr>,
) -> serde_json::Value {
    if !crate::lan_guard::is_loopback_peer(peer) {
        project_entries_for_lan(&mut entries);
    }
    entries
}

pub(crate) async fn handle_registry_list(
    connect: Option<axum::extract::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
) -> impl IntoResponse {
    match read_full() {
        Ok(data) => {
            let entries = data.get("entries").or_else(|| data.get("apps"))
                .cloned().unwrap_or(json!([]));
            let peer = connect.map(|c| c.0.0.ip());
            Json(json!({"entries": entries_for_peer(entries, peer)})).into_response()
        }
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({"error": e}))).into_response(),
    }
}

pub(crate) async fn handle_registry_entry(Path(id): Path<String>) -> impl IntoResponse {
    match read_full() {
        Ok(data) => {
            let entries = data.get("entries").or_else(|| data.get("apps"))
                .and_then(|v| v.as_array()).cloned().unwrap_or_default();
            match entries.iter().find(|e| e.get("id").and_then(|v| v.as_str()) == Some(id.as_str())) {
                Some(e) => Json(e.clone()).into_response(),
                None => (StatusCode::NOT_FOUND, Json(json!({"error": "not found", "id": id}))).into_response(),
            }
        }
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({"error": e}))).into_response(),
    }
}

pub(crate) async fn handle_agent_card(Path(id): Path<String>) -> impl IntoResponse {
    match read_full() {
        Ok(data) => {
            let entries = data.get("entries").or_else(|| data.get("apps"))
                .and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let Some(entry) = entries.iter().find(|e|
                e.get("id").and_then(|v| v.as_str()) == Some(id.as_str())) else {
                return (StatusCode::NOT_FOUND, Json(json!({"error": "agent not found"}))).into_response();
            };
            let card = entry.get("agent_card");
            let level = entry.pointer("/lifecycle/sandbox_level")
                .and_then(|v| v.as_i64()).unwrap_or(0);
            let sig_ok = card.map(|c| c.get("signature").is_some()).unwrap_or(false);
            Json(json!({
                "agent_id": id, "card": card,
                "signature_ok": sig_ok,
                "signature_reason": if sig_ok { "ok" } else { "no card" },
                "sandbox_level": level, "sandbox_desc": sandbox_desc(level),
                "allowed_tools": sandbox_tools(level),
                "allowed_network": sandbox_net(level),
            })).into_response()
        }
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({"error": e}))).into_response(),
    }
}

pub(crate) async fn handle_sandbox_levels() -> impl IntoResponse {
    Json(json!({"levels": [
        {"level": 0, "desc": sandbox_desc(0), "network": sandbox_net(0)},
        {"level": 1, "desc": sandbox_desc(1), "network": sandbox_net(1)},
        {"level": 2, "desc": sandbox_desc(2), "network": sandbox_net(2)},
        {"level": 3, "desc": sandbox_desc(3), "network": sandbox_net(3)},
    ]}))
}

// ═══ Phase 2: 写操作 ═══

pub(crate) async fn handle_approve(
    headers: HeaderMap, State(st): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let Ok(actor) = check_admin(&headers, &st).await else {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "admin required"}))).into_response();
    };
    let mut data = match read_full() { Ok(d) => d, Err(e) =>
        return (StatusCode::NOT_FOUND, Json(json!({"error": e}))).into_response() };
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    if let Err(e) = modify_lifecycle(&mut data, &id, vec![
        ("status", json!("active")), ("approved_by", json!(actor)), ("status_changed_at", json!(now)),
    ]) { return (StatusCode::NOT_FOUND, Json(json!({"error": e}))).into_response(); }
    if let Err(e) = write_full(&data) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e}))).into_response();
    }
    audit("active", &id, &actor, "");
    Json(json!({"ok": true, "id": id, "status": "active", "actor": actor})).into_response()
}

pub(crate) async fn handle_revoke(
    headers: HeaderMap, State(st): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let Ok(actor) = check_admin(&headers, &st).await else {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "admin required"}))).into_response();
    };
    let mut data = match read_full() { Ok(d) => d, Err(e) =>
        return (StatusCode::NOT_FOUND, Json(json!({"error": e}))).into_response() };
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    if let Err(e) = modify_lifecycle(&mut data, &id, vec![
        ("status", json!("revoked")), ("revoked_by", json!(actor)), ("status_changed_at", json!(now)),
    ]) { return (StatusCode::NOT_FOUND, Json(json!({"error": e}))).into_response(); }
    if let Err(e) = write_full(&data) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e}))).into_response();
    }
    audit("revoked", &id, &actor, "");
    Json(json!({"ok": true, "id": id, "status": "revoked", "actor": actor})).into_response()
}

pub(crate) async fn handle_mint_card(
    headers: HeaderMap, State(st): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Option<Json<Value>>,
) -> impl IntoResponse {
    let Ok(actor) = check_admin(&headers, &st).await else {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "admin required"}))).into_response();
    };
    let req = body.map(|Json(v)| v).unwrap_or_default();
    let mut data = match read_full() { Ok(d) => d, Err(e) =>
        return (StatusCode::NOT_FOUND, Json(json!({"error": e}))).into_response() };
    // 取条目默认值
    let entries = data.get("entries").or_else(|| data.get("apps"))
        .and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let Some(entry) = entries.iter().find(|e|
        e.get("id").and_then(|v| v.as_str()) == Some(id.as_str())) else {
        return (StatusCode::NOT_FOUND, Json(json!({"error": "agent not found"}))).into_response();
    };
    let name = req.get("name").or(entry.get("name"))
        .and_then(|v| v.as_str()).unwrap_or(&id).to_string();
    let desc = req.get("description").or(entry.get("description"))
        .and_then(|v| v.as_str()).unwrap_or("").to_string();
    let scopes: Vec<String> = req.get("scopes").and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let level = req.get("sandbox_level").and_then(|v| v.as_i64()).unwrap_or(0);
    let endpoints = req.get("endpoints").cloned().unwrap_or(json!({}));
    let ttl = req.get("ttl_days").and_then(|v| v.as_i64()).unwrap_or(90);
    let status = entry.pointer("/lifecycle/status")
        .and_then(|v| v.as_str()).unwrap_or("draft").to_string();
    // 签发
    let now_str = chrono::Local::now().format("%Y-%m-%dT%H:%M:%S").to_string();
    let exp = (chrono::Local::now() + chrono::Duration::days(ttl))
        .format("%Y-%m-%dT%H:%M:%S").to_string();
    let mut card = json!({
        "schema": "pfaix-platform/agent-card-v1",
        "agent_id": id, "name": name, "description": desc,
        "scopes": scopes, "sandbox_level": level,
        "endpoints": endpoints, "status": status,
        "issued_at": now_str, "expires_at": exp,
    });
    let key = load_platform_key();
    let sig_short;
    if !key.is_empty() {
        let canonical = serde_json::to_string(&card).unwrap_or_default();
        let sig = sign_hmac(&canonical, &key);
        sig_short = format!("{}...", &sig[..12.min(sig.len())]);
        card["signature"] = json!(sig);
    } else {
        sig_short = String::new();
    }
    // 写入注册表
    if let Err(e) = modify_lifecycle(&mut data, &id, vec![
        ("sandbox_level", json!(level)),
    ]) { return (StatusCode::NOT_FOUND, Json(json!({"error": e}))).into_response(); }
    if let Err(e) = set_entry_field(&mut data, &id, "agent_card", card) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e}))).into_response();
    }
    if let Err(e) = write_full(&data) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e}))).into_response();
    }
    audit("mint_card", &id, &actor, &format!("L{level} sig={sig_short}"));
    Json(json!({"ok": true, "agent_id": id, "signature": sig_short, "sandbox_level": level})).into_response()
}

pub(crate) async fn handle_set_sandbox(
    headers: HeaderMap, State(st): State<Arc<AppState>>,
    Path((id, level)): Path<(String, i64)>,
) -> impl IntoResponse {
    if !(0..=3).contains(&level) {
        return (StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid level (0-3)", "got": level}))).into_response();
    }
    let Ok(actor) = check_admin(&headers, &st).await else {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "admin required"}))).into_response();
    };
    let mut data = match read_full() { Ok(d) => d, Err(e) =>
        return (StatusCode::NOT_FOUND, Json(json!({"error": e}))).into_response() };
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    if let Err(e) = modify_lifecycle(&mut data, &id, vec![
        ("sandbox_level", json!(level)),
        ("sandbox_changed_by", json!(actor)),
        ("sandbox_changed_at", json!(now)),
    ]) { return (StatusCode::NOT_FOUND, Json(json!({"error": e}))).into_response(); }
    if let Err(e) = write_full(&data) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e}))).into_response();
    }
    audit("sandbox", &id, &actor, &format!("→L{level}"));
    Json(json!({
        "ok": true, "id": id, "sandbox_level": level,
        "desc": sandbox_desc(level),
        "tools": sandbox_tools(level), "network": sandbox_net(level),
    })).into_response()
}

pub(crate) async fn handle_audit_log(
    headers: HeaderMap, State(st): State<Arc<AppState>>,
) -> impl IntoResponse {
    let _ = check_admin(&headers, &st).await;
    if !std::path::Path::new(AUDIT_FILE).exists() {
        return Json(json!({"entries": []})).into_response();
    }
    let content = std::fs::read_to_string(AUDIT_FILE).unwrap_or_default();
    let entries: Vec<Value> = content.lines().rev().take(50)
        .filter_map(|l| serde_json::from_str(l).ok()).collect();
    Json(json!({"entries": entries})).into_response()
}

#[cfg(test)]
mod lan_registry_projection_tests {
    use super::{entries_for_peer, project_entries_for_lan, LAN_ENTRY_FIELDS};
    use serde_json::json;

    #[test]
    fn project_entries_for_lan_keeps_only_nav_fields() {
        let mut entries = json!([
            {
                "id": "u_aaaaaaaaaaaa",
                "name": "示例同事甲",
                "type": "app",
                "url": "https://example.invalid/app",
                "port": 8599,
                "nav": [{"label": "示例导航", "href": "/pages/model.html"}],
                "appearance": {"icon": "example.png", "color": "#101010"},
                "authz": {"badge": "not-a-real-badge"},
                "owner": "示例同事甲",
                "endpoints": ["http://example.invalid:9753"],
                "note": "synthetic fixture"
            },
            {
                "id": "u_bbbbbbbbbbbb",
                "authz": {"badge": "not-a-real-badge"}
            },
            "not-an-object"
        ]);
        project_entries_for_lan(&mut entries);
        let list = entries.as_array().expect("entries array");
        let first = list[0].as_object().expect("first entry object");
        assert_eq!(
            first.len(),
            LAN_ENTRY_FIELDS.len(),
            "非回环对端只应看到导航七个字段，实际键：{:?}",
            first.keys().collect::<Vec<_>>()
        );
        for field in LAN_ENTRY_FIELDS {
            assert!(first.contains_key(*field), "缺少导航字段 {field}");
        }
        assert_eq!(
            first.get("port").and_then(|v| v.as_u64()),
            Some(8599),
            "客户端打开应用要用的 port 应保留"
        );
        for dropped in ["authz", "owner", "endpoints", "note"] {
            assert!(!first.contains_key(dropped), "不得下发字段 {dropped}");
        }
        let second = list[1].as_object().expect("second entry object");
        assert_eq!(second.len(), 1);
        assert_eq!(
            second.get("id").and_then(|v| v.as_str()),
            Some("u_bbbbbbbbbbbb")
        );
        assert!(!second.contains_key("authz"));
        assert_eq!(list.len(), 2, "非对象元素应被丢弃，实际长度：{}", list.len());
    }

    #[test]
    fn project_entries_for_lan_treats_non_array_entries_as_empty() {
        let mut as_object = json!({
            "a": {
                "id": "u_aaaaaaaaaaaa",
                "authz": {"badge": "not-a-real-badge"}
            }
        });
        project_entries_for_lan(&mut as_object);
        assert_eq!(
            as_object,
            json!([]),
            "对象形态的条目裁剪不了，应整份不下发"
        );

        let mut as_string = json!("x");
        project_entries_for_lan(&mut as_string);
        assert_eq!(as_string, json!([]));

        let mut as_null = json!(null);
        project_entries_for_lan(&mut as_null);
        assert_eq!(as_null, json!([]));
    }

    #[test]
    fn project_entries_for_lan_drops_non_object_array_items() {
        let mut entries = json!([
            {"id": "u_aaaaaaaaaaaa", "authz": {"badge": "not-a-real-badge"}},
            42,
            [{"id": "u_bbbbbbbbbbbb", "authz": {"badge": "not-a-real-badge"}}],
            {"id": "u_cccccccccccc", "name": "示例同事甲", "owner": "示例同事甲"}
        ]);
        project_entries_for_lan(&mut entries);
        let list = entries.as_array().expect("entries array");
        assert_eq!(list.len(), 2, "数字与嵌套数组都应被丢弃，实际：{list:?}");
        assert!(list.iter().all(|entry| entry.is_object()));
        let first = list[0].as_object().expect("first entry object");
        assert_eq!(
            first.get("id").and_then(|v| v.as_str()),
            Some("u_aaaaaaaaaaaa")
        );
        assert!(!first.contains_key("authz"));
        let second = list[1].as_object().expect("second entry object");
        assert_eq!(
            second.get("id").and_then(|v| v.as_str()),
            Some("u_cccccccccccc")
        );
        assert_eq!(
            second.len(),
            2,
            "只应保留 id 与 name，实际键：{:?}",
            second.keys().collect::<Vec<_>>()
        );
        assert!(!second.contains_key("owner"));
    }

    #[test]
    fn lan_entry_field_allowlist_is_exact() {
        assert_eq!(
            LAN_ENTRY_FIELDS,
            &["id", "name", "type", "url", "port", "nav", "appearance"][..]
        );
    }

    #[test]
    fn project_entries_for_lan_keeps_port_on_app_entry() {
        let mut entries = json!([
            {
                "id": "u_aaaaaaaaaaaa",
                "name": "示例同事甲",
                "type": "app",
                "url": "https://example.invalid/app",
                "port": 8599,
                "nav": [{"label": "示例导航", "href": "/pages/model.html"}],
                "appearance": {"icon": "example.png", "color": "#101010"},
                "authz": {"badge": "not-a-real-badge"},
                "owner": "示例同事甲"
            }
        ]);
        project_entries_for_lan(&mut entries);
        let first = entries[0].as_object().expect("first entry object");
        assert_eq!(
            first.get("port").and_then(|v| v.as_u64()),
            Some(8599),
            "应用条目的 port 裁剪后应保留"
        );
        assert!(!first.contains_key("authz"));
        assert!(!first.contains_key("owner"));
    }

    fn entries_with_sensitive_fields() -> serde_json::Value {
        json!([
            {
                "id": "u_aaaaaaaaaaaa",
                "name": "示例同事甲",
                "type": "app",
                "url": "https://example.invalid/app",
                "port": 8599,
                "nav": [{"label": "示例导航", "href": "/pages/model.html"}],
                "appearance": {"icon": "example.png", "color": "#101010"},
                "authz": {"badge": "not-a-real-badge"},
                "owner": "示例同事甲"
            }
        ])
    }

    #[test]
    fn entries_for_peer_passes_loopback_entries_through() {
        let entries = entries_with_sensitive_fields();
        let out = entries_for_peer(entries.clone(), Some("127.0.0.1".parse().expect("ip")));
        assert_eq!(out, entries);
        let first = out[0].as_object().expect("first entry object");
        assert!(first.contains_key("authz"));
        assert!(first.contains_key("owner"));
    }

    #[test]
    fn entries_for_peer_projects_non_loopback_entries() {
        let out = entries_for_peer(
            entries_with_sensitive_fields(),
            Some("192.0.2.10".parse().expect("ip")),
        );
        let first = out[0].as_object().expect("first entry object");
        assert_eq!(first.len(), LAN_ENTRY_FIELDS.len());
        assert!(!first.contains_key("authz"));
        assert!(!first.contains_key("owner"));
        assert_eq!(first.get("port").and_then(|v| v.as_u64()), Some(8599));
    }

    #[test]
    fn entries_for_peer_projects_missing_peer_entries() {
        let out = entries_for_peer(entries_with_sensitive_fields(), None);
        let first = out[0].as_object().expect("first entry object");
        assert_eq!(first.len(), LAN_ENTRY_FIELDS.len());
        assert!(!first.contains_key("authz"));
        assert!(!first.contains_key("owner"));
        assert_eq!(first.get("port").and_then(|v| v.as_u64()), Some(8599));
    }
}
