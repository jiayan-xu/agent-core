//! 计划提醒 HTTP handler（agent-core protected 组，office_proxy `/agent/plan/*` 转发至此）。
//!
//! 身份解析：编辑器判定走 DeptCache（raw/注册表口径，不用被 enrich 的 allowed_ns）；
//! 「我的」过滤经注册表 display_name（复用别名合并语义）匹配实例 owners。

use std::sync::Arc;

use axum::extract::{Extension, Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{Datelike, Duration, Local, NaiveDate, Weekday};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::AuthContext;
use crate::plan::runtime::{
    caller_display_names, is_editor, next_adhoc_id, status_from_str, PlanRuntime, SaveRulesError,
};
use crate::plan::store::PlanStore;
use crate::plan::{parse_date, validate_rule, validate_rules, Due, Rule, Status};
use crate::state::AppState;

/// 禁用态统一门禁：6 个 handler 在鉴权/读库前一致返回 503。
fn store_or_503(st: &Arc<AppState>) -> Result<&PlanStore, Response> {
    st.plan
        .store
        .store()
        .map_err(|reason| err(StatusCode::SERVICE_UNAVAILABLE, format!("计划提醒模块未启用：{reason}")))
}

fn ok(v: Value) -> Response {
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(v),
    )
        .into_response()
}

fn err(status: StatusCode, msg: impl Into<String>) -> Response {
    err_json(status, json!({"error": msg.into()}))
}

fn err_json(status: StatusCode, body: Value) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(body),
    )
        .into_response()
}

async fn registry_rows(st: &Arc<AppState>) -> Vec<Value> {
    if let Some(rows) = st.plan.cached_registry() {
        return rows;
    }
    let agent = { st.agent.lock().await.clone() };
    match agent {
        Some(a) => st.plan.registry(&a).await.unwrap_or_default(),
        None => Vec::new(),
    }
}

fn raw_ns(st: &Arc<AppState>, caller: &str) -> Vec<String> {
    // 只从缓存条目取 Memoria 原始授予；不得使用 enriched_ns 判部门。
    st.ns_cache
        .try_lock()
        .ok()
        .and_then(|g| g.get(caller).map(|e| e.raw_ns.clone()))
        .unwrap_or_default()
}

fn owners_known(rows: &[Value]) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for r in rows {
        let ns = r.get("namespace").and_then(|v| v.as_str()).unwrap_or("");
        if !ns.split(',').any(|s| s.trim().contains("dept/engineering")) {
            continue;
        }
        let name = r.get("display_name").and_then(|v| v.as_str()).unwrap_or("");
        let id = r.get("agent_id").and_then(|v| v.as_str()).unwrap_or("");
        if name.is_empty() || id.is_empty() || !seen.insert((name.to_string(), id.to_string())) {
            continue;
        }
        out.push(json!({"name": name, "agent_id": id}));
    }
    out.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    out
}

fn intersects(a: &[String], b: &[String]) -> bool {
    a.iter().any(|x| b.contains(x))
}

fn active_on(inst: &crate::plan::Instance, today: NaiveDate) -> bool {
    match inst.status {
        Status::Todo => true,
        Status::Snoozed => inst
            .snooze_until
            .as_deref()
            .and_then(parse_date)
            .map(|u| u <= today)
            .unwrap_or(false),
        Status::Done | Status::Skipped => false,
    }
}

#[derive(Deserialize)]
pub(crate) struct ItemsQuery {
    from: Option<String>,
    to: Option<String>,
    scope: Option<String>,
}

/// GET /api/plan/items?from=&to=&scope=mine|all
pub(crate) async fn handle_plan_items(
    Extension(ctx): Extension<AuthContext>,
    State(st): State<Arc<AppState>>,
    Query(q): Query<ItemsQuery>,
) -> Response {
    let store = match store_or_503(&st) {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    let today = Local::now().date_naive();
    let from = match q.from.as_deref() {
        Some(s) => match parse_date(s) {
            Some(d) => d,
            None => return err(StatusCode::BAD_REQUEST, "invalid from"),
        },
        None => today - Duration::days(7),
    };
    let to = match q.to.as_deref() {
        Some(s) => match parse_date(s) {
            Some(d) => d,
            None => return err(StatusCode::BAD_REQUEST, "invalid to"),
        },
        None => today + Duration::days(45),
    };
    if from > to {
        return err(StatusCode::BAD_REQUEST, "from 不得大于 to");
    }
    let scope = q.scope.as_deref().unwrap_or("mine");
    let editor = is_editor(&st, &ctx.agent_id, &ctx.allowed_ns).await;
    if scope == "all" && !editor {
        return err(StatusCode::FORBIDDEN, "无权查看全部计划");
    }
    if scope != "mine" && scope != "all" {
        return err(StatusCode::BAD_REQUEST, "scope 须为 mine 或 all");
    }
    let rows = registry_rows(&st).await;
    let names = caller_display_names(&rows, &ctx.agent_id, &raw_ns(&st, &ctx.agent_id));
    let instances = match store.list_instances() {
        Ok(v) => v,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let items: Vec<Value> = instances
        .iter()
        .filter(|i| {
            parse_date(&i.due_from).zip(parse_date(&i.due_to))
                .map(|(f, t)| f <= to && t >= from)
                .unwrap_or(false)
        })
        .filter(|i| scope == "all" || intersects(&i.owners, &names))
        .map(|i| serde_json::to_value(i).unwrap_or(Value::Null))
        .collect();
    ok(json!({
        "items": items,
        "today": today.format("%Y-%m-%d").to_string(),
        "server_time": Local::now().to_rfc3339(),
    }))
}

/// GET /api/plan/summary
pub(crate) async fn handle_plan_summary(
    Extension(ctx): Extension<AuthContext>,
    State(st): State<Arc<AppState>>,
) -> Response {
    let store = match store_or_503(&st) {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    let now = Local::now();
    let today = now.date_naive();
    let wk = today.iso_week();
    let week_start = NaiveDate::from_isoywd_opt(wk.year(), wk.week(), Weekday::Mon)
        .unwrap_or(today);
    let week_end = week_start + Duration::days(6);
    let editor = is_editor(&st, &ctx.agent_id, &ctx.allowed_ns).await;
    let rows = registry_rows(&st).await;
    let names = caller_display_names(&rows, &ctx.agent_id, &raw_ns(&st, &ctx.agent_id));
    let instances = match store.list_instances() {
        Ok(v) => v,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let mut due_today = 0usize;
    let mut overdue = 0usize;
    let mut this_week = 0usize;
    let mut mine_today = Vec::new();
    for i in &instances {
        if !editor && !intersects(&i.owners, &names) {
            continue;
        }
        let (Some(from), Some(to)) = (
            parse_date(&i.due_from),
            parse_date(&i.due_to),
        ) else {
            continue;
        };
        let active = active_on(i, today);
        if active && from <= today && today <= to {
            due_today += 1;
            if intersects(&i.owners, &names) {
                mine_today.push(json!({
                    "id": i.id,
                    "title": i.title,
                    "due_to": i.due_to,
                    "owners": i.owners,
                }));
            }
        }
        if i.status == Status::Todo && today > to {
            overdue += 1;
        }
        if active && from <= week_end && to >= week_start {
            this_week += 1;
        }
    }
    ok(json!({
        "today": today.format("%Y-%m-%d").to_string(),
        "due_today": due_today,
        "overdue": overdue,
        "this_week": this_week,
        "mine_today": mine_today,
        "editors": editor,
    }))
}

#[derive(Deserialize)]
pub(crate) struct StatusBody {
    status: String,
    snooze_until: Option<String>,
    note: Option<String>,
}

/// POST /api/plan/items/{id}/status
pub(crate) async fn handle_plan_status(
    Extension(ctx): Extension<AuthContext>,
    State(st): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(body): Json<StatusBody>,
) -> Response {
    let store = match store_or_503(&st) {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    let Some(status) = status_from_str(&body.status) else {
        return err(StatusCode::BAD_REQUEST, "非法 status");
    };
    let today = Local::now().date_naive();
    let now_iso = Local::now().to_rfc3339();
    let snooze_until = if status == Status::Snoozed {
        match body.snooze_until.as_deref() {
            Some(s) => match parse_date(s) {
                Some(d) => Some(d.format("%Y-%m-%d").to_string()),
                None => return err(StatusCode::BAD_REQUEST, "invalid snooze_until"),
            },
            None => Some((today + Duration::days(1)).format("%Y-%m-%d").to_string()),
        }
    } else {
        None
    };
    let instances = match store.list_instances() {
        Ok(v) => v,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let Some(mut item) = instances.into_iter().find(|i| i.id == id) else {
        return err(StatusCode::NOT_FOUND, "实例不存在");
    };
    let editor = is_editor(&st, &ctx.agent_id, &ctx.allowed_ns).await;
    let rows = registry_rows(&st).await;
    let names = caller_display_names(&rows, &ctx.agent_id, &raw_ns(&st, &ctx.agent_id));
    if !editor && !intersects(&item.owners, &names) {
        return err(StatusCode::FORBIDDEN, "无权修改他人计划状态");
    }
    let note = body.note.unwrap_or_else(|| item.note.clone());
    let done_at = if status == Status::Done {
        Some(now_iso.clone())
    } else {
        None
    };
    let done_by = if status == Status::Done {
        Some(ctx.agent_id.clone())
    } else {
        None
    };
    if let Err(e) = store.update_status(
        &id,
        status,
        snooze_until.as_deref(),
        done_at.as_deref(),
        done_by.as_deref(),
        &note,
        &now_iso,
    ) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    item.status = status;
    item.snooze_until = snooze_until;
    item.done_at = done_at;
    item.done_by = done_by;
    item.note = note;
    item.updated_at = now_iso;
    ok(json!({"item": item}))
}

/// GET /api/plan/rules
pub(crate) async fn handle_plan_rules_get(
    Extension(ctx): Extension<AuthContext>,
    State(st): State<Arc<AppState>>,
) -> Response {
    if let Err(resp) = store_or_503(&st) {
        return resp;
    }

    st.plan.refresh_rules_if_changed();
    let rules = st.plan.rules_snapshot();
    let editor = is_editor(&st, &ctx.agent_id, &ctx.allowed_ns).await;
    let rows = registry_rows(&st).await;
    ok(json!({
        "rules": rules.rules,
        "version": rules.version,
        "editors": editor,
        "owners_known": owners_known(&rows),
    }))
}

#[derive(Deserialize)]
pub(crate) struct RulesPutBody {
    rules: Vec<Rule>,
    #[serde(default)]
    base_version: Option<i64>,
}

/// PUT /api/plan/rules（整表替换）
pub(crate) async fn handle_plan_rules_put(
    Extension(ctx): Extension<AuthContext>,
    State(st): State<Arc<AppState>>,
    Json(body): Json<RulesPutBody>,
) -> Response {
    if let Err(resp) = store_or_503(&st) {
        return resp;
    }

    if !is_editor(&st, &ctx.agent_id, &ctx.allowed_ns).await {
        return err(StatusCode::FORBIDDEN, "仅部门经理/管理员可修改规则");
    }
    if let Err(e) = validate_rules(&body.rules) {
        return err_json(StatusCode::BAD_REQUEST, json!({"error": e.error, "path": e.path}));
    }
    let version = match st.plan.save_rules(body.rules, body.base_version) {
        Ok(v) => v,
        Err(SaveRulesError::Conflict { current }) => {
            return err(
                StatusCode::CONFLICT,
                format!("规则已被他人修改（当前版本 {current}），请刷新后重试"),
            )
        }
        Err(SaveRulesError::Failed(e)) => return err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let now = Local::now();
    if let Err(e) = st.plan.sync_instances(now.date_naive(), &now.to_rfc3339()) {
        tracing::warn!(target: "agent.plan", "PUT 规则后同步实例失败: {e}");
    }
    ok(json!({"ok": true, "version": version}))
}

#[derive(Deserialize)]
pub(crate) struct AdhocBody {
    title: String,
    owners: Option<Vec<String>>,
    date: String,
    remind_days: Option<Vec<i32>>,
    steps: Option<Vec<String>>,
    source: Option<String>,
    channels: Option<Vec<String>>,
}

/// POST /api/plan/adhoc（上级临时要求 → cycle=once 规则）
pub(crate) async fn handle_plan_adhoc(
    Extension(ctx): Extension<AuthContext>,
    State(st): State<Arc<AppState>>,
    Json(body): Json<AdhocBody>,
) -> Response {
    if let Err(resp) = store_or_503(&st) {
        return resp;
    }

    let date = match parse_date(&body.date) {
        Some(d) => d,
        None => return err(StatusCode::BAD_REQUEST, "invalid date"),
    };
    let editor = is_editor(&st, &ctx.agent_id, &ctx.allowed_ns).await;
    let rows = registry_rows(&st).await;
    let names = caller_display_names(&rows, &ctx.agent_id, &raw_ns(&st, &ctx.agent_id));
    let owners = body.owners.clone().unwrap_or_else(|| {
        if names.is_empty() {
            vec![ctx.agent_id.clone()]
        } else {
            names.clone()
        }
    });
    if !editor && !owners.iter().all(|o| names.contains(o)) {
        return err(StatusCode::FORBIDDEN, "仅部门经理/管理员可给他人加临时事项");
    }
    let snapshot = st.plan.rules_snapshot();
    let rule = Rule {
        id: next_adhoc_id(&snapshot.rules, date),
        title: body.title,
        cycle: crate::plan::Cycle::Once,
        due: Due { from: 0, to: 0 },
        months: vec![],
        date: Some(body.date),
        remind_days: body.remind_days.unwrap_or_else(|| vec![0]),
        owners,
        steps: body.steps.unwrap_or_default(),
        basis: "上级临时要求".into(),
        source: body.source.unwrap_or_default(),
        link: String::new(),
        channels: body.channels,
        enabled: true,
    };
    if let Err(e) = validate_rule(&rule, "") {
        return err_json(StatusCode::BAD_REQUEST, json!({"error": e.error, "path": e.path}));
    }
    let (_, rule) = match st.plan.append_rule(rule) {
        Ok(v) => v,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let now = Local::now();
    if let Err(e) = st.plan.sync_instances(now.date_naive(), &now.to_rfc3339()) {
        tracing::warn!(target: "agent.plan", "adhoc 后同步实例失败: {e}");
    }
    ok(json!({"rule": rule}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthContext;
    use crate::plan::runtime::PlanStoreState;
    use crate::plan::{Due, Instance};
    use crate::test_support::{assert_safe_server, build_state};

    fn enabled_store(st: &Arc<AppState>) -> &PlanStore {
        match &st.plan.store {
            PlanStoreState::Enabled(s) => s,
            PlanStoreState::Disabled(reason) => panic!("plan store disabled: {reason}"),
        }
    }

    fn ctx(id: &str, admin: bool) -> AuthContext {
        AuthContext {
            agent_id: id.into(),
            allowed_ns: if admin { vec!["*".into()] } else { vec![] },
            from_usertag: false,
        }
    }

    async fn seed_registry(st: &Arc<AppState>) {
        // 空 DeptCache 快照：避免非 editor 判定在单测里反复打假 Memoria 超时
        *st.dept_cache.lock().await = Some(Arc::new(crate::auth::DeptCache {
            members: std::collections::HashMap::new(),
            managers: std::collections::HashMap::new(),
            refreshed_at: std::time::Instant::now(),
        }));
        *st.plan.registry_cache.lock().expect("registry lock") = Some((
            std::time::Instant::now(),
            vec![
                json!({"agent_id": "jarvis_xu", "display_name": "徐佳琰", "namespace": "agent/jarvis_xu,org/cs-pufa-2nd-thermal/dept/engineering"}),
                json!({"agent_id": "lisi", "display_name": "李四", "namespace": "agent/lisi,org/cs-pufa-2nd-thermal/dept/engineering"}),
            ],
        ));
    }

    fn sample_inst(id: &str, owner: &str) -> Instance {
        let today = Local::now().date_naive();
        Instance {
            id: id.into(),
            rule_id: "m".into(),
            period_key: "2027-01".into(),
            title: "测试计划".into(),
            owners: vec![owner.into()],
            steps: vec![],
            basis: "会议".into(),
            source: "测试".into(),
            due_from: (today - Duration::days(1)).format("%Y-%m-%d").to_string(),
            due_to: (today + Duration::days(3)).format("%Y-%m-%d").to_string(),
            status: Status::Todo,
            snooze_until: None,
            done_at: None,
            done_by: None,
            note: String::new(),
            fires: vec![],
            created_at: "2027-01-01T00:00:00+08:00".into(),
            updated_at: "2027-01-01T00:00:00+08:00".into(),
        }
    }

    async fn json_of(resp: Response) -> Value {
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body bytes");
        serde_json::from_slice(&bytes).expect("json body")
    }

    #[tokio::test]
    async fn items_and_summary_filter_mine_and_enforce_scope_guard() {
        let env = build_state("http://127.0.0.1:1").await;
        assert_safe_server(&env.st).await;
        seed_registry(&env.st).await;
        enabled_store(&env.st)
            .upsert_instances(&[
                sample_inst("m@2027-01", "徐佳琰"),
                sample_inst("x@2027-01", "李四"),
            ])
            .unwrap();

        let mine = handle_plan_items(
            Extension(ctx("jarvis_xu", false)),
            State(env.st.clone()),
            Query(ItemsQuery {
                from: None,
                to: None,
                scope: None,
            }),
        )
        .await;
        assert_eq!(mine.status(), StatusCode::OK);
        assert_eq!(
            mine.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let v = json_of(mine).await;
        let ids: Vec<&str> = v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["m@2027-01"]);

        let forbidden = handle_plan_items(
            Extension(ctx("jarvis_xu", false)),
            State(env.st.clone()),
            Query(ItemsQuery {
                from: None,
                to: None,
                scope: Some("all".into()),
            }),
        )
        .await;
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

        let summary = handle_plan_summary(Extension(ctx("jarvis_xu", false)), State(env.st.clone())).await;
        let sv = json_of(summary).await;
        assert_eq!(sv["editors"], false);
        assert_eq!(sv["due_today"], 1);
        assert_eq!(sv["overdue"], 0);
        assert_eq!(sv["mine_today"][0]["id"], "m@2027-01");
    }

    #[tokio::test]
    async fn status_endpoint_enforces_ownership_and_404() {
        let env = build_state("http://127.0.0.1:1").await;
        assert_safe_server(&env.st).await;
        seed_registry(&env.st).await;
        enabled_store(&env.st)
            .upsert_instances(&[
                sample_inst("m@2027-01", "徐佳琰"),
                sample_inst("x@2027-01", "李四"),
            ])
            .unwrap();

        let forbidden = handle_plan_status(
            Extension(ctx("jarvis_xu", false)),
            State(env.st.clone()),
            Path("x@2027-01".into()),
            Json(StatusBody {
                status: "done".into(),
                snooze_until: None,
                note: None,
            }),
        )
        .await;
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

        let not_found = handle_plan_status(
            Extension(ctx("admin", true)),
            State(env.st.clone()),
            Path("missing@2027-01".into()),
            Json(StatusBody {
                status: "done".into(),
                snooze_until: None,
                note: None,
            }),
        )
        .await;
        assert_eq!(not_found.status(), StatusCode::NOT_FOUND);

        let bad = handle_plan_status(
            Extension(ctx("jarvis_xu", false)),
            State(env.st.clone()),
            Path("m@2027-01".into()),
            Json(StatusBody {
                status: "unknown".into(),
                snooze_until: None,
                note: None,
            }),
        )
        .await;
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

        let done = handle_plan_status(
            Extension(ctx("jarvis_xu", false)),
            State(env.st.clone()),
            Path("m@2027-01".into()),
            Json(StatusBody {
                status: "done".into(),
                snooze_until: None,
                note: Some("已办".into()),
            }),
        )
        .await;
        assert_eq!(done.status(), StatusCode::OK);
        let v = json_of(done).await;
        assert_eq!(v["item"]["status"], "done");
        assert_eq!(v["item"]["done_by"], "jarvis_xu");
        assert_eq!(v["item"]["note"], "已办");
    }

    #[tokio::test]
    async fn rules_put_adhoc_and_owners_known_gates() {
        let env = build_state("http://127.0.0.1:1").await;
        assert_safe_server(&env.st).await;
        seed_registry(&env.st).await;

        let get = handle_plan_rules_get(Extension(ctx("jarvis_xu", false)), State(env.st.clone())).await;
        let gv = json_of(get).await;
        assert_eq!(gv["version"], 1);
        assert_eq!(gv["editors"], false);
        assert_eq!(gv["owners_known"].as_array().unwrap().len(), 2);

        let forbidden = handle_plan_rules_put(
            Extension(ctx("jarvis_xu", false)),
            State(env.st.clone()),
            Json(RulesPutBody { rules: vec![], base_version: None }),
        )
        .await;
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

        let invalid = Rule {
            id: "Bad".into(),
            title: "标题".into(),
            cycle: crate::plan::Cycle::Monthly,
            due: Due { from: 1, to: 5 },
            months: vec![],
            date: None,
            remind_days: vec![1],
            owners: vec!["徐佳琰".into()],
            steps: vec![],
            basis: "会议".into(),
            source: String::new(),
            link: String::new(),
            channels: None,
            enabled: true,
        };
        let bad_put = handle_plan_rules_put(
            Extension(ctx("admin", true)),
            State(env.st.clone()),
            Json(RulesPutBody {
                rules: vec![invalid.clone()],
                base_version: None,
            }),
        )
        .await;
        assert_eq!(bad_put.status(), StatusCode::BAD_REQUEST);
        let bv = json_of(bad_put).await;
        assert_eq!(bv["path"], "rules[0].id");

        let valid_put = handle_plan_rules_put(
            Extension(ctx("admin", true)),
            State(env.st.clone()),
            Json(RulesPutBody { rules: vec![], base_version: None }),
        )
        .await;
        assert_eq!(valid_put.status(), StatusCode::OK);
        assert_eq!(json_of(valid_put).await["version"], 2);

        let forbidden_adhoc = handle_plan_adhoc(
            Extension(ctx("jarvis_xu", false)),
            State(env.st.clone()),
            Json(AdhocBody {
                title: "他人事项".into(),
                owners: Some(vec!["李四".into()]),
                date: "2027-01-10".into(),
                remind_days: None,
                steps: None,
                source: None,
                channels: None,
            }),
        )
        .await;
        assert_eq!(forbidden_adhoc.status(), StatusCode::FORBIDDEN);

        let adhoc = handle_plan_adhoc(
            Extension(ctx("admin", true)),
            State(env.st.clone()),
            Json(AdhocBody {
                title: "临时事项".into(),
                owners: Some(vec!["徐佳琰".into()]),
                date: "2027-01-10".into(),
                remind_days: Some(vec![-1, 0]),
                steps: Some(vec!["办理".into()]),
                source: Some("上级通知".into()),
                channels: None,
            }),
        )
        .await;
        assert_eq!(adhoc.status(), StatusCode::OK);
        let av = json_of(adhoc).await;
        assert_eq!(av["rule"]["id"], "adhoc_20270110_1");
        assert_eq!(av["rule"]["basis"], "上级临时要求");
        assert_eq!(av["rule"]["cycle"], "once");
        assert_eq!(av["rule"]["date"], "2027-01-10");
    }

    #[tokio::test]
    async fn rules_put_optimistic_lock_guards_version_and_adhoc_bumps_it() {
        let env = build_state("http://127.0.0.1:1").await;
        assert_safe_server(&env.st).await;
        seed_registry(&env.st).await;
        let rules_path = std::path::Path::new(&env.st.config_path)
            .parent()
            .expect("config parent")
            .join("plan_rules.json");
        let version_of_disk = || -> i64 {
            let s = std::fs::read_to_string(&rules_path).expect("rules file");
            serde_json::from_str::<crate::plan::RulesFile>(&s)
                .expect("rules json")
                .version
        };

        let stale = handle_plan_rules_put(
            Extension(ctx("admin", true)),
            State(env.st.clone()),
            Json(RulesPutBody {
                rules: vec![],
                base_version: Some(0),
            }),
        )
        .await;
        assert_eq!(stale.status(), StatusCode::CONFLICT);
        assert_eq!(
            stale.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(
            json_of(stale).await,
            json!({"error": "规则已被他人修改（当前版本 1），请刷新后重试"})
        );
        assert_eq!(version_of_disk(), 1);
        assert_eq!(
            json_of(
                handle_plan_rules_get(Extension(ctx("admin", true)), State(env.st.clone())).await
            )
            .await["version"],
            1
        );

        let matched = handle_plan_rules_put(
            Extension(ctx("admin", true)),
            State(env.st.clone()),
            Json(RulesPutBody {
                rules: vec![],
                base_version: Some(1),
            }),
        )
        .await;
        assert_eq!(matched.status(), StatusCode::OK);
        assert_eq!(json_of(matched).await["version"], 2);
        assert_eq!(version_of_disk(), 2);

        let legacy = handle_plan_rules_put(
            Extension(ctx("admin", true)),
            State(env.st.clone()),
            Json(RulesPutBody {
                rules: vec![],
                base_version: None,
            }),
        )
        .await;
        assert_eq!(legacy.status(), StatusCode::OK);
        assert_eq!(json_of(legacy).await["version"], 3);
        assert_eq!(version_of_disk(), 3);

        let adhoc = handle_plan_adhoc(
            Extension(ctx("admin", true)),
            State(env.st.clone()),
            Json(AdhocBody {
                title: "临时事项".into(),
                owners: None,
                date: "2027-01-10".into(),
                remind_days: None,
                steps: None,
                source: None,
                channels: None,
            }),
        )
        .await;
        assert_eq!(adhoc.status(), StatusCode::OK);
        assert_eq!(
            json_of(
                handle_plan_rules_get(Extension(ctx("admin", true)), State(env.st.clone())).await
            )
            .await["version"],
            4
        );
        assert_eq!(version_of_disk(), 4);
    }

    async fn disabled_plan_env() -> (crate::test_support::TestEnv, String) {
        let mut env = build_state("http://127.0.0.1:1").await;
        assert_safe_server(&env.st).await;
        let dir = std::env::temp_dir().join(format!(
            "plan_disabled_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join("plan_reminder.db")).expect("block db path with directory");
        let rt = PlanRuntime::open(&dir);
        let reason = rt.store.disabled_reason().expect("禁用态原因").to_string();
        let _ = std::fs::remove_dir_all(&dir);
        Arc::get_mut(&mut env.st).expect("unique AppState").plan = Arc::new(rt);
        seed_registry(&env.st).await;
        (env, reason)
    }

    #[tokio::test]
    async fn disabled_plan_runtime_returns_503_on_all_six_handlers() {
        let (env, reason) = disabled_plan_env().await;
        let expected = json!({"error": format!("计划提醒模块未启用：{reason}")});
        let responses = vec![
            handle_plan_items(
                Extension(ctx("admin", true)),
                State(env.st.clone()),
                Query(ItemsQuery { from: None, to: None, scope: None }),
            )
            .await,
            handle_plan_summary(Extension(ctx("admin", true)), State(env.st.clone())).await,
            handle_plan_status(
                Extension(ctx("admin", true)),
                State(env.st.clone()),
                Path("m@2027-01".into()),
                Json(StatusBody {
                    status: "done".into(),
                    snooze_until: None,
                    note: None,
                }),
            )
            .await,
            handle_plan_rules_get(Extension(ctx("admin", true)), State(env.st.clone())).await,
            handle_plan_rules_put(
                Extension(ctx("admin", true)),
                State(env.st.clone()),
                Json(RulesPutBody { rules: vec![], base_version: None }),
            )
            .await,
            handle_plan_adhoc(
                Extension(ctx("admin", true)),
                State(env.st.clone()),
                Json(AdhocBody {
                    title: "临时事项".into(),
                    owners: None,
                    date: "2027-01-10".into(),
                    remind_days: None,
                    steps: None,
                    source: None,
                    channels: None,
                }),
            )
            .await,
        ];
        assert_eq!(responses.len(), 6);
        for resp in responses {
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(json_of(resp).await, expected);
        }
        spawn_plan_loop(env.st.clone());
    }

    #[test]
    fn spawn_plan_loop_returns_before_spawning_when_disabled() {
        let src = include_str!("plan.rs");
        let body = src
            .rsplit("pub(crate) fn spawn_plan_loop")
            .next()
            .expect("spawn loop fn")
            .split_once('{')
            .expect("spawn loop body")
            .1;
        let guard = body.find(concat!("disabled_", "reason()")).expect("disabled guard");
        let spawn = body.find(concat!("tokio::", "spawn(")).expect("tokio spawn");
        assert!(guard < spawn, "禁用态须在 tokio::spawn 之前返回");
    }
}

/// 调度循环：在 agent 就绪后由 bootstrap spawn；首轮跳过立即执行（bootstrap.rs:303-308 范式）。
pub(crate) fn spawn_plan_loop(st: Arc<AppState>) {
    if st.plan.store.disabled_reason().is_some() {
        return; // 禁用态不起调度循环
    }
    let secs = st.plan.tick_secs().clamp(10, 86_400);
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(std::time::Duration::from_secs(secs));
        timer.tick().await;
        loop {
            timer.tick().await;
            let agent = st.agent.lock().await.clone();
            st.plan.tick(agent, Local::now()).await;
        }
    });
}
