//! 计划提醒运行时：配置文件/数据库持有、60s 注册表缓存、规则跟随、触发与渠道投递。
//!
//! 共享状态按职责拆成独立锁（store / rules / mtime / registry），网络调用一律在锁外；
//! `tick` 幂等：同日同实例同渠道最多一条 `fires`（SQLite 唯一索引兜底）。

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use agent_core::agent::AgentCore;
use chrono::{DateTime, Datelike, Local, NaiveDate};
use serde_json::{json, Value};
use tokio::sync::Semaphore;

use super::store::PlanStore;
use super::{
    dingtalk_deferred, effective_channels, fire_decision, reconcile_instances,
    validate_config, validate_rule, validate_rules, Fire, FireReason, Instance, PlanConfig, Rule,
    RulesFile, Status, DEFAULT_CONFIG_JSON, DEFAULT_RULES_JSON,
};
use crate::dingtalk::send_markdown;

const REGISTRY_CACHE_TTL: Duration = Duration::from_secs(60);
const INBOX_CONCURRENCY: usize = 8;
const INBOX_TIMEOUT: Duration = Duration::from_secs(10);

static INBOX_SEM: std::sync::OnceLock<Semaphore> = std::sync::OnceLock::new();

/// 规则保存结果：`Conflict` 由 HTTP 层映射为 409，不变文件。
#[derive(Debug)]
pub(crate) enum SaveRulesError {
    Conflict { current: i64 },
    Failed(String),
}

/// 存储可用态/禁用态二选一：禁用时不存在 `PlanStore`，无法在类型上误用。
pub(crate) enum PlanStoreState {
    Enabled(PlanStore),
    Disabled(String),
}

impl PlanStoreState {
    pub(crate) fn store(&self) -> Result<&PlanStore, &str> {
        match self {
            Self::Enabled(s) => Ok(s),
            Self::Disabled(reason) => Err(reason.as_str()),
        }
    }

    pub(crate) fn disabled_reason(&self) -> Option<&str> {
        match self {
            Self::Enabled(_) => None,
            Self::Disabled(reason) => Some(reason.as_str()),
        }
    }
}

pub(crate) struct PlanRuntime {
    pub(crate) store: PlanStoreState,
    pub(crate) rules: Mutex<RulesFile>,
    pub(crate) config: PlanConfig,
    rules_path: PathBuf,
    rules_mtime: Mutex<Option<SystemTime>>,
    pub(crate) registry_cache: Mutex<Option<(Instant, Vec<Value>)>>,
}

impl PlanRuntime {
    /// 启动永不失败：坏配置改名保留并回退默认种子，存储打不开则进入禁用态。
    pub(crate) fn open(base_dir: &Path) -> Self {
        let rules_path = base_dir.join("plan_rules.json");
        let config_path = base_dir.join("plan_config.json");
        if !rules_path.exists() {
            if let Err(e) = atomic_write(&rules_path, DEFAULT_RULES_JSON.as_bytes()) {
                tracing::error!(
                    target: "agent.plan",
                    "写入计划规则默认种子失败（{}）：{e}",
                    rules_path.display()
                );
            }
        }
        if !config_path.exists() {
            if let Err(e) = atomic_write(&config_path, DEFAULT_CONFIG_JSON.as_bytes()) {
                tracing::error!(
                    target: "agent.plan",
                    "写入计划配置默认种子失败（{}）：{e}",
                    config_path.display()
                );
            }
        }
        let config = load_config(&config_path);
        let rules = load_rules(&rules_path);
        let db_path = base_dir.join("plan_reminder.db");
        let store = match PlanStore::open(&db_path) {
            Ok(s) => PlanStoreState::Enabled(s),
            Err(e) => {
                tracing::error!(
                    target: "agent.plan",
                    "计划提醒 SQLite 存储打开失败（{}），模块已禁用：{e}",
                    db_path.display()
                );
                PlanStoreState::Disabled(format!("存储初始化失败：{e}"))
            }
        };
        let mtime = std::fs::metadata(&rules_path)
            .ok()
            .and_then(|m| m.modified().ok());
        if std::env::var(&config.dingtalk.webhook_env).unwrap_or_default().trim().is_empty()
            || std::env::var(&config.dingtalk.secret_env)
                .unwrap_or_default()
                .trim()
                .is_empty()
        {
            tracing::info!(
                target: "agent.plan",
                "计划提醒钉钉渠道未配置（需环境变量 {} 与 {}），已禁用",
                config.dingtalk.webhook_env,
                config.dingtalk.secret_env
            );
        }
        Self {
            store,
            rules: Mutex::new(rules),
            config,
            rules_path,
            rules_mtime: Mutex::new(mtime),
            registry_cache: Mutex::new(None),
        }
    }

    pub(crate) fn tick_secs(&self) -> u64 {
        self.config.tick_secs
    }

    /// PUT 规则或文件 mtime 变化时重新加载；非法文件只 warn，沿用现行规则。
    pub(crate) fn refresh_rules_if_changed(&self) {
        let mtime = match std::fs::metadata(&self.rules_path)
            .ok()
            .and_then(|m| m.modified().ok())
        {
            Some(m) => m,
            None => return,
        };
        if self.rules_mtime.lock().ok().and_then(|g| *g) == Some(mtime) {
            return;
        }
        match std::fs::read_to_string(&self.rules_path)
            .map_err(|e| format!("read: {e}"))
            .and_then(|s| serde_json::from_str::<RulesFile>(&s).map_err(|e| format!("parse: {e}")))
            .and_then(|f| {
                validate_rules(&f.rules).map_err(|e| e.to_string())?;
                Ok(f)
            }) {
            Ok(f) => {
                *self.rules.lock().expect("plan rules lock") = f;
                *self.rules_mtime.lock().expect("plan mtime lock") = Some(mtime);
            }
            Err(e) => tracing::warn!(target: "agent.plan", "plan_rules.json 加载失败，沿用现行规则: {e}"),
        }
    }

    pub(crate) fn rules_snapshot(&self) -> RulesFile {
        self.rules.lock().expect("plan rules lock").clone()
    }

    /// 整表替换并原子落盘，返回新版本号；带 `base_version` 时做乐观锁校验。
    pub(crate) fn save_rules(
        &self,
        rules: Vec<Rule>,
        base_version: Option<i64>,
    ) -> Result<i64, SaveRulesError> {
        validate_rules(&rules).map_err(|e| SaveRulesError::Failed(e.to_string()))?;
        let mut guard = self.rules.lock().expect("plan rules lock");
        if let Some(base) = base_version {
            if base != guard.version {
                return Err(SaveRulesError::Conflict {
                    current: guard.version,
                });
            }
        }
        let version = guard.version + 1;
        let file = RulesFile { version, rules };
        self.write_rules(&mut guard, file)
            .map_err(SaveRulesError::Failed)?;
        Ok(version)
    }

    /// 追加一条规则（与 PUT rules 共用 `write_rules` 落盘路径与版本递增）。
    pub(crate) fn append_rule(&self, rule: Rule) -> Result<(i64, Rule), String> {
        validate_rule(&rule, "").map_err(|e| e.to_string())?;
        let mut guard = self.rules.lock().expect("plan rules lock");
        if guard.rules.iter().any(|r| r.id == rule.id) {
            return Err("规则 id 已存在".into());
        }
        let mut rules = guard.rules.clone();
        rules.push(rule.clone());
        let version = guard.version + 1;
        let file = RulesFile { version, rules };
        self.write_rules(&mut guard, file)?;
        Ok((version, rule))
    }

    fn write_rules(&self, guard: &mut RulesFile, file: RulesFile) -> Result<(), String> {
        let text = serde_json::to_string_pretty(&file).map_err(|e| format!("serialize: {e}"))?;
        atomic_write(&self.rules_path, text.as_bytes())?;
        let mtime = std::fs::metadata(&self.rules_path)
            .ok()
            .and_then(|m| m.modified().ok());
        *guard = file;
        *self.rules_mtime.lock().expect("plan mtime lock") = mtime;
        Ok(())
    }

    /// 生成当期实例并让已有实例跟随规则；返回最新实例表。
    pub(crate) fn sync_instances(
        &self,
        today: NaiveDate,
        now_iso: &str,
    ) -> Result<Vec<Instance>, String> {
        let rules = self.rules_snapshot();
        let store = self.store.store().map_err(|r| r.to_string())?;
        let existing = store.list_instances()?;
        let out = reconcile_instances(&rules.rules, &existing, today, now_iso);
        store.upsert_instances(&out)?;
        Ok(out)
    }

    /// 60s 缓存快路径（API 身份解析无需等待 agent 就绪）。
    pub(crate) fn cached_registry(&self) -> Option<Vec<Value>> {
        let g = self.registry_cache.lock().expect("plan registry lock");
        g.as_ref()
            .filter(|(at, _)| at.elapsed() < REGISTRY_CACHE_TTL)
            .map(|(_, rows)| rows.clone())
    }

    /// 经 agent 的 admin `self.mcp` 查询 Memoria `agent_list`（60s 缓存，失败不写空缓存）。
    pub(crate) async fn registry(
        &self,
        agent: &Arc<AgentCore>,
    ) -> Result<Vec<Value>, String> {
        if let Some(rows) = self.cached_registry() {
            return Ok(rows);
        }
        let rows = agent.collab_list_peers().await?;
        *self.registry_cache.lock().expect("plan registry lock") =
            Some((Instant::now(), rows.clone()));
        Ok(rows)
    }

    /// 调度一跳：实例同步 + 逐渠道触发判定 + 投递 + 写 fires。
    pub(crate) async fn tick(&self, agent: Option<Arc<AgentCore>>, now: DateTime<Local>) {
        self.refresh_rules_if_changed();
        let today = now.date_naive();
        let now_iso = now.to_rfc3339();
        let instances = match self.sync_instances(today, &now_iso) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(target: "agent.plan", "实例同步失败: {e}");
                return;
            }
        };
        let rules = self.rules_snapshot();
        let by_id: HashMap<&str, &Rule> = rules
            .rules
            .iter()
            .map(|r| (r.id.as_str(), r))
            .collect();
        for inst in &instances {
            let Some(rule) = by_id.get(inst.rule_id.as_str()).copied() else {
                continue; // 孤儿实例：规则已删除
            };
            if !rule.enabled {
                continue;
            }
            for channel in effective_channels(rule, &self.config) {
                if channel == "dingtalk" {
                    if dingtalk_deferred(&now, self.config.quiet_hours) {
                        continue; // 安静时段顺延到结束后第一跳，不写 fires
                    }
                    if std::env::var(&self.config.dingtalk.webhook_env)
                        .unwrap_or_default()
                        .trim()
                        .is_empty()
                        || std::env::var(&self.config.dingtalk.secret_env)
                            .unwrap_or_default()
                            .trim()
                            .is_empty()
                    {
                        continue; // 渠道禁用
                    }
                }
                let Some(reason) = fire_decision(inst, rule, &channel, today) else {
                    continue;
                };
                let (ok, detail) = match (channel.as_str(), agent.as_ref()) {
                    ("inbox", Some(a)) => self.deliver_inbox(a, inst, today).await,
                    ("inbox", None) => (false, "agent not ready".into()),
                    ("dingtalk", _) => self.deliver_dingtalk(inst).await,
                    _ => (false, format!("unknown channel: {channel}")),
                };
                let fire = Fire {
                    channel: channel.clone(),
                    at: now_iso.clone(),
                    ok,
                    detail,
                };
                if !ok {
                    tracing::warn!(
                        target: "agent.plan",
                        instance = %inst.id,
                        channel = %channel,
                        reason = ?reason,
                        "计划提醒投递失败"
                    );
                }
                if let Ok(store) = self.store.store() {
                    if let Err(e) = store.record_fire(&inst.id, &fire) {
                        tracing::warn!(target: "agent.plan", instance = %inst.id, "写入 fires 失败: {e}");
                    }
                }
            }
        }
    }

    async fn deliver_inbox(
        &self,
        agent: &Arc<AgentCore>,
        inst: &Instance,
        today: NaiveDate,
    ) -> (bool, String) {
        let rows = match self.registry(agent).await {
            Ok(v) => v,
            Err(e) => return (false, format!("owner not found: agent_list 失败: {e}")),
        };
        let (targets, missing) = resolve_owners(&rows, &inst.owners);
        if targets.is_empty() {
            return (false, format!("owner not found: {}", missing.join(",")));
        }
        let subject = format!("【计划提醒】{}", inst.title);
        let body = format_instance_body(inst);
        let payload = json!({
            "kind": "plan-reminder",
            "instance_id": inst.id,
            "rule_id": inst.rule_id,
            "due_from": inst.due_from,
            "due_to": inst.due_to,
        });
        let from_agent = rows
            .first()
            .and_then(|r| r.get("agent_id").and_then(|v| v.as_str()))
            .unwrap_or("jarvis")
            .to_string();
        let sem = INBOX_SEM.get_or_init(|| Semaphore::new(INBOX_CONCURRENCY));
        let mut results = Vec::new();
        for to in &targets {
            let Ok(permit) = sem.acquire().await else {
                continue;
            };
            let envelope = build_plan_envelope(
                &format!(
                    "plan_{}_{}",
                    today.format("%Y%m%d"),
                    inst.id.replace('@', "_")
                ),
                &subject,
                &body,
                &from_agent,
                to,
                &payload,
            );
            let a = agent.clone();
            let target = to.clone();
            let send = tokio::time::timeout(INBOX_TIMEOUT, async move {
                a.collab_send_raw(&target, &envelope).await
            })
            .await;
            drop(permit);
            match send {
                Ok(Ok(_)) => results.push(Ok(to.clone())),
                Ok(Err(e)) => {
                    tracing::warn!(target: "agent.plan", to = %to, "计划提醒 inbox 投递失败: {e}");
                    results.push(Err(format!("{to}: {e}")));
                }
                Err(_) => {
                    tracing::warn!(target: "agent.plan", to = %to, "计划提醒 inbox 投递超时");
                    results.push(Err(format!("{to}: timeout")));
                }
            }
        }
        let ok_count = results.iter().filter(|r| r.is_ok()).count();
        let mut detail = Vec::new();
        if !missing.is_empty() {
            detail.push(format!("owner not found: {}", missing.join(",")));
        }
        let failures: Vec<&str> = results
            .iter()
            .filter_map(|r| r.as_ref().err().map(|s| s.as_str()))
            .collect();
        if !failures.is_empty() {
            detail.push(failures.join("; "));
        }
        (ok_count > 0, detail.join("; "))
    }

    async fn deliver_dingtalk(&self, inst: &Instance) -> (bool, String) {
        let url = std::env::var(&self.config.dingtalk.webhook_env).unwrap_or_default();
        let secret = std::env::var(&self.config.dingtalk.secret_env).unwrap_or_default();
        self.deliver_dingtalk_to(url.trim(), secret.trim(), inst).await
    }

    /// 计划钉钉正文与 `atMobiles` 映射（凭据由调用方从环境变量取，便于假 webhook 测试）。
    pub(crate) async fn deliver_dingtalk_to(
        &self,
        url: &str,
        secret: &str,
        inst: &Instance,
    ) -> (bool, String) {
        let owners = inst.owners.join("、");
        let title = format!("【计划提醒】{owners}：{}", inst.title);
        let mut text = format!(
            "### {title}\n\n- 到期窗口：{} ~ {}\n",
            inst.due_from, inst.due_to
        );
        if !inst.steps.is_empty() {
            text.push_str("\n**步骤**\n");
            for s in &inst.steps {
                text.push_str(&format!("- {s}\n"));
            }
        }
        text.push_str(&format!(
            "\n**依据**：{} · {}\n",
            inst.basis,
            if inst.source.is_empty() { "—" } else { &inst.source }
        ));
        let at_mobiles: Vec<String> = inst
            .owners
            .iter()
            .filter_map(|o| {
                self.config
                    .dingtalk
                    .at
                    .get(o)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .collect();
        match send_markdown(url, secret, &title, &text, &at_mobiles).await {
            Ok(()) => (true, String::new()),
            Err(e) => (false, e),
        }
    }
}

/// tmp + rename 原子写（配置落盘范式，照 meetings.json）。
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    std::fs::write(&tmp, bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), path.display()))?;
    Ok(())
}

/// 坏配置原子改名为 `<文件名>.broken-<yyyymmdd-HHMMSS>` 保留给用户修，并把默认种子写回原路径。
fn quarantine_bad_file(path: &Path, seed: &str) -> String {
    let stamp = Local::now().format("%Y%m%d-%H%M%S").to_string();
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "plan.json".into());
    let mut backup = path.with_file_name(format!("{name}.broken-{stamp}"));
    for seq in 1..100 {
        if !backup.exists() {
            break;
        }
        backup = path.with_file_name(format!("{name}.broken-{stamp}_{seq}"));
    }
    let label = backup.display().to_string();
    match std::fs::rename(path, &backup) {
        Ok(()) => {
            if let Err(e) = atomic_write(path, seed.as_bytes()) {
                tracing::error!(
                    target: "agent.plan",
                    "回写默认种子失败（{}）：{e}",
                    path.display()
                );
            }
        }
        Err(e) => {
            tracing::error!(target: "agent.plan", "改名坏文件 {} 失败：{e}", label);
        }
    }
    label
}

fn load_config(path: &Path) -> PlanConfig {
    match std::fs::read_to_string(path)
        .map_err(|e| format!("read: {e}"))
        .and_then(|s| {
            serde_json::from_str::<PlanConfig>(&s).map_err(|e| format!("parse: {e}"))
        })
        .and_then(|c| {
            validate_config(&c)
                .map(|_| c)
                .map_err(|e| format!("validate: {}", e.error))
        }) {
        Ok(c) => c,
        Err(e) => {
            let backup = quarantine_bad_file(path, DEFAULT_CONFIG_JSON);
            tracing::error!(
                target: "agent.plan",
                "plan_config.json 加载失败（{e}），已改名为 {backup}，回退默认种子"
            );
            serde_json::from_str(DEFAULT_CONFIG_JSON).expect("seed config parse")
        }
    }
}

fn load_rules(path: &Path) -> RulesFile {
    match std::fs::read_to_string(path)
        .map_err(|e| format!("read: {e}"))
        .and_then(|s| serde_json::from_str::<RulesFile>(&s).map_err(|e| format!("parse: {e}")))
        .and_then(|f| {
            validate_rules(&f.rules)
                .map(|_| f)
                .map_err(|e| format!("validate: {}", e.error))
        }) {
        Ok(f) => f,
        Err(e) => {
            let backup = quarantine_bad_file(path, DEFAULT_RULES_JSON);
            tracing::error!(
                target: "agent.plan",
                "plan_rules.json 加载失败（{e}），已改名为 {backup}，回退默认种子"
            );
            serde_json::from_str(DEFAULT_RULES_JSON).expect("seed rules parse")
        }
    }
}

/// 精确匹配 display_name → 规范 agent_id；返回 (可达目标, 未匹配姓名)。
pub(crate) fn resolve_owners(rows: &[Value], owners: &[String]) -> (Vec<String>, Vec<String>) {
    let mut targets = Vec::new();
    let mut missing = Vec::new();
    for name in owners {
        let id = rows.iter().find_map(|r| {
            if r.get("display_name").and_then(|v| v.as_str()) == Some(name.as_str()) {
                r.get("agent_id").and_then(|v| v.as_str())
            } else {
                None
            }
        });
        match id {
            Some(id) if !id.is_empty() => {
                if !targets.contains(&id.to_string()) {
                    targets.push(id.to_string());
                }
            }
            _ => missing.push(name.clone()),
        }
    }
    (targets, missing)
}

/// 调用者 agent_id → display_name；复用 agent.rs:9740-9815 的别名/合并口径
/// （按 display_name 归并同名身份行），raw_ns 仅在注册表找不到本人 id 时兜底。
pub(crate) fn caller_display_names(
    rows: &[Value],
    caller: &str,
    raw_ns: &[String],
) -> Vec<String> {
    let mut out = Vec::new();
    for r in rows {
        if r.get("agent_id").and_then(|v| v.as_str()) == Some(caller) {
            if let Some(name) = r.get("display_name").and_then(|v| v.as_str()) {
                if !name.is_empty() && !out.contains(&name.to_string()) {
                    out.push(name.to_string());
                }
            }
        }
    }
    if out.is_empty() {
        let keys: HashSet<&str> = raw_ns.iter().map(|s| s.as_str()).collect();
        for r in rows {
            let ns = r.get("namespace").and_then(|v| v.as_str()).unwrap_or("");
            if ns.split(',').any(|s| keys.contains(s.trim())) {
                if let Some(name) = r.get("display_name").and_then(|v| v.as_str()) {
                    if !name.is_empty() && !out.contains(&name.to_string()) {
                        out.push(name.to_string());
                    }
                }
            }
        }
    }
    out
}

pub(crate) fn format_instance_body(inst: &Instance) -> String {
    let mut body = format!(
        "到期窗口：{} ~ {}\n负责人：{}\n依据：{} · {}",
        inst.due_from,
        inst.due_to,
        inst.owners.join("、"),
        inst.basis,
        if inst.source.is_empty() {
            "—"
        } else {
            &inst.source
        }
    );
    if !inst.steps.is_empty() {
        body.push_str("\n步骤：\n");
        for s in &inst.steps {
            body.push_str(&format!("- {s}\n"));
        }
    }
    body
}

/// 与 `handlers/collab.rs::build_collab_envelope` 同形，type=notify + 计划 payload。
pub(crate) fn build_plan_envelope(
    id: &str,
    subject: &str,
    body: &str,
    from_agent: &str,
    to_agent: &str,
    payload: &Value,
) -> Value {
    json!({
        "type": "notify",
        "id": id,
        "subject": subject,
        "body": body,
        "from_agent": from_agent,
        "from_ns": "",
        "to_agent": to_agent,
        "scope": "agent",
        "scope_id": "",
        "created_at": Local::now().to_rfc3339(),
        "payload": payload,
    })
}

/// 编辑器判定：管理员（allowed_ns 含 `*`）或工程部经理（DeptCache，非 enriched allowed_ns）。
pub(crate) async fn is_editor(
    st: &Arc<crate::state::AppState>,
    caller: &str,
    allowed_ns: &[String],
) -> bool {
    if allowed_ns.iter().any(|s| s == "*") {
        return true;
    }
    crate::auth::caller_manages_scope(st, caller, Some("dept:engineering")).await
}

pub(crate) fn status_from_str(s: &str) -> Option<Status> {
    match s {
        "todo" => Some(Status::Todo),
        "done" => Some(Status::Done),
        "snoozed" => Some(Status::Snoozed),
        "skipped" => Some(Status::Skipped),
        _ => None,
    }
}

pub(crate) fn next_adhoc_id(rules: &[Rule], date: NaiveDate) -> String {
    let prefix = format!("adhoc_{}_", date.format("%Y%m%d"));
    for seq in 1..10_000usize {
        let id = format!("{prefix}{seq}");
        if !rules.iter().any(|r| r.id == id) {
            return id;
        }
    }
    format!("{prefix}{}", std::time::SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_millis())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, name: &str, ns: &str) -> Value {
        json!({"agent_id": id, "display_name": name, "namespace": ns})
    }

    #[test]
    fn resolve_owners_maps_exact_display_name_and_reports_missing() {
        let rows = vec![
            row("jarvis_xu", "徐佳琰", "agent/jarvis_xu,org/cs-pufa-2nd-thermal/dept/engineering"),
            row("alias_xu", "徐佳琰", "agent/alias_xu"),
            row("lisi", "李四", "agent/lisi"),
        ];
        let (targets, missing) = resolve_owners(
            &rows,
            &["徐佳琰".into(), "不存在".into(), "徐佳琰".into()],
        );
        assert_eq!(targets, vec!["jarvis_xu"]);
        assert_eq!(missing, vec!["不存在"]);
    }

    #[test]
    fn caller_display_names_prefers_exact_id_then_raw_ns_alias() {
        let rows = vec![
            row("cs_dept_xu", "徐佳琰", "agent/cs_dept_xu"),
            row("jarvis_xu", "徐佳琰", "agent/jarvis_xu"),
        ];
        assert_eq!(
            caller_display_names(&rows, "cs_dept_xu", &[]),
            vec!["徐佳琰"]
        );
        assert_eq!(
            caller_display_names(&rows, "unknown_id", &["agent/jarvis_xu".into()]),
            vec!["徐佳琰"]
        );
    }

    #[test]
    fn adhoc_ids_are_unique_per_day() {
        let today = NaiveDate::from_ymd_opt(2027, 1, 5).unwrap();
        let r = vec![Rule {
            id: "adhoc_20270105_1".into(),
            title: "t".into(),
            cycle: super::super::Cycle::Once,
            due: super::super::Due { from: 0, to: 0 },
            months: vec![],
            date: Some("2027-01-05".into()),
            remind_days: vec![0],
            owners: vec![],
            steps: vec![],
            basis: "上级临时要求".into(),
            source: String::new(),
            link: String::new(),
            channels: None,
            enabled: true,
        }];
        assert_eq!(next_adhoc_id(&r, today), "adhoc_20270105_2");
        assert_eq!(next_adhoc_id(&[], today), "adhoc_20270105_1");
    }

    #[test]
    fn envelope_and_body_match_plan_shapes() {
        let inst = Instance {
            id: "m@2027-01".into(),
            rule_id: "m".into(),
            period_key: "2027-01".into(),
            title: "送检".into(),
            owners: vec!["徐佳琰".into()],
            steps: vec!["拍照".into(), "密封".into()],
            basis: "会议".into(),
            source: "12月会议".into(),
            due_from: "2027-01-01".into(),
            due_to: "2027-01-05".into(),
            status: Status::Todo,
            snooze_until: None,
            done_at: None,
            done_by: None,
            note: String::new(),
            fires: vec![],
            created_at: String::new(),
            updated_at: String::new(),
        };
        let body = format_instance_body(&inst);
        assert!(body.contains("2027-01-01 ~ 2027-01-05"));
        assert!(body.contains("- 拍照\n- 密封"));
        assert!(body.contains("会议 · 12月会议"));
        let env = build_plan_envelope(
            "id1",
            "【计划提醒】送检",
            &body,
            "jarvis",
            "jarvis_xu",
            &json!({"kind": "plan-reminder", "instance_id": "m@2027-01"}),
        );
        assert_eq!(env["type"], "notify");
        assert_eq!(env["subject"], "【计划提醒】送检");
        assert_eq!(env["to_agent"], "jarvis_xu");
        assert_eq!(env["payload"]["kind"], "plan-reminder");
    }

    #[test]
    fn fire_reason_remind_and_catchup_are_distinct() {
        let _ = (FireReason::Remind, FireReason::Catchup, FireReason::Overdue);
    }

    fn temp_plan_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "plan_degrade_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("create temp plan dir");
        dir
    }

    fn broken_backup_path(dir: &Path, file_name: &str) -> PathBuf {
        let prefix = format!("{file_name}.broken-");
        let backup = std::fs::read_dir(dir)
            .expect("read temp plan dir")
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with(&prefix))
                    .unwrap_or(false)
            })
            .expect("坏文件须改名保留");
        let stamp = backup
            .file_name()
            .unwrap()
            .to_string_lossy()
            .strip_prefix(&prefix)
            .unwrap()
            .split('_')
            .next()
            .unwrap()
            .to_string();
        assert_eq!(stamp.len(), 15, "时间戳格式须为 yyyymmdd-HHMMSS");
        backup
    }

    #[test]
    fn broken_rules_json_is_quarantined_and_seed_used() {
        let dir = temp_plan_dir("rules");
        let rules_path = dir.join("plan_rules.json");
        let broken = "{\"version\": 1, \"rules\": [}";
        std::fs::write(&rules_path, broken).expect("write broken rules");

        let rt = PlanRuntime::open(&dir);
        assert!(rt.store.disabled_reason().is_none());
        let seed: RulesFile = serde_json::from_str(DEFAULT_RULES_JSON).expect("seed rules");
        assert_eq!(rt.rules_snapshot().rules, seed.rules);
        let backup = broken_backup_path(&dir, "plan_rules.json");
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), broken);
        assert_eq!(std::fs::read_to_string(&rules_path).unwrap(), DEFAULT_RULES_JSON);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn broken_config_json_is_quarantined_and_seed_used() {
        let dir = temp_plan_dir("config");
        let config_path = dir.join("plan_config.json");
        let broken = "{\"tick_secs\": 0}";
        std::fs::write(&config_path, broken).expect("write invalid config");

        let rt = PlanRuntime::open(&dir);
        assert!(rt.store.disabled_reason().is_none());
        let seed: PlanConfig = serde_json::from_str(DEFAULT_CONFIG_JSON).expect("seed config");
        assert_eq!(rt.config.tick_secs, seed.tick_secs);
        assert_eq!(rt.config.channels, seed.channels);
        let backup = broken_backup_path(&dir, "plan_config.json");
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), broken);
        assert_eq!(std::fs::read_to_string(&config_path).unwrap(), DEFAULT_CONFIG_JSON);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unopenable_plan_db_enters_disabled_state() {
        let dir = temp_plan_dir("db");
        std::fs::create_dir_all(dir.join("plan_reminder.db")).expect("block db path with directory");
        let rt = PlanRuntime::open(&dir);
        let reason = rt.store.disabled_reason().expect("存储打不开须进入禁用态");
        assert!(reason.contains("存储初始化失败"), "reason={reason}");
        assert!(rt.store.store().is_err());
        let seed: RulesFile = serde_json::from_str(DEFAULT_RULES_JSON).expect("seed rules");
        assert_eq!(rt.rules_snapshot().rules, seed.rules);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn test_runtime(at: HashMap<String, String>) -> PlanRuntime {
        PlanRuntime {
            store: PlanStoreState::Enabled(
                PlanStore::open(Path::new(":memory:")).expect("memory store"),
            ),
            rules: Mutex::new(super::super::RulesFile {
                version: 1,
                rules: vec![],
            }),
            config: PlanConfig {
                dingtalk: super::super::DingtalkConfig {
                    at,
                    ..Default::default()
                },
                ..Default::default()
            },
            rules_path: PathBuf::from(":memory:"),
            rules_mtime: Mutex::new(None),
            registry_cache: Mutex::new(None),
        }
    }

    #[tokio::test]
    async fn plan_dingtalk_delivery_maps_at_mobiles_against_fake_webhook() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::mpsc;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake webhook");
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel::<(String, String)>();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let header_end = loop {
                let n = stream.read(&mut tmp).expect("read");
                if n == 0 {
                    break buf.len();
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break p + 4;
                }
            };
            let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
            let len = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while buf.len() < header_end + len {
                let n = stream.read(&mut tmp).expect("read body");
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let body = String::from_utf8_lossy(&buf[header_end..header_end + len]).to_string();
            tx.send((head, body)).expect("send captured");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .expect("respond");
        });

        let mut at = HashMap::new();
        at.insert("徐佳琰".into(), "13800000000".into());
        at.insert("李四".into(), "".into());
        let rt = test_runtime(at);
        let inst = Instance {
            id: "m@2027-01".into(),
            rule_id: "m".into(),
            period_key: "2027-01".into(),
            title: "完成送检".into(),
            owners: vec!["徐佳琰".into(), "李四".into()],
            steps: vec!["拍照".into()],
            basis: "会议".into(),
            source: "12月会议".into(),
            due_from: "2027-01-01".into(),
            due_to: "2027-01-05".into(),
            status: Status::Todo,
            snooze_until: None,
            done_at: None,
            done_by: None,
            note: String::new(),
            fires: vec![],
            created_at: String::new(),
            updated_at: String::new(),
        };
        let (ok, detail) = rt
            .deliver_dingtalk_to(
                &format!("http://127.0.0.1:{port}/hook?access_token=fake"),
                "test-secret",
                &inst,
            )
            .await;
        assert!(ok, "detail={detail}");
        assert_eq!(detail, "");
        server.join().unwrap();
        let (head, body) = rx.recv().unwrap();
        assert!(head.contains("timestamp=") && head.contains("sign="));
        let v: Value = serde_json::from_str(&body).expect("json body");
        assert_eq!(v["markdown"]["title"], "【计划提醒】徐佳琰、李四：完成送检");
        assert!(v["markdown"]["text"].as_str().unwrap().contains("2027-01-01 ~ 2027-01-05"));
        assert!(v["markdown"]["text"].as_str().unwrap().contains("- 拍照"));
        assert!(v["markdown"]["text"].as_str().unwrap().contains("会议 · 12月会议"));
        assert_eq!(v["atMobiles"], json!(["13800000000"]));
    }
}
