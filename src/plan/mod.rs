//! 月度/季度计划提醒的纯逻辑层（规则校验、周期折算、实例跟随、触发判定、安静时段）。
//!
//! 这里不碰 SQLite、网络与时钟：所有时间以调用方传入的 `NaiveDate` / `DateTime<Local>`
//! 为准，便于逐条枚举月末、ISO 跨年周、补发与幂等边界。

pub(crate) mod runtime;
pub(crate) mod store;

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Datelike, Duration, Local, NaiveDate, NaiveTime, Timelike, Weekday};
use serde::{Deserialize, Serialize};

pub(crate) const DEFAULT_RULES_JSON: &str = include_str!("../../defaults/plan_rules.json");
pub(crate) const DEFAULT_CONFIG_JSON: &str = include_str!("../../defaults/plan_config.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Cycle {
    Weekly,
    Monthly,
    Quarterly,
    Once,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Status {
    Todo,
    Done,
    Snoozed,
    Skipped,
}

impl Status {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Status::Todo => "todo",
            Status::Done => "done",
            Status::Snoozed => "snoozed",
            Status::Skipped => "skipped",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Due {
    pub(crate) from: i32,
    pub(crate) to: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Rule {
    pub(crate) id: String,
    pub(crate) title: String,
    pub(crate) cycle: Cycle,
    pub(crate) due: Due,
    #[serde(default)]
    pub(crate) months: Vec<u32>,
    #[serde(default)]
    pub(crate) date: Option<String>,
    pub(crate) remind_days: Vec<i32>,
    pub(crate) owners: Vec<String>,
    #[serde(default)]
    pub(crate) steps: Vec<String>,
    pub(crate) basis: String,
    #[serde(default)]
    pub(crate) source: String,
    #[serde(default)]
    pub(crate) link: String,
    #[serde(default)]
    pub(crate) channels: Option<Vec<String>>,
    #[serde(default = "default_enabled")]
    pub(crate) enabled: bool,
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RulesFile {
    #[serde(default = "default_version")]
    pub(crate) version: i64,
    #[serde(default)]
    pub(crate) rules: Vec<Rule>,
}

fn default_version() -> i64 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Fire {
    pub(crate) channel: String,
    pub(crate) at: String,
    pub(crate) ok: bool,
    #[serde(default)]
    pub(crate) detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Instance {
    pub(crate) id: String,
    pub(crate) rule_id: String,
    pub(crate) period_key: String,
    pub(crate) title: String,
    pub(crate) owners: Vec<String>,
    pub(crate) steps: Vec<String>,
    pub(crate) basis: String,
    pub(crate) source: String,
    pub(crate) due_from: String,
    pub(crate) due_to: String,
    pub(crate) status: Status,
    pub(crate) snooze_until: Option<String>,
    pub(crate) done_at: Option<String>,
    pub(crate) done_by: Option<String>,
    #[serde(default)]
    pub(crate) note: String,
    #[serde(default)]
    pub(crate) fires: Vec<Fire>,
    #[serde(default)]
    pub(crate) created_at: String,
    #[serde(default)]
    pub(crate) updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DingtalkConfig {
    #[serde(default = "default_webhook_env")]
    pub(crate) webhook_env: String,
    #[serde(default = "default_secret_env")]
    pub(crate) secret_env: String,
    #[serde(default)]
    pub(crate) at: HashMap<String, String>,
}

impl Default for DingtalkConfig {
    fn default() -> Self {
        Self {
            webhook_env: default_webhook_env(),
            secret_env: default_secret_env(),
            at: HashMap::new(),
        }
    }
}

fn default_webhook_env() -> String {
    "PLAN_DINGTALK_WEBHOOK_URL".into()
}
fn default_secret_env() -> String {
    "PLAN_DINGTALK_WEBHOOK_SECRET".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PlanConfig {
    #[serde(default = "default_tick_secs")]
    pub(crate) tick_secs: u64,
    #[serde(default = "default_channels")]
    pub(crate) channels: Vec<String>,
    #[serde(default = "default_quiet_hours")]
    pub(crate) quiet_hours: [u32; 2],
    #[serde(default)]
    pub(crate) dingtalk: DingtalkConfig,
}

fn default_tick_secs() -> u64 {
    600
}
fn default_channels() -> Vec<String> {
    vec!["inbox".into(), "dingtalk".into()]
}
fn default_quiet_hours() -> [u32; 2] {
    [22, 7]
}

impl Default for PlanConfig {
    fn default() -> Self {
        Self {
            tick_secs: default_tick_secs(),
            channels: default_channels(),
            quiet_hours: default_quiet_hours(),
            dingtalk: DingtalkConfig {
                webhook_env: default_webhook_env(),
                secret_env: default_secret_env(),
                at: HashMap::new(),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidationError {
    pub(crate) path: String,
    pub(crate) error: String,
}

impl std::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.path, self.error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FireReason {
    Remind,
    Catchup,
    Overdue,
}

pub(crate) fn parse_date(s: &str) -> Option<NaiveDate> {
    NaiveDate::parse_from_str(s, "%Y-%m-%d").ok()
}

pub(crate) fn last_day_of_month(year: i32, month: u32) -> u32 {
    if month == 12 {
        31
    } else {
        NaiveDate::from_ymd_opt(year, month + 1, 1)
            .and_then(|d| d.pred_opt())
            .map(|d| d.day())
            .unwrap_or(31)
    }
}

fn join_path(prefix: &str, field: &str) -> String {
    if prefix.is_empty() {
        field.to_string()
    } else {
        format!("{prefix}.{field}")
    }
}

/// 逐条规则校验；`prefix` 用于定位错误路径（如 `rules[2]`）。
pub(crate) fn validate_rule(rule: &Rule, prefix: &str) -> Result<(), ValidationError> {
    let err = |field: &str, error: &str| ValidationError {
        path: join_path(prefix, field),
        error: error.into(),
    };
    if rule.id.is_empty()
        || rule.id.len() > 64
        || !rule
            .id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(err("id", "须为 1..64 位小写字母/数字/下划线"));
    }
    let title = rule.title.trim();
    if title.is_empty() || rule.title.chars().count() > 120 {
        return Err(err("title", "须非空且不超过 120 字"));
    }
    if !["上级临时要求", "会议", "大纲"].contains(&rule.basis.as_str()) {
        return Err(err("basis", "须为 上级临时要求/会议/大纲"));
    }
    match rule.cycle {
        Cycle::Monthly | Cycle::Quarterly => {
            if !(1..=31).contains(&rule.due.from) || !(1..=31).contains(&rule.due.to) {
                return Err(err("due", "日须在 1..31"));
            }
            if rule.due.from > rule.due.to {
                return Err(err("due", "from 不得大于 to"));
            }
        }
        Cycle::Weekly => {
            if !(1..=7).contains(&rule.due.from) || !(1..=7).contains(&rule.due.to) {
                return Err(err("due", "周几须在 1..7"));
            }
            if rule.due.from > rule.due.to {
                return Err(err("due", "from 不得大于 to"));
            }
        }
        Cycle::Once => {
            if rule.due.from > rule.due.to {
                return Err(err("due", "from 不得大于 to"));
            }
        }
    }
    if rule.cycle == Cycle::Quarterly {
        if rule.months.is_empty() {
            return Err(err("months", "季度规则须指定季度首月"));
        }
        for (i, m) in rule.months.iter().enumerate() {
            if !(1..=12).contains(m) {
                return Err(err(&format!("months[{i}]"), "月份须在 1..12"));
            }
        }
    } else if !rule.months.is_empty() {
        return Err(err("months", "仅季度规则可填 months"));
    }
    match (rule.cycle, rule.date.as_deref()) {
        (Cycle::Once, Some(d)) => {
            if parse_date(d).is_none() {
                return Err(err("date", "须为 YYYY-MM-DD 合法日期"));
            }
        }
        (Cycle::Once, None) => return Err(err("date", "once 规则须指定 date")),
        (_, Some(_)) => return Err(err("date", "仅 once 规则可填 date")),
        (_, None) => {}
    }
    for (i, d) in rule.remind_days.iter().enumerate() {
        let ok = match rule.cycle {
            Cycle::Weekly => (1..=7).contains(d),
            Cycle::Monthly | Cycle::Quarterly => (1..=31).contains(d),
            Cycle::Once => (-30..=0).contains(d),
        };
        if !ok {
            return Err(err(&format!("remind_days[{i}]"), "提醒日超出该周期合法范围"));
        }
    }
    for (i, o) in rule.owners.iter().enumerate() {
        if o.trim().is_empty() {
            return Err(err(&format!("owners[{i}]"), "owner 不得为空字符串"));
        }
    }
    if let Some(channels) = &rule.channels {
        for (i, c) in channels.iter().enumerate() {
            if c != "inbox" && c != "dingtalk" {
                return Err(err(&format!("channels[{i}]"), "仅支持 inbox/dingtalk"));
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_rules(rules: &[Rule]) -> Result<(), ValidationError> {
    let mut ids = HashSet::new();
    for (i, rule) in rules.iter().enumerate() {
        let prefix = format!("rules[{i}]");
        validate_rule(rule, &prefix)?;
        if !ids.insert(rule.id.as_str()) {
            return Err(ValidationError {
                path: join_path(&prefix, "id"),
                error: "规则 id 重复".into(),
            });
        }
    }
    Ok(())
}

pub(crate) fn validate_config(cfg: &PlanConfig) -> Result<(), ValidationError> {
    if cfg.tick_secs < 10 || cfg.tick_secs > 86_400 {
        return Err(ValidationError {
            path: "tick_secs".into(),
            error: "须在 10..86400".into(),
        });
    }
    for (i, c) in cfg.channels.iter().enumerate() {
        if c != "inbox" && c != "dingtalk" {
            return Err(ValidationError {
                path: format!("channels[{i}]"),
                error: "仅支持 inbox/dingtalk".into(),
            });
        }
    }
    for (i, h) in cfg.quiet_hours.iter().enumerate() {
        if *h > 23 {
            return Err(ValidationError {
                path: format!("quiet_hours[{i}]"),
                error: "小时须在 0..23".into(),
            });
        }
    }
    if cfg.dingtalk.webhook_env.trim().is_empty() || cfg.dingtalk.secret_env.trim().is_empty() {
        return Err(ValidationError {
            path: "dingtalk".into(),
            error: "webhook_env/secret_env 不得为空".into(),
        });
    }
    Ok(())
}

/// 当期 period_key；`today` 不在该规则的生效期返回 None。
pub(crate) fn period_key(
    cycle: Cycle,
    today: NaiveDate,
    months: &[u32],
    once_date: Option<&str>,
) -> Option<String> {
    match cycle {
        Cycle::Monthly => Some(format!("{:04}-{:02}", today.year(), today.month())),
        Cycle::Quarterly => {
            if months.contains(&today.month()) {
                Some(format!(
                    "{:04}-Q{}",
                    today.year(),
                    (today.month() - 1) / 3 + 1
                ))
            } else {
                None
            }
        }
        Cycle::Weekly => {
            let wk = today.iso_week();
            Some(format!("{:04}-W{:02}", wk.year(), wk.week()))
        }
        Cycle::Once => {
            let d = once_date?;
            if parse_date(d)? == today {
                Some(d.to_string())
            } else {
                None
            }
        }
    }
}

/// once 规则在册窗口：date 前 30 天至 date 后 7 天。
pub(crate) fn once_in_window(today: NaiveDate, once_date: &str) -> bool {
    let Some(target) = parse_date(once_date) else {
        return false;
    };
    today >= target - Duration::days(30) && today <= target + Duration::days(7)
}

pub(crate) fn parse_period(period_key: &str) -> Option<(Cycle, i32, u32)> {
    if let Some((y, m)) = period_key.split_once('-') {
        if let (Ok(y), Ok(m)) = (y.parse::<i32>(), m.parse::<u32>()) {
            if (1..=12).contains(&m) {
                return Some((Cycle::Monthly, y, m));
            }
        }
    }
    if let Some((y, q)) = period_key.split_once("-Q") {
        if let (Ok(y), Ok(q)) = (y.parse::<i32>(), q.parse::<u32>()) {
            if (1..=4).contains(&q) {
                return Some((Cycle::Quarterly, y, (q - 1) * 3 + 1));
            }
        }
    }
    if let Some((y, w)) = period_key.split_once("-W") {
        if let (Ok(y), Ok(w)) = (y.parse::<i32>(), w.parse::<u32>()) {
            if (1..=53).contains(&w) {
                return Some((Cycle::Weekly, y, w));
            }
        }
    }
    parse_date(period_key).map(|_| (Cycle::Once, 0, 0))
}

/// 当期到期窗口（含端点）；超月末的日折算到当月最后一天。
pub(crate) fn due_window(rule: &Rule, period_key: &str) -> Option<(NaiveDate, NaiveDate)> {
    let (cycle, y, m) = parse_period(period_key)?;
    match cycle {
        Cycle::Monthly | Cycle::Quarterly => {
            let last = last_day_of_month(y, m);
            let from = rule.due.from.clamp(1, last as i32) as u32;
            let to = rule.due.to.clamp(1, last as i32) as u32;
            Some((
                NaiveDate::from_ymd_opt(y, m, from)?,
                NaiveDate::from_ymd_opt(y, m, to)?,
            ))
        }
        Cycle::Weekly => {
            let w = period_key.split_once("-W")?.1.parse::<u32>().ok()?;
            Some((
                NaiveDate::from_isoywd_opt(y, w, Weekday::Mon)?,
                NaiveDate::from_isoywd_opt(y, w, Weekday::Sun)?,
            ))
        }
        Cycle::Once => {
            let d = parse_date(period_key)?;
            Some((d, d))
        }
    }
}

const WEEKDAYS: [Weekday; 7] = [
    Weekday::Mon,
    Weekday::Tue,
    Weekday::Wed,
    Weekday::Thu,
    Weekday::Fri,
    Weekday::Sat,
    Weekday::Sun,
];

/// 把 `remind_days` 折算成当期的实际提醒日期（升序去重）。
pub(crate) fn remind_dates(rule: &Rule, period_key: &str) -> Vec<NaiveDate> {
    let Some((cycle, y, m)) = parse_period(period_key) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match cycle {
        Cycle::Monthly | Cycle::Quarterly => {
            let last = last_day_of_month(y, m) as i32;
            for d in &rule.remind_days {
                if let Some(date) = NaiveDate::from_ymd_opt(y, m, (*d).clamp(1, last) as u32) {
                    out.push(date);
                }
            }
        }
        Cycle::Weekly => {
            let Ok(w) = period_key.split_once("-W").unwrap().1.parse::<u32>() else {
                return Vec::new();
            };
            for d in &rule.remind_days {
                if (1..=7).contains(d) {
                    if let Some(date) = NaiveDate::from_isoywd_opt(y, w, WEEKDAYS[(d - 1) as usize])
                    {
                        out.push(date);
                    }
                }
            }
        }
        Cycle::Once => {
            let Some(base) = parse_date(period_key) else {
                return Vec::new();
            };
            for d in &rule.remind_days {
                out.push(base + Duration::days(*d as i64));
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// 规则启用时生成/跟随更新当期实例；已存在实例只更新规则派生字段，
/// `status` 与 `fires` 原样保留。禁用/删除的规则不生成新实例、不改动既有实例（孤儿）。
pub(crate) fn reconcile_instances(
    rules: &[Rule],
    existing: &[Instance],
    today: NaiveDate,
    now_iso: &str,
) -> Vec<Instance> {
    let mut map: HashMap<String, Instance> = existing
        .iter()
        .map(|i| (i.id.clone(), i.clone()))
        .collect();
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        let pk = match rule.cycle {
            Cycle::Once => {
                let Some(d) = rule.date.as_deref() else {
                    continue;
                };
                if !once_in_window(today, d) {
                    continue;
                }
                d.to_string()
            }
            _ => match period_key(rule.cycle, today, &rule.months, rule.date.as_deref()) {
                Some(pk) => pk,
                None => continue,
            },
        };
        let Some((from, to)) = due_window(rule, &pk) else {
            continue;
        };
        let id = format!("{}@{}", rule.id, pk);
        let (from_s, to_s) = (from.format("%Y-%m-%d").to_string(), to.format("%Y-%m-%d").to_string());
        if let Some(inst) = map.get_mut(&id) {
            let changed = inst.title != rule.title
                || inst.owners != rule.owners
                || inst.steps != rule.steps
                || inst.basis != rule.basis
                || inst.source != rule.source
                || inst.due_from != from_s
                || inst.due_to != to_s;
            if changed {
                inst.title = rule.title.clone();
                inst.owners = rule.owners.clone();
                inst.steps = rule.steps.clone();
                inst.basis = rule.basis.clone();
                inst.source = rule.source.clone();
                inst.due_from = from_s;
                inst.due_to = to_s;
                inst.updated_at = now_iso.to_string();
            }
        } else {
            // 停机或新增规则后首次生成若已过到期窗口，直接跳过，避免补发历史逾期提醒。
            let stale = to < today;
            let note = if stale {
                format!("生成时已过到期窗口（{to_s}），未补发")
            } else {
                String::new()
            };
            map.insert(
                id.clone(),
                Instance {
                    id,
                    rule_id: rule.id.clone(),
                    period_key: pk,
                    title: rule.title.clone(),
                    owners: rule.owners.clone(),
                    steps: rule.steps.clone(),
                    basis: rule.basis.clone(),
                    source: rule.source.clone(),
                    due_from: from_s,
                    due_to: to_s,
                    status: if stale { Status::Skipped } else { Status::Todo },
                    snooze_until: None,
                    done_at: None,
                    done_by: None,
                    note,
                    fires: Vec::new(),
                    created_at: now_iso.to_string(),
                    updated_at: now_iso.to_string(),
                },
            );
        }
    }
    let mut out: Vec<Instance> = map.into_values().collect();
    out.sort_by(|a, b| a.due_from.cmp(&b.due_from).then_with(|| a.id.cmp(&b.id)));
    out
}

pub(crate) fn has_fire_on(inst: &Instance, channel: &str, date: NaiveDate) -> bool {
    let d = date.format("%Y-%m-%d").to_string();
    inst.fires
        .iter()
        .any(|f| f.channel == channel && f.fire_date().as_deref() == Some(d.as_str()))
}

pub(crate) fn has_successful_fire(inst: &Instance, channel: &str) -> bool {
    inst.fires
        .iter()
        .any(|f| f.channel == channel && f.ok && f.fire_date().is_some())
}

/// 触发判定：逐渠道独立；返回 None 表示本跳不触发（含已触发不重发、done/skipped、静默期）。
/// 补发（Catchup）只兜「提醒日当天漏发」；规则无提醒日时进入窗口补一次，避免永不提醒。
pub(crate) fn fire_decision(
    inst: &Instance,
    rule: &Rule,
    channel: &str,
    today: NaiveDate,
) -> Option<FireReason> {
    match inst.status {
        Status::Done | Status::Skipped => return None,
        Status::Snoozed => {
            let until = inst.snooze_until.as_deref().and_then(parse_date)?;
            if until > today {
                return None;
            }
        }
        Status::Todo => {}
    }
    if has_fire_on(inst, channel, today) {
        return None;
    }
    let from = parse_date(&inst.due_from)?;
    let to = parse_date(&inst.due_to)?;
    let dates = remind_dates(rule, &inst.period_key);
    if dates.contains(&today) && !(channel == "dingtalk" && today > to) {
        return Some(FireReason::Remind);
    }
    // 提醒日都在未来时不补发；只有提醒日已过（或根本没有提醒日）才兜漏发。
    let missed_remind_day = dates.iter().any(|r| from <= *r && *r < today);
    if inst.status == Status::Todo
        && from <= today
        && today <= to
        && !has_successful_fire(inst, channel)
        && (missed_remind_day || dates.is_empty())
    {
        return Some(FireReason::Catchup);
    }
    if inst.status == Status::Todo && today > to && channel == "inbox" {
        return Some(FireReason::Overdue);
    }
    None
}

/// 安静时段判定；`[start, end]` 支持跨午夜（如 [22, 7]）。
pub(crate) fn in_quiet_hours(time: NaiveTime, [start, end]: [u32; 2]) -> bool {
    let h = time.hour();
    if start == end {
        false
    } else if start > end {
        h >= start || h < end
    } else {
        h >= start && h < end
    }
}

/// 钉钉安静时段顺延：安静时段内不写 fires，留给安静时段结束后的第一跳；
/// inbox 不受安静时段限制。
pub(crate) fn dingtalk_deferred(now: &DateTime<Local>, quiet_hours: [u32; 2]) -> bool {
    in_quiet_hours(now.time(), quiet_hours)
}

pub(crate) fn effective_channels(rule: &Rule, cfg: &PlanConfig) -> Vec<String> {
    let raw = rule.channels.as_ref().unwrap_or(&cfg.channels);
    let mut seen = HashSet::new();
    raw.iter()
        .filter(|c| seen.insert(c.as_str()))
        .cloned()
        .collect()
}

impl Fire {
    /// `at` 为 RFC3339，取日期部分与 `fire_date` 唯一索引对齐。
    pub(crate) fn fire_date(&self) -> Option<String> {
        self.at.get(0..10).map(|s| s.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str, cycle: Cycle) -> Rule {
        Rule {
            id: id.into(),
            title: "测试规则".into(),
            cycle,
            due: Due { from: 1, to: 5 },
            months: vec![],
            date: None,
            remind_days: vec![1, 3],
            owners: vec!["徐佳琰".into()],
            steps: vec![],
            basis: "会议".into(),
            source: "测试".into(),
            link: String::new(),
            channels: None,
            enabled: true,
        }
    }

    fn inst(id: &str, rule_id: &str, pk: &str, from: &str, to: &str) -> Instance {
        Instance {
            id: id.into(),
            rule_id: rule_id.into(),
            period_key: pk.into(),
            title: "测试规则".into(),
            owners: vec!["徐佳琰".into()],
            steps: vec![],
            basis: "会议".into(),
            source: "测试".into(),
            due_from: from.into(),
            due_to: to.into(),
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

    #[test]
    fn period_keys_monthly_quarterly_weekly_iso_year_and_once() {
        let d = NaiveDate::from_ymd_opt(2027, 1, 1).unwrap();
        assert_eq!(period_key(Cycle::Monthly, d, &[], None), Some("2027-01".into()));
        assert_eq!(
            period_key(Cycle::Quarterly, d, &[1, 4, 7, 10], None),
            Some("2027-Q1".into())
        );
        assert_eq!(period_key(Cycle::Quarterly, d, &[4, 7, 10], None), None);
        // 2027-01-01 属 ISO 2026-W53
        assert_eq!(period_key(Cycle::Weekly, d, &[], None), Some("2026-W53".into()));
        assert_eq!(
            period_key(Cycle::Once, d, &[], Some("2027-01-01")),
            Some("2027-01-01".into())
        );
        assert_eq!(period_key(Cycle::Once, d, &[], Some("2027-01-02")), None);
    }

    #[test]
    fn due_window_clamps_month_ends_28_29_30_31() {
        let mut r = rule("m", Cycle::Monthly);
        r.due = Due { from: 29, to: 31 };
        r.remind_days = vec![31];
        // 非闰年 2 月 → 28
        assert_eq!(
            due_window(&r, "2027-02"),
            Some((
                NaiveDate::from_ymd_opt(2027, 2, 28).unwrap(),
                NaiveDate::from_ymd_opt(2027, 2, 28).unwrap()
            ))
        );
        assert_eq!(
            remind_dates(&r, "2027-02"),
            vec![NaiveDate::from_ymd_opt(2027, 2, 28).unwrap()]
        );
        // 闰年 2 月 → 29
        assert_eq!(
            due_window(&r, "2028-02").unwrap().1.day(),
            29
        );
        // 30 天月
        assert_eq!(due_window(&r, "2027-04").unwrap().1.day(), 30);
        // 31 天月
        assert_eq!(due_window(&r, "2027-01").unwrap().1.day(), 31);
        // 季度首月 4 月（30 天）
        assert_eq!(due_window(&r, "2027-Q2").unwrap().1.day(), 30);
    }

    #[test]
    fn weekly_and_once_remind_dates() {
        let mut r = rule("d", Cycle::Weekly);
        r.remind_days = vec![1, 7];
        let dates = remind_dates(&r, "2026-W53");
        assert_eq!(
            dates,
            vec![
                NaiveDate::from_ymd_opt(2026, 12, 28).unwrap(),
                NaiveDate::from_ymd_opt(2027, 1, 3).unwrap(),
            ]
        );
        assert_eq!(
            due_window(&r, "2026-W53"),
            Some((
                NaiveDate::from_ymd_opt(2026, 12, 28).unwrap(),
                NaiveDate::from_ymd_opt(2027, 1, 3).unwrap()
            ))
        );
        let mut once = rule("once", Cycle::Once);
        once.date = Some("2027-01-05".into());
        once.remind_days = vec![-3, 0];
        assert_eq!(
            remind_dates(&once, "2027-01-05"),
            vec![
                NaiveDate::from_ymd_opt(2027, 1, 2).unwrap(),
                NaiveDate::from_ymd_opt(2027, 1, 5).unwrap(),
            ]
        );
        assert!(once_in_window(NaiveDate::from_ymd_opt(2026, 12, 6).unwrap(), "2027-01-05"));
        assert!(!once_in_window(NaiveDate::from_ymd_opt(2026, 12, 5).unwrap(), "2027-01-05"));
        assert!(once_in_window(NaiveDate::from_ymd_opt(2027, 1, 12).unwrap(), "2027-01-05"));
        assert!(!once_in_window(NaiveDate::from_ymd_opt(2027, 1, 13).unwrap(), "2027-01-05"));
    }

    #[test]
    fn reconcile_follows_rule_updates_but_keeps_status_and_fires() {
        let today = NaiveDate::from_ymd_opt(2027, 1, 2).unwrap();
        let mut r = rule("m_sample", Cycle::Monthly);
        r.due = Due { from: 1, to: 5 };
        r.remind_days = vec![1, 3];
        let mut existing = inst(
            "m_sample@2027-01",
            "m_sample",
            "2027-01",
            "2027-01-01",
            "2027-01-05",
        );
        existing.status = Status::Done;
        existing.fires.push(Fire {
            channel: "inbox".into(),
            at: "2027-01-01T08:00:00+08:00".into(),
            ok: true,
            detail: String::new(),
        });
        let mut r2 = r.clone();
        r2.title = "改后的标题".into();
        r2.owners = vec!["张三".into()];
        r2.due = Due { from: 2, to: 6 };
        let out = reconcile_instances(&[r2.clone()], &[existing], today, "2027-01-02T00:00:00+08:00");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].title, "改后的标题");
        assert_eq!(out[0].owners, vec!["张三"]);
        assert_eq!(out[0].due_from, "2027-01-02");
        assert_eq!(out[0].due_to, "2027-01-06");
        assert_eq!(out[0].status, Status::Done);
        assert_eq!(out[0].fires.len(), 1);
        // 禁用后既有实例保留（孤儿），不生成新实例
        r2.enabled = false;
        let out2 = reconcile_instances(&[r2], &out, today, "2027-01-02T00:00:00+08:00");
        assert_eq!(out2.len(), 1);
        assert_eq!(out2[0].title, "改后的标题");
    }

    #[test]
    fn reconcile_skips_new_instance_when_due_window_ended() {
        let today = NaiveDate::from_ymd_opt(2027, 1, 10).unwrap();
        let r = rule("m_stale", Cycle::Monthly);
        let out = reconcile_instances(&[r], &[], today, "2027-01-10T00:00:00+08:00");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].status, Status::Skipped);
        assert_eq!(out[0].note, "生成时已过到期窗口（2027-01-05），未补发");
        assert_eq!(out[0].fires.len(), 0);
        assert_eq!(out[0].done_at, None);
        assert_eq!(out[0].done_by, None);
    }

    #[test]
    fn reconcile_keeps_new_instance_todo_when_in_due_window() {
        let today = NaiveDate::from_ymd_opt(2027, 1, 3).unwrap();
        let r = rule("m_current", Cycle::Monthly);
        let out = reconcile_instances(&[r], &[], today, "2027-01-03T00:00:00+08:00");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].status, Status::Todo);
        assert_eq!(out[0].note, "");
        assert_eq!(out[0].fires.len(), 0);
    }

    #[test]
    fn reconcile_keeps_new_instance_todo_when_window_not_started() {
        let today = NaiveDate::from_ymd_opt(2027, 1, 11).unwrap();
        let mut r = rule("once_future", Cycle::Once);
        r.date = Some("2027-02-10".into());
        let out = reconcile_instances(&[r], &[], today, "2027-01-11T00:00:00+08:00");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].status, Status::Todo);
        assert_eq!(out[0].note, "");
        assert_eq!(out[0].fires.len(), 0);
    }

    #[test]
    fn reconcile_preserves_existing_todo_after_due_window() {
        let today = NaiveDate::from_ymd_opt(2027, 1, 10).unwrap();
        let r = rule("m_existing", Cycle::Monthly);
        let mut existing = inst(
            "m_existing@2027-01",
            "m_existing",
            "2027-01",
            "2027-01-01",
            "2027-01-05",
        );
        existing.fires.push(Fire {
            channel: "inbox".into(),
            at: "2027-01-03T08:00:00+08:00".into(),
            ok: true,
            detail: String::new(),
        });
        let out = reconcile_instances(
            &[r],
            &[existing.clone()],
            today,
            "2027-01-10T00:00:00+08:00",
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].status, Status::Todo);
        assert_eq!(out[0].fires, existing.fires);
        assert_eq!(out[0].note, "");
    }

    #[test]
    fn auto_skipped_instance_never_fires() {
        let today = NaiveDate::from_ymd_opt(2027, 1, 10).unwrap();
        let r = rule("m_skipped", Cycle::Monthly);
        let out = reconcile_instances(&[r.clone()], &[], today, "2027-01-10T00:00:00+08:00");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].status, Status::Skipped);
        assert_eq!(fire_decision(&out[0], &r, "inbox", today), None);
        assert_eq!(fire_decision(&out[0], &r, "dingtalk", today), None);
    }

    #[test]
    fn reconcile_idempotent_on_auto_skipped_instance() {
        let today = NaiveDate::from_ymd_opt(2027, 1, 10).unwrap();
        let r = rule("m_idem", Cycle::Monthly);
        let first = reconcile_instances(&[r.clone()], &[], today, "2027-01-10T00:00:00+08:00");
        let second = reconcile_instances(&[r], &first, today, "2027-01-10T00:00:00+08:00");
        assert_eq!(second, first);
        assert_eq!(second[0].status, Status::Skipped);
    }

    #[test]
    fn fire_decision_covers_statuses_idempotency_catchup_and_overdue() {
        let today = NaiveDate::from_ymd_opt(2027, 1, 3).unwrap();
        let mut r = rule("m", Cycle::Monthly);
        r.due = Due { from: 1, to: 5 };
        r.remind_days = vec![1, 3];
        let mut i = inst("m@2027-01", "m", "2027-01", "2027-01-01", "2027-01-05");
        assert_eq!(fire_decision(&i, &r, "inbox", today), Some(FireReason::Remind));
        i.fires.push(Fire {
            channel: "inbox".into(),
            at: "2027-01-03T08:00:00+08:00".into(),
            ok: true,
            detail: String::new(),
        });
        assert_eq!(fire_decision(&i, &r, "inbox", today), None, "已触发不重发");
        assert_eq!(fire_decision(&i, &r, "dingtalk", today), Some(FireReason::Remind));

        i.status = Status::Done;
        assert_eq!(fire_decision(&i, &r, "dingtalk", today), None);
        i.status = Status::Skipped;
        assert_eq!(fire_decision(&i, &r, "dingtalk", today), None);
        i.status = Status::Snoozed;
        i.snooze_until = Some("2027-01-04".into());
        assert_eq!(fire_decision(&i, &r, "dingtalk", today), None);
        i.snooze_until = Some("2027-01-03".into());
        assert_eq!(fire_decision(&i, &r, "dingtalk", today), Some(FireReason::Remind));

        // 补发： reminder 日已过、窗口内、该渠道从未成功触发
        let mut c = inst("m@2027-01", "m", "2027-01", "2027-01-01", "2027-01-05");
        c.fires.push(Fire {
            channel: "inbox".into(),
            at: "2027-01-02T08:00:00+08:00".into(),
            ok: false,
            detail: "network".into(),
        });
        let catchup_day = NaiveDate::from_ymd_opt(2027, 1, 4).unwrap();
        assert_eq!(fire_decision(&c, &r, "inbox", catchup_day), Some(FireReason::Catchup));
        c.fires.push(Fire {
            channel: "inbox".into(),
            at: "2027-01-04T08:00:00+08:00".into(),
            ok: true,
            detail: String::new(),
        });
        assert_eq!(fire_decision(&c, &r, "inbox", catchup_day), None);

        // 逾期：inbox 每日最多一条，钉钉不主动发
        let over = inst("m@2027-01", "m", "2027-01", "2027-01-01", "2027-01-05");
        let over_day = NaiveDate::from_ymd_opt(2027, 1, 6).unwrap();
        assert_eq!(fire_decision(&over, &r, "inbox", over_day), Some(FireReason::Overdue));
        assert_eq!(fire_decision(&over, &r, "dingtalk", over_day), None);
    }

    #[test]
    fn fire_decision_catchup_only_for_missed_remind_day_or_no_remind_days() {
        let mut r = rule("m", Cycle::Monthly);
        r.due = Due { from: 1, to: 5 };
        r.remind_days = vec![3, 5];
        let i = inst("m@2027-01", "m", "2027-01", "2027-01-01", "2027-01-05");

        // 窗口内、提醒日都在未来、从未触发：原来会 Catchup，现在不补。
        let before = NaiveDate::from_ymd_opt(2027, 1, 2).unwrap();
        assert_eq!(fire_decision(&i, &r, "inbox", before), None);
        assert_eq!(fire_decision(&i, &r, "dingtalk", before), None);

        // 提醒日就是今天：仍是 Remind。
        let on_day = NaiveDate::from_ymd_opt(2027, 1, 3).unwrap();
        assert_eq!(fire_decision(&i, &r, "inbox", on_day), Some(FireReason::Remind));
        assert_eq!(fire_decision(&i, &r, "dingtalk", on_day), Some(FireReason::Remind));

        // 提醒日已过（如停机）→ 之后在窗口内补发；已有成功触发则不再补。
        let after = NaiveDate::from_ymd_opt(2027, 1, 4).unwrap();
        assert_eq!(fire_decision(&i, &r, "inbox", after), Some(FireReason::Catchup));
        assert_eq!(fire_decision(&i, &r, "dingtalk", after), Some(FireReason::Catchup));
        let mut done = i.clone();
        done.fires.push(Fire {
            channel: "inbox".into(),
            at: "2027-01-03T08:00:00+08:00".into(),
            ok: true,
            detail: String::new(),
        });
        assert_eq!(fire_decision(&done, &r, "inbox", after), None);
        assert_eq!(
            fire_decision(&done, &r, "dingtalk", after),
            Some(FireReason::Catchup)
        );

        // 规则无提醒日：进入窗口即补发一次，避免永不提醒。
        let mut no_days = r.clone();
        no_days.remind_days.clear();
        assert_eq!(
            fire_decision(&i, &no_days, "inbox", before),
            Some(FireReason::Catchup)
        );
    }

    #[test]
    fn quiet_hours_defer_and_channels() {
        let t = NaiveTime::from_hms_opt(22, 30, 0).unwrap();
        assert!(in_quiet_hours(t, [22, 7]));
        assert!(in_quiet_hours(NaiveTime::from_hms_opt(6, 59, 0).unwrap(), [22, 7]));
        assert!(!in_quiet_hours(NaiveTime::from_hms_opt(7, 0, 0).unwrap(), [22, 7]));
        assert!(!in_quiet_hours(NaiveTime::from_hms_opt(21, 59, 0).unwrap(), [22, 7]));
        assert!(in_quiet_hours(NaiveTime::from_hms_opt(13, 0, 0).unwrap(), [12, 14]));
        assert!(!in_quiet_hours(t, [22, 22]));
        let cfg = PlanConfig::default();
        let mut r = rule("m", Cycle::Monthly);
        assert_eq!(effective_channels(&r, &cfg), vec!["inbox", "dingtalk"]);
        r.channels = Some(vec!["inbox".into(), "inbox".into()]);
        assert_eq!(effective_channels(&r, &cfg), vec!["inbox"]);
    }

    #[test]
    fn seed_rules_validate_and_count_15() {
        let file: RulesFile = serde_json::from_str(DEFAULT_RULES_JSON).expect("seed rules parse");
        assert_eq!(file.version, 1);
        assert_eq!(file.rules.len(), 15);
        validate_rules(&file.rules).expect("seed rules valid");
        let cfg: PlanConfig = serde_json::from_str(DEFAULT_CONFIG_JSON).expect("seed config parse");
        validate_config(&cfg).expect("seed config valid");
    }

    fn bad(r: &Rule) -> ValidationError {
        validate_rule(r, "rules[0]").expect_err("should fail")
    }

    #[test]
    fn validation_rejects_each_rule() {
        let ok = rule("m_ok", Cycle::Monthly);
        assert!(validate_rule(&ok, "rules[0]").is_ok());

        let mut r = ok.clone();
        r.id = "Bad-Id".into();
        assert_eq!(bad(&r).path, "rules[0].id");

        r = ok.clone();
        r.title = "  ".into();
        assert_eq!(bad(&r).path, "rules[0].title");
        r = ok.clone();
        r.title = "长".repeat(121);
        assert_eq!(bad(&r).path, "rules[0].title");

        let bad_cycle: Result<Rule, _> =
            serde_json::from_str(r#"{"id":"a","title":"x","cycle":"daily","due":{"from":1,"to":2},"remind_days":[1],"owners":["张三"],"basis":"会议"}"#);
        assert!(bad_cycle.is_err(), "cycle 枚举非法须反序列化失败");

        r = ok.clone();
        r.due = Due { from: 5, to: 1 };
        assert_eq!(bad(&r).path, "rules[0].due");
        r = ok.clone();
        r.due = Due { from: 0, to: 5 };
        assert_eq!(bad(&r).path, "rules[0].due");
        r = ok.clone();
        r.cycle = Cycle::Weekly;
        r.due = Due { from: 1, to: 8 };
        assert_eq!(bad(&r).path, "rules[0].due");

        r = ok.clone();
        r.cycle = Cycle::Quarterly;
        assert_eq!(bad(&r).path, "rules[0].months", "季度必须填 months");
        r.months = vec![13];
        assert_eq!(bad(&r).path, "rules[0].months[0]");
        r = ok.clone();
        r.months = vec![1];
        assert_eq!(bad(&r).path, "rules[0].months", "非季度不得填 months");

        r = ok.clone();
        r.cycle = Cycle::Once;
        assert_eq!(bad(&r).path, "rules[0].date", "once 必须有 date");
        r.date = Some("2027-13-40".into());
        assert_eq!(bad(&r).path, "rules[0].date");
        r = ok.clone();
        r.date = Some("2027-01-05".into());
        assert_eq!(bad(&r).path, "rules[0].date", "非 once 不得填 date");

        r = ok.clone();
        r.remind_days = vec![32];
        assert_eq!(bad(&r).path, "rules[0].remind_days[0]");
        r = ok.clone();
        r.cycle = Cycle::Weekly;
        r.remind_days = vec![8];
        assert_eq!(bad(&r).path, "rules[0].remind_days[0]");
        r = ok.clone();
        r.cycle = Cycle::Once;
        r.date = Some("2027-01-05".into());
        r.remind_days = vec![1];
        assert_eq!(bad(&r).path, "rules[0].remind_days[0]");

        r = ok.clone();
        r.owners = vec!["  ".into()];
        assert_eq!(bad(&r).path, "rules[0].owners[0]");

        r = ok.clone();
        r.channels = Some(vec!["sms".into()]);
        assert_eq!(bad(&r).path, "rules[0].channels[0]");

        r = ok.clone();
        r.basis = "临时".into();
        assert_eq!(bad(&r).path, "rules[0].basis");

        let dup = validate_rules(&[ok.clone(), ok.clone()]).expect_err("duplicate id");
        assert_eq!(dup.path, "rules[1].id");
    }
}
