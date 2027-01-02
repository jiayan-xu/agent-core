//! `plan_reminder.db` 持久化（SQLite/WAL + `Mutex<Connection>`，照 assistant_platform.rs 范式）。
//!
//! 只做参数化 SQL 与行映射；周期/触发判定留在 `plan::mod` 纯函数中。

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{params, Connection, OptionalExtension};

use super::{Fire, Instance, Status};

pub(crate) struct PlanStore {
    conn: Mutex<Connection>,
}

impl PlanStore {
    pub(crate) fn open(path: &Path) -> Result<Self, String> {
        let conn = Connection::open(path).map_err(|e| format!("open plan db: {e}"))?;
        Self::init(conn).map(|conn| Self {
            conn: Mutex::new(conn),
        })
    }

    fn init(conn: Connection) -> Result<Connection, String> {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS instances (
                id TEXT PRIMARY KEY,
                rule_id TEXT NOT NULL,
                period_key TEXT NOT NULL,
                title TEXT NOT NULL,
                owners_json TEXT NOT NULL,
                steps_json TEXT NOT NULL,
                basis TEXT NOT NULL,
                source TEXT NOT NULL,
                due_from TEXT NOT NULL,
                due_to TEXT NOT NULL,
                status TEXT NOT NULL,
                snooze_until TEXT,
                done_at TEXT,
                done_by TEXT,
                note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS fires (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                instance_id TEXT NOT NULL,
                channel TEXT NOT NULL,
                fire_date TEXT NOT NULL,
                fired_at TEXT NOT NULL,
                ok INTEGER NOT NULL,
                detail TEXT NOT NULL DEFAULT '',
                UNIQUE(instance_id, channel, fire_date)
            );
            CREATE INDEX IF NOT EXISTS idx_plan_fires_instance ON fires(instance_id);",
        )
        .map_err(|e| format!("init plan db: {e}"))?;
        Ok(conn)
    }

    pub(crate) fn list_instances(&self) -> Result<Vec<Instance>, String> {
        let conn = self.conn.lock().map_err(|e| format!("lock plan db: {e}"))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, rule_id, period_key, title, owners_json, steps_json, basis, source,
                        due_from, due_to, status, snooze_until, done_at, done_by, note,
                        created_at, updated_at
                 FROM instances ORDER BY due_from, id",
            )
            .map_err(|e| format!("prepare instances: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                let owners_s: String = row.get(4)?;
                let steps_s: String = row.get(5)?;
                let status_s: String = row.get(10)?;
                Ok(Instance {
                    id: row.get(0)?,
                    rule_id: row.get(1)?,
                    period_key: row.get(2)?,
                    title: row.get(3)?,
                    owners: serde_json::from_str(&owners_s).unwrap_or_default(),
                    steps: serde_json::from_str(&steps_s).unwrap_or_default(),
                    basis: row.get(6)?,
                    source: row.get(7)?,
                    due_from: row.get(8)?,
                    due_to: row.get(9)?,
                    status: parse_status(&status_s),
                    snooze_until: row.get(11)?,
                    done_at: row.get(12)?,
                    done_by: row.get(13)?,
                    note: row.get(14)?,
                    fires: Vec::new(),
                    created_at: row.get(15)?,
                    updated_at: row.get(16)?,
                })
            })
            .map_err(|e| format!("query instances: {e}"))?;
        let mut out: Vec<Instance> = rows.collect::<Result<_, _>>().map_err(|e| format!("read instances: {e}"))?;

        let mut fstmt = conn
            .prepare(
                "SELECT instance_id, channel, fired_at, ok, detail
                 FROM fires ORDER BY id",
            )
            .map_err(|e| format!("prepare fires: {e}"))?;
        let fires = fstmt
            .query_map([], |row| {
                let ok: i64 = row.get(3)?;
                Ok((
                    row.get::<_, String>(0)?,
                    Fire {
                        channel: row.get(1)?,
                        at: row.get(2)?,
                        ok: ok != 0,
                        detail: row.get(4)?,
                    },
                ))
            })
            .map_err(|e| format!("query fires: {e}"))?;
        let mut by_instance: std::collections::HashMap<String, Vec<Fire>> =
            std::collections::HashMap::new();
        for f in fires {
            let (iid, fire) = f.map_err(|e| format!("read fires: {e}"))?;
            by_instance.entry(iid).or_default().push(fire);
        }
        for inst in &mut out {
            if let Some(v) = by_instance.remove(&inst.id) {
                inst.fires = v;
            }
        }
        Ok(out)
    }

    /// 仅 upsert 规则派生字段；既有实例的 status / snooze_until / done_* / note 不动。
    pub(crate) fn upsert_instances(&self, instances: &[Instance]) -> Result<(), String> {
        let mut conn = self.conn.lock().map_err(|e| format!("lock plan db: {e}"))?;
        let tx = conn.transaction().map_err(|e| format!("plan tx: {e}"))?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO instances (
                        id, rule_id, period_key, title, owners_json, steps_json, basis, source,
                        due_from, due_to, status, snooze_until, done_at, done_by, note,
                        created_at, updated_at
                     ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,'todo',NULL,NULL,NULL,'',?11,?12)
                     ON CONFLICT(id) DO UPDATE SET
                        rule_id=excluded.rule_id,
                        period_key=excluded.period_key,
                        title=excluded.title,
                        owners_json=excluded.owners_json,
                        steps_json=excluded.steps_json,
                        basis=excluded.basis,
                        source=excluded.source,
                        due_from=excluded.due_from,
                        due_to=excluded.due_to,
                        updated_at=excluded.updated_at",
                )
                .map_err(|e| format!("prepare upsert instance: {e}"))?;
            for inst in instances {
                let owners = serde_json::to_string(&inst.owners).unwrap_or_else(|_| "[]".into());
                let steps = serde_json::to_string(&inst.steps).unwrap_or_else(|_| "[]".into());
                stmt.execute(params![
                    inst.id,
                    inst.rule_id,
                    inst.period_key,
                    inst.title,
                    owners,
                    steps,
                    inst.basis,
                    inst.source,
                    inst.due_from,
                    inst.due_to,
                    inst.created_at,
                    inst.updated_at,
                ])
                .map_err(|e| format!("upsert instance {}: {e}", inst.id))?;
            }
        }
        tx.commit().map_err(|e| format!("commit plan upsert: {e}"))
    }

    pub(crate) fn update_status(
        &self,
        id: &str,
        status: Status,
        snooze_until: Option<&str>,
        done_at: Option<&str>,
        done_by: Option<&str>,
        note: &str,
        now_iso: &str,
    ) -> Result<bool, String> {
        let conn = self.conn.lock().map_err(|e| format!("lock plan db: {e}"))?;
        let changed = conn
            .execute(
                "UPDATE instances SET status=?2, snooze_until=?3, done_at=?4, done_by=?5,
                        note=?6, updated_at=?7 WHERE id=?1",
                params![
                    id,
                    status.as_str(),
                    snooze_until,
                    done_at,
                    done_by,
                    note,
                    now_iso
                ],
            )
            .map_err(|e| format!("update status: {e}"))?;
        Ok(changed > 0)
    }

    /// 幂等写入触发记录：`UNIQUE(instance_id, channel, fire_date)` 保证崩溃重跑不重发。
    pub(crate) fn record_fire(&self, instance_id: &str, fire: &Fire) -> Result<(), String> {
        let Some(fire_date) = fire.fire_date() else {
            return Err("fire.at 须为 ISO 日期前缀".into());
        };
        let conn = self.conn.lock().map_err(|e| format!("lock plan db: {e}"))?;
        conn.execute(
            "INSERT OR IGNORE INTO fires (instance_id, channel, fire_date, fired_at, ok, detail)
             VALUES (?1,?2,?3,?4,?5,?6)",
            params![
                instance_id,
                fire.channel,
                fire_date,
                fire.at,
                if fire.ok { 1 } else { 0 },
                fire.detail
            ],
        )
        .map_err(|e| format!("record fire: {e}"))?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn fire_rows(&self, instance_id: &str) -> Result<Vec<Fire>, String> {
        let conn = self.conn.lock().map_err(|e| format!("lock plan db: {e}"))?;
        let mut stmt = conn
            .prepare(
                "SELECT channel, fired_at, ok, detail FROM fires WHERE instance_id=?1 ORDER BY fired_at",
            )
            .map_err(|e| format!("prepare fires: {e}"))?;
        let rows = stmt
            .query_map(params![instance_id], |row| {
                Ok(Fire {
                    channel: row.get(0)?,
                    at: row.get(1)?,
                    ok: row.get::<_, i64>(2)? != 0,
                    detail: row.get(3)?,
                })
            })
            .map_err(|e| format!("query fires: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("fire rows: {e}"))?;
        Ok(rows)
    }

    #[cfg(test)]
    pub(crate) fn has_successful_fire(
        &self,
        instance_id: &str,
        channel: &str,
    ) -> Result<bool, String> {
        let conn = self.conn.lock().map_err(|e| format!("lock plan db: {e}"))?;
        let v: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM fires WHERE instance_id=?1 AND channel=?2 AND ok=1 LIMIT 1",
                params![instance_id, channel],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("query fire: {e}"))?;
        Ok(v.is_some())
    }
}

fn parse_status(s: &str) -> Status {
    match s {
        "done" => Status::Done,
        "snoozed" => Status::Snoozed,
        "skipped" => Status::Skipped,
        _ => Status::Todo,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{Due, Rule};

    fn sample_instance(id: &str) -> Instance {
        Instance {
            id: id.into(),
            rule_id: "m".into(),
            period_key: "2027-01".into(),
            title: "标题".into(),
            owners: vec!["徐佳琰".into()],
            steps: vec!["一步".into()],
            basis: "会议".into(),
            source: "来源".into(),
            due_from: "2027-01-01".into(),
            due_to: "2027-01-05".into(),
            status: Status::Todo,
            snooze_until: None,
            done_at: None,
            done_by: None,
            note: String::new(),
            fires: Vec::new(),
            created_at: "2027-01-01T00:00:00+08:00".into(),
            updated_at: "2027-01-01T00:00:00+08:00".into(),
        }
    }

    #[test]
    fn store_upsert_preserves_status_and_fire_is_idempotent() {
        let store = PlanStore::open(Path::new(":memory:")).expect("open memory store");
        store.upsert_instances(&[sample_instance("m@2027-01")]).unwrap();
        let mut items = store.list_instances().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].owners, vec!["徐佳琰"]);
        assert_eq!(items[0].steps, vec!["一步"]);

        store
            .update_status(
                "m@2027-01",
                Status::Snoozed,
                Some("2027-01-08"),
                None,
                None,
                "稍后",
                "2027-01-02T00:00:00+08:00",
            )
            .unwrap();
        let fire = Fire {
            channel: "inbox".into(),
            at: "2027-01-02T08:00:00+08:00".into(),
            ok: true,
            detail: String::new(),
        };
        store.record_fire("m@2027-01", &fire).unwrap();
        store.record_fire("m@2027-01", &fire).unwrap();

        let mut changed = sample_instance("m@2027-01");
        changed.title = "改标题".into();
        changed.due_to = "2027-01-06".into();
        store.upsert_instances(&[changed]).unwrap();

        items = store.list_instances().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "改标题");
        assert_eq!(items[0].due_to, "2027-01-06");
        assert_eq!(items[0].status, Status::Snoozed);
        assert_eq!(items[0].snooze_until.as_deref(), Some("2027-01-08"));
        assert_eq!(items[0].note, "稍后");
        assert_eq!(items[0].fires.len(), 1, "同日同渠道只记一次");
        assert!(store.has_successful_fire("m@2027-01", "inbox").unwrap());
        assert!(!store.has_successful_fire("m@2027-01", "dingtalk").unwrap());

        // 校验纯函数与库字段一致
        let rule = Rule {
            id: "m".into(),
            title: "改标题".into(),
            cycle: crate::plan::Cycle::Monthly,
            due: Due { from: 1, to: 6 },
            months: vec![],
            date: None,
            remind_days: vec![2],
            owners: items[0].owners.clone(),
            steps: items[0].steps.clone(),
            basis: "会议".into(),
            source: "来源".into(),
            link: String::new(),
            channels: None,
            enabled: true,
        };
        assert_eq!(
            crate::plan::fire_decision(
                &items[0],
                &rule,
                "inbox",
                chrono::NaiveDate::from_ymd_opt(2027, 1, 2).unwrap()
            ),
            None
        );
    }
}
