//! 审批权威存储（TASK-652 / ADR-015）— 与 checkpoints 同库异表。
//!
//! P1：SQLite 为主写路径；JSON 双写由 ApprovalManager 负责。
//! 表 `approvals` 挂在 `checkpoints.db`，不另开文件。

use rusqlite::{params, Connection};

/// 权威表状态（比内存 PendingApproval.status 多 Consumed）
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum ApprovalRecordStatus {
    Pending,
    Approved,
    Denied,
    Consumed,
    /// 分级审批：LLM judge 自动批准（已执行，不可再决策；区别于人工 Approved）
    AutoApproved,
}

impl ApprovalRecordStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Approved => "Approved",
            Self::Denied => "Denied",
            Self::Consumed => "Consumed",
            Self::AutoApproved => "AutoApproved",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s {
            "Approved" => Self::Approved,
            "Denied" => Self::Denied,
            "Consumed" => Self::Consumed,
            "AutoApproved" => Self::AutoApproved,
            _ => Self::Pending,
        }
    }
}

/// 一行审批权威记录
#[derive(Debug, Clone, serde::Serialize)]
pub struct ApprovalRecord {
    pub approval_id: String,
    pub session_id: String,
    pub agent_id: String,
    pub tool_name: String,
    pub arguments_json: String,
    pub description: String,
    pub operation_hash: String,
    pub approver_id: String,
    pub requester_id: String,
    pub status: ApprovalRecordStatus,
    pub created_at: f64,
    pub decided_at: Option<f64>,
    pub consumed_at: Option<f64>,
    pub decision_reason: Option<String>,
    pub response_json: Option<String>,
    /// 网关审批链路：关联执行记录 id（落审批权威表，重启 hydrate 后恢复执行/回写终态用）
    pub execution_id: Option<String>,
    /// 网关审批链路：调用方授权域（落审批权威表，执行期命名空间门控用）
    pub allowed_ns: Option<Vec<String>>,
}

/// 审批 SQLite 存储（与 CheckpointStore 共用 db 路径）
pub struct ApprovalStore {
    conn: Connection,
}

impl ApprovalStore {
    pub fn open(path: &str) -> Result<Self, String> {
        let conn = Connection::open(path).map_err(|e| format!("open approval db: {}", e))?;
        let mut store = ApprovalStore { conn };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory().map_err(|e| format!("open memory: {}", e))?;
        let mut store = ApprovalStore { conn };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&mut self) -> Result<(), String> {
        self.conn
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS approvals (
                    approval_id     TEXT PRIMARY KEY,
                    session_id      TEXT NOT NULL DEFAULT 'legacy',
                    agent_id        TEXT NOT NULL DEFAULT '',
                    tool_name       TEXT NOT NULL,
                    arguments_json  TEXT NOT NULL DEFAULT '{}',
                    description     TEXT NOT NULL DEFAULT '',
                    operation_hash  TEXT NOT NULL DEFAULT '',
                    approver_id     TEXT NOT NULL DEFAULT '',
                    requester_id    TEXT NOT NULL DEFAULT '',
                    status          TEXT NOT NULL,
                    created_at      REAL NOT NULL,
                    decided_at      REAL,
                    consumed_at     REAL,
                    decision_reason TEXT,
                    response_json   TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);
                CREATE INDEX IF NOT EXISTS idx_approvals_session ON approvals(session_id);",
            )
            .map_err(|e| format!("init approvals schema: {}", e))?;
        // 2026-09-03 分级审批：自动批准记录携带 judge 理由 / 改前状态 / 撤销链。
        // ALTER ADD COLUMN 幂等：已存在则忽略错误。
        // ocr R7：区分「已存在列」（预期，忽略）和真实迁移失败（传播）
        for col in [
            "risk_reason TEXT",
            "before_state_json TEXT",
            "judge_meta TEXT",
            "undone_by TEXT",
            "execution_id TEXT",
            "allowed_ns_json TEXT",
            "executed_at REAL",
        ] {
            if let Err(e) = self.conn.execute(&format!("ALTER TABLE approvals ADD COLUMN {}", col), []) {
                let msg = e.to_string();
                if !msg.contains("duplicate column name") {
                    return Err(format!("approvals migration failed ({}): {}", col, msg));
                }
            }
        }
        // AutoApproved 记录过期自愈（ocr R8 建议）：36h 后标记 Consumed，
        // 防止 ApprovalManager 重启时把已执行的自动批准误读为 Pending。
        // ocr CI：与 mark_consumed 对齐——status 与 consumed_at 同条 UPDATE 落盘，
        // 否则出现 status=Consumed/consumed_at=NULL 的审计三元组不一致
        //（checkpoint_recovery 会把 consumed_at IS NULL 当孤儿信号）。
        // 失败按上方迁移循环的约定传播：SQLITE_BUSY 等若被吞掉，陈旧 AutoApproved
        // 行会静默留存（继续出现在 list_auto_approvals / 占用配额视图），正是本次
        // 自愈要消除的状态。
        let n = self
            .conn
            .execute(
                "UPDATE approvals SET status = 'Consumed', consumed_at = CAST(strftime('%s','now') AS REAL) WHERE status = 'AutoApproved' AND created_at < (strftime('%s','now') - 129600)",
                [],
            )
            .map_err(|e| format!("AutoApproved 过期自愈 UPDATE 失败: {}", e))?;
        if n > 0 {
            tracing::info!(count = n, "AutoApproved 记录过期自愈（36h）→ Consumed");
        }
        Ok(())
    }

    /// 写入/更新审批记录；已消费态（及 AutoApproved）粘住，不被晚到 upsert 降级。
    ///
    /// 竞态背景：`ApprovalManager::record_response` 在放 `responses` 锁后于锁外落库，
    /// 期间执行侧可能 `remove` → `mark_consumed` 已把权威行标为 `Consumed`。
    /// 若此时无条件写 `status=excluded.status, consumed_at=excluded.consumed_at`，
    /// 会把已执行的审批盖回 `Approved`/`consumed_at=NULL`，重启 hydrate 后产生二次执行窗口。
    ///
    /// 采用「保护列」条件更新而非 `DO UPDATE ... WHERE approvals.status='Pending'`：
    /// 冲突行始终影响 1 行，因此不存在条件更新命中 0 行的分支；状态单调
    /// `Pending → Approved/Denied → Consumed`，已消费的 `consumed_at` 由 `COALESCE` 保住。
    /// 权威库处于更强的已消费态时，晚到决定的细节不覆盖已执行事实，无需另行补偿。
    pub fn upsert(&self, rec: &ApprovalRecord) -> Result<(), String> {
        let allowed_ns_json = rec
            .allowed_ns
            .as_ref()
            .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "[]".to_string()));
        self.conn
            .execute(
                "INSERT INTO approvals (
                    approval_id, session_id, agent_id, tool_name, arguments_json,
                    description, operation_hash, approver_id, requester_id, status,
                    created_at, decided_at, consumed_at, decision_reason, response_json,
                    execution_id, allowed_ns_json
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)
                 ON CONFLICT(approval_id) DO UPDATE SET
                    session_id=excluded.session_id,
                    agent_id=excluded.agent_id,
                    tool_name=excluded.tool_name,
                    arguments_json=excluded.arguments_json,
                    description=excluded.description,
                    operation_hash=excluded.operation_hash,
                    approver_id=excluded.approver_id,
                    requester_id=excluded.requester_id,
                    status=CASE WHEN approvals.status IN ('Consumed','AutoApproved') THEN approvals.status ELSE excluded.status END,
                    created_at=excluded.created_at,
                    decided_at=CASE WHEN approvals.status IN ('Consumed','AutoApproved') THEN approvals.decided_at ELSE excluded.decided_at END,
                    consumed_at=COALESCE(approvals.consumed_at, excluded.consumed_at),
                    decision_reason=CASE WHEN approvals.status IN ('Consumed','AutoApproved') THEN approvals.decision_reason ELSE excluded.decision_reason END,
                    response_json=CASE WHEN approvals.status IN ('Consumed','AutoApproved') THEN approvals.response_json ELSE excluded.response_json END,
                    execution_id=excluded.execution_id,
                    allowed_ns_json=excluded.allowed_ns_json",
                params![
                    rec.approval_id,
                    rec.session_id,
                    rec.agent_id,
                    rec.tool_name,
                    rec.arguments_json,
                    rec.description,
                    rec.operation_hash,
                    rec.approver_id,
                    rec.requester_id,
                    rec.status.as_str(),
                    rec.created_at,
                    rec.decided_at,
                    rec.consumed_at,
                    rec.decision_reason,
                    rec.response_json,
                    rec.execution_id,
                    allowed_ns_json,
                ],
            )
            .map_err(|e| format!("upsert approval: {}", e))?;
        Ok(())
    }

    pub fn get(&self, approval_id: &str) -> Option<ApprovalRecord> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT approval_id, session_id, agent_id, tool_name, arguments_json,
                        description, operation_hash, approver_id, requester_id, status,
                        created_at, decided_at, consumed_at, decision_reason, response_json,
                        execution_id, allowed_ns_json
                 FROM approvals WHERE approval_id=?1",
            )
            .ok()?;
        let mut rows = stmt.query(params![approval_id]).ok()?;
        let row = rows.next().ok().flatten()?;
        Some(Self::row_to_record(row).ok()?)
    }

    fn row_to_record(row: &rusqlite::Row<'_>) -> Result<ApprovalRecord, rusqlite::Error> {
        Ok(ApprovalRecord {
            approval_id: row.get(0)?,
            session_id: row.get(1)?,
            agent_id: row.get(2)?,
            tool_name: row.get(3)?,
            arguments_json: row.get(4)?,
            description: row.get(5)?,
            operation_hash: row.get(6)?,
            approver_id: row.get(7)?,
            requester_id: row.get(8)?,
            status: ApprovalRecordStatus::from_str(&row.get::<_, String>(9)?),
            created_at: row.get(10)?,
            decided_at: row.get(11)?,
            consumed_at: row.get(12)?,
            decision_reason: row.get(13)?,
            response_json: row.get(14)?,
            execution_id: row.get(15)?,
            allowed_ns: row
                .get::<_, Option<String>>(16)?
                .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok()),
        })
    }

    /// 加载可进内存缓存的活跃项（非 Consumed）
    pub fn list_active(&self) -> Vec<ApprovalRecord> {
        let mut out = Vec::new();
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT approval_id, session_id, agent_id, tool_name, arguments_json,
                    description, operation_hash, approver_id, requester_id, status,
                    created_at, decided_at, consumed_at, decision_reason, response_json,
                    execution_id, allowed_ns_json
             FROM approvals WHERE status NOT IN ('Consumed', 'AutoApproved')",
        ) else {
            return out;
        };
        let Ok(mut rows) = stmt.query([]) else {
            return out;
        };
        while let Ok(Some(row)) = rows.next() {
            if let Ok(rec) = Self::row_to_record(row) {
                out.push(rec);
            }
        }
        out
    }

    /// 审批历史（含已消费/已拒绝），按创建时间倒序，供审批台审计留证查看
    // ── 分级审批（2026-09-03）：AutoApproved 记录与撤销链 ──

    /// 写入自动批准记录（status=AutoApproved，创建即批准）
    pub fn insert_auto_approval(
        &self,
        approval_id: &str,
        session_id: &str,
        agent_id: &str,
        tool_name: &str,
        arguments_json: &str,
        risk_reason: &str,
        judge_meta: &str,
        before_state_json: Option<&str>,
    ) -> Result<(), String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        self.conn
            .execute(
                "INSERT OR REPLACE INTO approvals (
                    approval_id, session_id, agent_id, tool_name, arguments_json,
                    description, operation_hash, approver_id, requester_id, status,
                    created_at, decided_at, consumed_at, decision_reason, response_json,
                    risk_reason, before_state_json, judge_meta, undone_by
                ) VALUES (?, ?, ?, ?, ?, '', '', ?, ?, 'AutoApproved', ?, ?, NULL, ?, NULL, ?, ?, ?, NULL)",
                params![
                    approval_id,
                    session_id,
                    agent_id,
                    tool_name,
                    arguments_json,
                    agent_id,
                    agent_id,
                    now,
                    now,
                    format!("llm-judge: {}", risk_reason),
                    risk_reason,
                    before_state_json.unwrap_or(""),
                    judge_meta,
                ],
            )
            .map(|_| ())
            .map_err(|e| format!("insert_auto_approval: {}", e))
    }

    /// 回填执行结果（AutoApproved 的 response_json）；受影响行数必须为 1。
    pub fn set_auto_response(&self, approval_id: &str, response: &str) -> Result<(), String> {
        let n = self
            .conn
            .execute(
                "UPDATE approvals SET response_json = ? WHERE approval_id = ?",
                params![response, approval_id],
            )
            .map_err(|e| format!("set_auto_response: {}", e))?;
        if n != 1 {
            return Err(format!(
                "set_auto_response: expected 1 affected row, got {}",
                n
            ));
        }
        Ok(())
    }

    /// 标记自动批准记录已执行成功（写 executed_at，撤销前置校验用）
    pub fn mark_auto_executed(&self, approval_id: &str) -> Result<(), String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        let n = self
            .conn
            .execute(
                "UPDATE approvals SET executed_at = ? WHERE approval_id = ? AND status = 'AutoApproved'",
                params![now, approval_id],
            )
            .map_err(|e| format!("mark_auto_executed: {}", e))?;
        if n != 1 {
            return Err(format!(
                "mark_auto_executed: expected 1 affected row, got {}",
                n
            ));
        }
        Ok(())
    }

    /// 标记已被撤销（记录撤销单 id，防重复撤销）
    pub fn mark_undone(&self, approval_id: &str, undo_approval_id: &str) -> Result<(), String> {
        let n = self
            .conn
            .execute(
                "UPDATE approvals SET undone_by = ? WHERE approval_id = ? AND undone_by IS NULL",
                params![undo_approval_id, approval_id],
            )
            .map_err(|e| format!("mark_undone: {}", e))?;
        if n == 0 {
            return Err("already-undone-or-missing".to_string());
        }
        Ok(())
    }

    /// 近期自动批准列表（倒序）。`executed` = executed_at 非空 或 response_json 非空串
    /// （升级前旧记录只在工具成功时写 response_json，以它作为「执行成功过」的兼容证据）。
    pub fn list_auto_approvals(&self, limit: usize) -> Vec<serde_json::Value> {
        let mut stmt = match self.conn.prepare(
            "SELECT approval_id, agent_id, tool_name, arguments_json, status, created_at,
                    risk_reason, before_state_json, judge_meta, response_json, undone_by, executed_at
             FROM approvals WHERE status = 'AutoApproved' ORDER BY created_at DESC LIMIT ?",
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        let rows = stmt.query_map(params![limit as i64], |r| {
            let response = r.get::<_, Option<String>>(9).unwrap_or(None);
            let executed_at = r.get::<_, Option<f64>>(11).unwrap_or(None);
            let executed = executed_at.is_some()
                || response.as_deref().is_some_and(|s| !s.is_empty());
            Ok(serde_json::json!({
                "approval_id": r.get::<_, String>(0).unwrap_or_default(),
                "agent_id": r.get::<_, String>(1).unwrap_or_default(),
                "tool_name": r.get::<_, String>(2).unwrap_or_default(),
                "arguments": serde_json::from_str::<serde_json::Value>(&r.get::<_, String>(3).unwrap_or_default()).unwrap_or(serde_json::Value::Null),
                "created_at": r.get::<_, f64>(5).unwrap_or(0.0),
                "risk_reason": r.get::<_, String>(6).unwrap_or_default(),
                "before_state": serde_json::from_str::<serde_json::Value>(&r.get::<_, String>(7).unwrap_or_default()).unwrap_or(serde_json::Value::Null),
                "judge_meta": r.get::<_, String>(8).unwrap_or_default(),
                "response": response,
                "undone_by": r.get::<_, Option<String>>(10).unwrap_or(None),
                "executed_at": executed_at,
                "executed": executed,
            }))
        });
        match rows {
            Ok(it) => it.filter_map(|x| x.ok()).collect(),
            Err(_) => vec![],
        }
    }

    /// 取单条自动批准（撤销端点用）。`executed` = executed_at 非空 或 response_json 非空串
    /// （旧记录只在工具成功时写 response_json，升级后仍判为「执行成功过」可撤销）。
    pub fn get_auto_approval(&self, approval_id: &str) -> Option<serde_json::Value> {
        self.try_get_auto_approval(approval_id).ok().flatten()
    }

    /// 同 `get_auto_approval`，但区分「记录确实不存在（Ok(None)）」与
    /// 「SQL prepare/query 失败（Err）」，供撤销标记失败后的三态重读分类使用。
    pub fn try_get_auto_approval(
        &self,
        approval_id: &str,
    ) -> Result<Option<serde_json::Value>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT approval_id, agent_id, tool_name, arguments_json, before_state_json, undone_by, executed_at, response_json
             FROM approvals WHERE approval_id = ? AND status = 'AutoApproved'",
            )
            .map_err(|e| format!("get_auto_approval: {}", e))?;
        let mut rows = stmt
            .query(params![approval_id])
            .map_err(|e| format!("get_auto_approval: {}", e))?;
        let row = match rows.next() {
            Ok(Some(row)) => row,
            Ok(None) => return Ok(None),
            Err(e) => return Err(format!("get_auto_approval: {}", e)),
        };
        let executed_at = row.get::<_, Option<f64>>(6).unwrap_or(None);
        let response = row.get::<_, Option<String>>(7).unwrap_or(None);
        let executed =
            executed_at.is_some() || response.as_deref().is_some_and(|s| !s.is_empty());
        Ok(Some(serde_json::json!({
            "approval_id": row.get::<_, String>(0).unwrap_or_default(),
            "agent_id": row.get::<_, String>(1).unwrap_or_default(),
            "tool_name": row.get::<_, String>(2).unwrap_or_default(),
            "arguments": serde_json::from_str::<serde_json::Value>(&row.get::<_, String>(3).unwrap_or_default()).unwrap_or(serde_json::Value::Null),
            "before_state": serde_json::from_str::<serde_json::Value>(&row.get::<_, String>(4).unwrap_or_default()).unwrap_or(serde_json::Value::Null),
            "undone_by": row.get::<_, Option<String>>(5).unwrap_or(None),
            "executed_at": executed_at,
            "executed": executed,
        })))
    }

    /// 每人当日 AutoApproved 计数（quota）
    pub fn count_auto_today(&self, agent_id: &str) -> u32 {
        let day_start = {
            use chrono::TimeZone;
            let today = chrono::Utc::now().date_naive();
            chrono::Utc
                .from_utc_datetime(&today.and_hms_opt(0, 0, 0).unwrap())
                .timestamp() as f64
        };
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM approvals WHERE status = 'AutoApproved' AND agent_id = ? AND created_at >= ?",
                params![agent_id, day_start],
                |r| r.get::<_, i64>(0),
            )
            .map(|c| c as u32)
            .unwrap_or(u32::MAX) // fail-closed：查不到→配额视为已满，不自动批准（ocr R7）
    }

    pub fn list_history(&self, limit: usize) -> Vec<ApprovalRecord> {
        let mut out = Vec::new();
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT approval_id, session_id, agent_id, tool_name, arguments_json,
                    description, operation_hash, approver_id, requester_id, status,
                    created_at, decided_at, consumed_at, decision_reason, response_json,
                    execution_id, allowed_ns_json
             FROM approvals ORDER BY created_at DESC LIMIT ?",
        ) else {
            return out;
        };
        let Ok(mut rows) = stmt.query(params![limit as i64]) else {
            return out;
        };
        while let Ok(Some(row)) = rows.next() {
            if let Ok(rec) = Self::row_to_record(row) {
                out.push(rec);
            }
        }
        out
    }

    pub fn mark_consumed(&self, approval_id: &str, consumed_at: f64) -> Result<(), String> {        self.conn
            .execute(
                "UPDATE approvals SET status='Consumed', consumed_at=?2 WHERE approval_id=?1",
                params![approval_id, consumed_at],
            )
            .map_err(|e| format!("mark consumed: {}", e))?;
        Ok(())
    }

    pub fn count_by_status(&self, status: ApprovalRecordStatus) -> usize {
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM approvals WHERE status=?1",
                params![status.as_str()],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n as usize)
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upsert_get_consume() {
        let store = ApprovalStore::open_memory().unwrap();
        let rec = ApprovalRecord {
            approval_id: "apr_1".into(),
            session_id: "s1".into(),
            agent_id: "a1".into(),
            tool_name: "sync_whitelist_plates".into(),
            arguments_json: r#"{"action":"add"}"#.into(),
            description: "test".into(),
            operation_hash: "abc".into(),
            approver_id: "dashboard-admin".into(),
            requester_id: "a1".into(),
            status: ApprovalRecordStatus::Pending,
            created_at: 1.0,
            decided_at: None,
            consumed_at: None,
            decision_reason: None,
            response_json: None,
            execution_id: None,
            allowed_ns: None,
        };
        store.upsert(&rec).unwrap();
        let got = store.get("apr_1").unwrap();
        assert_eq!(got.session_id, "s1");
        assert_eq!(got.status, ApprovalRecordStatus::Pending);
        assert_eq!(store.list_active().len(), 1);

        store.mark_consumed("apr_1", 2.0).unwrap();
        assert_eq!(store.get("apr_1").unwrap().status, ApprovalRecordStatus::Consumed);
        assert!(store.list_active().is_empty());
        assert_eq!(store.count_by_status(ApprovalRecordStatus::Consumed), 1);
    }

    #[test]
    fn same_path_as_checkpoint_table_coexists() {
        let path = std::env::temp_dir().join(format!(
            "ckpt_appr_coexist_{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let p = path.to_string_lossy().to_string();
        let cp = crate::checkpoint::CheckpointStore::open(&p).unwrap();
        cp.save(
            "s1",
            "a1",
            crate::checkpoint::CheckpointState::PendingApproval,
            &serde_json::json!({"approval_id": "apr_x"}),
        )
        .unwrap();
        let ap = ApprovalStore::open(&p).unwrap();
        ap.upsert(&ApprovalRecord {
            approval_id: "apr_x".into(),
            session_id: "s1".into(),
            agent_id: "a1".into(),
            tool_name: "edit_code".into(),
            arguments_json: "{}".into(),
            description: "d".into(),
            operation_hash: "h".into(),
            approver_id: "admin".into(),
            requester_id: "a1".into(),
            status: ApprovalRecordStatus::Pending,
            created_at: 1.0,
            decided_at: None,
            consumed_at: None,
            decision_reason: None,
            response_json: None,
            execution_id: None,
            allowed_ns: None,
        })
        .unwrap();
        assert!(cp.load("s1").is_some());
        assert!(ap.get("apr_x").is_some());
        let _ = std::fs::remove_file(&path);
    }

    /// 旧库迁移：不含 execution_id / allowed_ns_json 两列的旧表，open 后应补齐两列；
    /// 再次 open 幂等不报错。
    #[test]
    fn legacy_db_migration_adds_execution_and_allowed_ns_columns() {
        let path = std::env::temp_dir().join(format!(
            "appr_legacy_migrate_{}_{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_file(&path);
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE approvals (
                    approval_id     TEXT PRIMARY KEY,
                    session_id      TEXT NOT NULL DEFAULT 'legacy',
                    agent_id        TEXT NOT NULL DEFAULT '',
                    tool_name       TEXT NOT NULL,
                    arguments_json  TEXT NOT NULL DEFAULT '{}',
                    description     TEXT NOT NULL DEFAULT '',
                    operation_hash  TEXT NOT NULL DEFAULT '',
                    approver_id     TEXT NOT NULL DEFAULT '',
                    requester_id    TEXT NOT NULL DEFAULT '',
                    status          TEXT NOT NULL,
                    created_at      REAL NOT NULL,
                    decided_at      REAL,
                    consumed_at     REAL,
                    decision_reason TEXT,
                    response_json   TEXT
                );",
            )
            .unwrap();
        }
        let p = path.to_string_lossy().to_string();
        {
            let _first = ApprovalStore::open(&p).expect("旧库首次 open 应完成迁移");
            let _second = ApprovalStore::open(&p).expect("再次 open 应幂等不报错");
        }
        let conn = Connection::open(&path).unwrap();
        let mut stmt = conn.prepare("PRAGMA table_info(approvals)").unwrap();
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .filter_map(|x| x.ok())
            .collect();
        assert!(
            cols.iter().any(|c| c == "execution_id"),
            "旧库迁移后应存在 execution_id 列: {:?}",
            cols
        );
        assert!(
            cols.iter().any(|c| c == "allowed_ns_json"),
            "旧库迁移后应存在 allowed_ns_json 列: {:?}",
            cols
        );
        assert!(
            cols.iter().any(|c| c == "executed_at"),
            "旧库迁移后应存在 executed_at 列: {:?}",
            cols
        );
        // 迁移后插入一行旧数据（仅旧列有值）：get 读回两新列还原为 None
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute(
                "INSERT INTO approvals (approval_id, session_id, agent_id, tool_name, status, created_at)
                 VALUES ('legacy_old_1', 'legacy', 'old_agent', 'manage_whitelist', 'Pending', 1.0)",
                [],
            )
            .unwrap();
        }
        let store = ApprovalStore::open(&p).expect("旧库再次 open");
        let old_row = store.get("legacy_old_1").expect("旧行应可读回");
        assert!(old_row.execution_id.is_none(), "旧行 execution_id 应为 None");
        assert!(old_row.allowed_ns.is_none(), "旧行 allowed_ns 应为 None");
        let _ = std::fs::remove_file(&path);
    }

    /// 执行成功标记：get_auto_approval 返回 executed_at；未执行时为 null。
    #[test]
    fn auto_approval_executed_at_roundtrip() {
        let store = ApprovalStore::open_memory().unwrap();
        store
            .insert_auto_approval(
                "auto_exec_1",
                "gateway/u_test01",
                "示例同事",
                "manage_whitelist",
                r#"{"action":"add","plate":"苏B12345"}"#,
                "规则快速通道",
                "{}",
                Some(r#"{"before":true}"#),
            )
            .unwrap();
        let before = store.get_auto_approval("auto_exec_1").unwrap();
        assert!(
            before.get("executed_at").map_or(true, |v| v.is_null()),
            "未执行时应无 executed_at: {}",
            before
        );
        assert_eq!(
            before.get("executed").and_then(|v| v.as_bool()),
            Some(false),
            "未执行时 executed 应为 false: {}",
            before
        );
        store.mark_auto_executed("auto_exec_1").unwrap();
        let after = store.get_auto_approval("auto_exec_1").unwrap();
        assert!(
            after.get("executed_at").and_then(|v| v.as_f64()).is_some(),
            "执行成功后 get_auto_approval 应返回 executed_at: {}",
            after
        );
        assert_eq!(
            after.get("executed").and_then(|v| v.as_bool()),
            Some(true),
            "执行成功后 executed 应为 true: {}",
            after
        );
    }

    /// A1：executed 布尔 = executed_at 非空 或 response_json 非空且非空串（兼容升级前旧记录）。
    #[test]
    fn auto_approval_executed_flag_uses_response_when_executed_at_missing() {
        let store = ApprovalStore::open_memory().unwrap();
        store
            .insert_auto_approval(
                "auto_resp_only",
                "gateway/u_test01",
                "示例同事",
                "manage_whitelist",
                r#"{"action":"add","plate":"苏B12345"}"#,
                "规则快速通道",
                "{}",
                Some(r#"{"before":true}"#),
            )
            .unwrap();
        let before = store.get_auto_approval("auto_resp_only").unwrap();
        assert_eq!(
            before.get("executed").and_then(|v| v.as_bool()),
            Some(false),
            "未执行未写 response 时 executed 应为 false: {}",
            before
        );
        store
            .set_auto_response("auto_resp_only", r#"{"ok":true}"#)
            .unwrap();
        let got = store.get_auto_approval("auto_resp_only").unwrap();
        assert_eq!(
            got.get("executed").and_then(|v| v.as_bool()),
            Some(true),
            "只写 response_json 的旧记录 executed 应为 true: {}",
            got
        );
        assert!(
            got.get("executed_at").map_or(true, |v| v.is_null()),
            "旧记录 executed_at 仍为 null: {}",
            got
        );
        let listed = store.list_auto_approvals(10);
        let row = listed
            .iter()
            .find(|r| r.get("approval_id").and_then(|v| v.as_str()) == Some("auto_resp_only"))
            .expect("list_auto_approvals 应包含该记录");
        assert_eq!(
            row.get("executed").and_then(|v| v.as_bool()),
            Some(true),
            "列表项应返回 executed 布尔: {}",
            row
        );
        assert!(
            row.get("executed_at").is_some(),
            "列表项应返回 executed_at 键（可为 null）: {}",
            row
        );
    }

    /// A4：mark_auto_executed 受影响行数不等于 1 时必须报错。
    #[test]
    fn mark_auto_executed_rejects_missing_row() {
        let store = ApprovalStore::open_memory().unwrap();
        let err = store
            .mark_auto_executed("missing_auto_row")
            .expect_err("无匹配行时 mark_auto_executed 应返回错误");
        assert!(
            err.contains("mark_auto_executed"),
            "错误应带函数名: {}",
            err
        );
    }

    /// A-3（r16 v3）：set_auto_response 受影响行数不等于 1 时必须报错（对齐 mark_auto_executed）。
    #[test]
    fn set_auto_response_rejects_missing_row() {
        let store = ApprovalStore::open_memory().unwrap();
        let err = store
            .set_auto_response("missing_auto_row", r#"{"ok":true}"#)
            .expect_err("无匹配行时 set_auto_response 应返回错误");
        assert!(
            err.contains("set_auto_response"),
            "错误应带函数名: {}",
            err
        );
    }

    /// P2-2 回归（先红后绿）：消费态必须粘住——晚到的 Approved upsert
    /// 不得把已 Consumed 的记录降回 Approved，也不得清空已有 consumed_at。
    /// 对应竞态：`record_response` 放 responses 锁后、锁外 sqlite_upsert 到达前，
    /// 执行侧 `remove` → `mark_consumed` 已先落盘。
    #[test]
    fn consumed_state_stays_sticky_after_late_approved_upsert() {
        let store = ApprovalStore::open_memory().unwrap();
        let mut rec = ApprovalRecord {
            approval_id: "apr_sticky".into(),
            session_id: "s1".into(),
            agent_id: "a1".into(),
            tool_name: "delete_record".into(),
            arguments_json: "{}".into(),
            description: "d".into(),
            operation_hash: "h".into(),
            approver_id: "admin".into(),
            requester_id: "a1".into(),
            status: ApprovalRecordStatus::Pending,
            created_at: 1.0,
            decided_at: None,
            consumed_at: None,
            decision_reason: None,
            response_json: None,
            execution_id: None,
            allowed_ns: None,
        };
        store.upsert(&rec).unwrap();

        rec.status = ApprovalRecordStatus::Approved;
        rec.decided_at = Some(1.5);
        store.upsert(&rec).unwrap();
        store.mark_consumed("apr_sticky", 2.5).unwrap();

        // 模拟锁外晚到的 record_response upsert：决定 Approved、consumed_at=None
        rec.decided_at = Some(9.0);
        rec.consumed_at = None;
        store.upsert(&rec).unwrap();

        let got = store.get("apr_sticky").expect("记录应仍存在");
        assert_eq!(
            got.status,
            ApprovalRecordStatus::Consumed,
            "已消费记录不得被晚到 upsert 降回 Approved"
        );
        assert_eq!(
            got.consumed_at,
            Some(2.5),
            "已消费时间不得被清空或覆盖"
        );
        assert!(store.list_active().is_empty(), "已消费项不得重新水合为活跃项");
        assert_eq!(store.count_by_status(ApprovalRecordStatus::Consumed), 1);
    }

    /// mark_undone 仍然原子：第一次成功，重复标记第二次报错。
    #[test]
    fn mark_undone_stays_atomic() {
        let store = ApprovalStore::open_memory().unwrap();
        store
            .insert_auto_approval(
                "auto_undo_atomic",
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
            .mark_undone("auto_undo_atomic", "undo-ref:auto_undo_atomic")
            .unwrap();
        let err = store
            .mark_undone("auto_undo_atomic", "undo-ref:auto_undo_atomic")
            .expect_err("重复标记应报错");
        assert_eq!(err, "already-undone-or-missing");
    }
}
