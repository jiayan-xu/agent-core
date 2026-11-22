//! 受控写「写后回读」协议 + 工具注册表。
//!
//! ## 权限生存线
//! - 注册表内的写工具：**必须**经审批/`confirmed`，禁止静默落盘。
//! - 回读 SQL **只允许**注册表内硬编码模板 + 消毒后的绑定值，禁止把 LLM 拼的 SQL 当回读。
//! - 未注册工具：不做自动回读（避免误开通用写通道）；需要时显式加注册项。
//!
//! 目标：声明成功后必须能证明关键字段已落地，消灭「假成功」话术。

/// 回读校验结果
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyOutcome {
    Pass { detail: String },
    Fail { detail: String },
    Skip { reason: String },
}

impl VerifyOutcome {
    pub fn as_reply_suffix(&self) -> String {
        match self {
            VerifyOutcome::Pass { detail } => format!("\n\n✅ 回读校验通过：{}", detail),
            VerifyOutcome::Fail { detail } => format!("\n\n⚠️ 回读校验未通过：{}", detail),
            VerifyOutcome::Skip { reason } => format!("\n\nℹ️ 回读校验跳过：{}", reason),
        }
    }

    pub fn is_pass(&self) -> bool {
        matches!(self, VerifyOutcome::Pass { .. })
    }

    pub fn detail_text(&self) -> String {
        match self {
            VerifyOutcome::Pass { detail } | VerifyOutcome::Fail { detail } => detail.clone(),
            VerifyOutcome::Skip { reason } => reason.clone(),
        }
    }
}

/// 回读策略（只描述「怎么验」，真正发工具由 agent 执行）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyStrategy {
    /// sync_whitelist_plates：按 action 选公司名/车牌存在性回读
    WhitelistSync,
    /// manage_whitelist update_waste_type：回读 waste_type 列
    WhitelistWasteType,
    /// 本地沙箱写
    LocalFsWrite,
    /// edit_code：结果须含自动 verify_code 成功标记
    EditCodeVerified,
    /// 受控改库写（cw_write）：回读用参数化 SELECT 核验列值
    DbWrite,
    /// 本机白名单仓写（repo_ws_write / repo_ws_diff）：回读用文件内容比对
    RepoWsWrite,
    /// 写回执须含字段标记（如 updated_db），且不含 error 键
    WriteResultMarkers {
        needle: &'static str,
        anti_needle: &'static str,
    },
    /// 仅信任写回执中的字段
    WriteJsonField {
        result_field: &'static str,
        arg_field: &'static str,
    },
}

/// 受控写规格
#[derive(Debug, Clone, Copy)]
pub struct ControlledWriteSpec {
    pub tool: &'static str,
    pub label: &'static str,
    pub strategy: VerifyStrategy,
    /// P0-2/BizBuddy WriteDedup：是否参与写查重（执行前占坑 + 同指纹跳过）。
    /// 写/外呼类 true；只读查看类（repo_ws_diff）false。
    pub dedup: bool,
}

/// 显式注册表：未列出的写工具不做自动回读，也不因此获得写权限。
pub static CONTROLLED_WRITES: &[ControlledWriteSpec] = &[
    ControlledWriteSpec {
        tool: "sync_whitelist_plates",
        label: "白名单受控写",
        strategy: VerifyStrategy::WhitelistSync,
        dedup: true,
    },
    ControlledWriteSpec {
        tool: "manage_whitelist",
        label: "白名单管理写",
        strategy: VerifyStrategy::WhitelistWasteType,
        dedup: true,
    },
    ControlledWriteSpec {
        tool: "local_fs_write",
        label: "沙箱文件写",
        strategy: VerifyStrategy::LocalFsWrite,
        dedup: true,
    },
    ControlledWriteSpec {
        tool: "edit_code",
        label: "部门改码",
        strategy: VerifyStrategy::EditCodeVerified,
        dedup: true,
    },
    ControlledWriteSpec {
        tool: "cw_write",
        label: "受控改库写",
        strategy: VerifyStrategy::DbWrite,
        dedup: true,
    },
    ControlledWriteSpec {
        tool: "repo_ws_write",
        label: "白名单仓写",
        strategy: VerifyStrategy::RepoWsWrite,
        dedup: true,
    },
    ControlledWriteSpec {
        tool: "repo_ws_diff",
        label: "白名单仓改动",
        strategy: VerifyStrategy::RepoWsWrite,
        dedup: false,
    },
    ControlledWriteSpec {
        tool: "sync_exception_correction",
        label: "异常修正同步",
        strategy: VerifyStrategy::WriteResultMarkers {
            needle: "updated_db",
            anti_needle: "\"error\"",
        },
        dedup: true,
    },
    ControlledWriteSpec {
        tool: "manage_samples",
        label: "取样台账同步",
        strategy: VerifyStrategy::WriteResultMarkers {
            needle: "success",
            anti_needle: "\"success\": false",
        },
        dedup: true,
    },
];

pub fn lookup(tool: &str) -> Option<&'static ControlledWriteSpec> {
    CONTROLLED_WRITES.iter().find(|s| s.tool == tool)
}

pub fn is_controlled_write_tool(tool: &str) -> bool {
    lookup(tool).is_some()
}

/// P0-2/BizBuddy WriteDedup：哈希规范化——顶层剥离 `confirmed` / `dry_run` / `reason`
/// 三个键后再交给 `crate::approval::compute_operation_hash`。
/// 背景：审批执行链路会向参数注入 `confirmed=true`（并强制 `dry_run=false`），
/// 若不剥离，同一操作在「首次发起」与「审批后执行」会算出不同指纹，查重失效。
/// 其余键（含嵌套结构）逐字保留；args 非对象（数组/标量等非法形态）原样直通。
/// `tool_name` 目前不参与规范化，保留形参以支撑未来按工具的差异化规则。
pub fn normalize_dedup_args(_tool_name: &str, args: &serde_json::Value) -> serde_json::Value {
    const STRIP_KEYS: [&str; 3] = ["confirmed", "dry_run", "reason"];
    match args {
        serde_json::Value::Object(map) => {
            let mut stripped = map.clone();
            for k in STRIP_KEYS {
                stripped.remove(k);
            }
            serde_json::Value::Object(stripped)
        }
        other => other.clone(),
    }
}

/// P0-2/BizBuddy WriteDedup：该 (spec, args) 是否参与查重。
/// 1) 注册表开关为第一道闸（repo_ws_diff 等只读查看类不参与）；
/// 2) manage_whitelist 的 action=query 是纯查询，不参与去重；
/// 3) dry_run=true 的预览调用不占坑——预览不产生写副作用，若占坑并登记摘要，
///    审批后的实写（哈希经 normalize 后与预览一致）会被误判为重复命中而跳过。
pub fn dedup_applicable(spec: &ControlledWriteSpec, args: &serde_json::Value) -> bool {
    if !spec.dedup {
        return false;
    }
    if spec.tool == "manage_whitelist"
        && args.get("action").and_then(|a| a.as_str()) == Some("query")
    {
        return false;
    }
    if args.get("dry_run").and_then(|d| d.as_bool()) == Some(true) {
        return false;
    }
    true
}

/// 回读计划：agent 按此调用只读工具或本地比对。
#[derive(Debug, Clone)]
pub enum PostVerifyPlan {
    /// 直接用写回执字段判定（可同步完成）
    FromWriteJson {
        result_field: String,
        expected: String,
        label: String,
    },
    /// 写回执全文须包含成功标记、且不含失败标记
    ContainsInWriteResult {
        needle: String,
        anti_needle: String,
        label: String,
    },
    /// 执行只读 SQL（模板已固定，params 已消毒）
    ReadSql {
        sql: String,
        params: Vec<String>,
        expected: String,
        label: String,
    },
    /// 读文件内容比对
    ReadFile {
        path: String,
        expected: String,
        label: String,
    },
    Skip(String),
}

/// 根据注册策略生成回读计划（纯函数，无 I/O）。
pub fn plan_post_verify(
    tool: &str,
    args: &serde_json::Value,
    write_result: &str,
) -> PostVerifyPlan {
    let Some(spec) = lookup(tool) else {
        return PostVerifyPlan::Skip(format!("工具 {} 未在受控写注册表", tool));
    };
    match spec.strategy {
        VerifyStrategy::WhitelistSync => plan_whitelist_sync(spec, args, write_result),
        VerifyStrategy::WhitelistWasteType => plan_whitelist_waste(spec, args),
        VerifyStrategy::LocalFsWrite => plan_local_fs(spec, args, write_result),
        VerifyStrategy::EditCodeVerified => PostVerifyPlan::ContainsInWriteResult {
            needle: "【自动 verify_code】".into(),
            anti_needle: "【自动 verify_code 失败】".into(),
            label: spec.label.to_string(),
        },
        VerifyStrategy::DbWrite => plan_db_write(spec, args),
        VerifyStrategy::RepoWsWrite => plan_repo_ws(spec, args, write_result),
        VerifyStrategy::WriteResultMarkers {
            needle,
            anti_needle,
        } => PostVerifyPlan::ContainsInWriteResult {
            needle: needle.to_string(),
            anti_needle: anti_needle.to_string(),
            label: spec.label.to_string(),
        },
        VerifyStrategy::WriteJsonField {
            result_field,
            arg_field,
        } => {
            let expected = args
                .get(arg_field)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            PostVerifyPlan::FromWriteJson {
                result_field: result_field.to_string(),
                expected,
                label: spec.label.to_string(),
            }
        }
    }
}

fn plan_whitelist_sync(
    spec: &ControlledWriteSpec,
    args: &serde_json::Value,
    write_result: &str,
) -> PostVerifyPlan {
    let _ = write_result;
    let plate = match args
        .get("plate")
        .and_then(|p| p.as_str())
        .and_then(sanitize_plate)
    {
        Some(p) => p,
        None => return PostVerifyPlan::Skip("缺少合法车牌".into()),
    };
    let action = args
        .get("action")
        .and_then(|a| a.as_str())
        .unwrap_or("update_company");

    match action {
        "remove" => {
            // 软删后：记录仍可能在，但 status/enabled 应反映失效
            let sql = format!(
                "SELECT license_plate, status, enabled FROM vehicle_whitelist WHERE license_plate = '{}'",
                plate
            );
            PostVerifyPlan::ReadSql {
                sql,
                params: vec![],
                // 接受 removed / enabled=0；若行消失也由 match 失败再靠写回执
                expected: "removed".into(),
                label: format!("{} 软删 {}", spec.label, plate),
            }
        }
        "add" => {
            let sql = format!(
                "SELECT license_plate, company_name, status FROM vehicle_whitelist WHERE license_plate = '{}'",
                plate
            );
            PostVerifyPlan::ReadSql {
                sql,
                params: vec![],
                expected: plate.clone(),
                label: format!("{} 新增 {}", spec.label, plate),
            }
        }
        _ => {
            // update_company 等
            let expected = args
                .get("company_name")
                .and_then(|c| c.as_str())
                .unwrap_or("")
                .to_string();
            let sql = format!(
                "SELECT license_plate, company_name FROM vehicle_whitelist WHERE license_plate = '{}'",
                plate
            );
            let label = if expected.is_empty() {
                format!("{} 车牌 {}", spec.label, plate)
            } else {
                format!("{} {} 公司名", spec.label, plate)
            };
            let needle = if expected.is_empty() {
                plate
            } else {
                expected
            };
            PostVerifyPlan::ReadSql {
                sql,
                params: vec![],
                expected: needle,
                label,
            }
        }
    }
}

fn plan_whitelist_waste(spec: &ControlledWriteSpec, args: &serde_json::Value) -> PostVerifyPlan {
    let plate = match args
        .get("plate")
        .and_then(|p| p.as_str())
        .and_then(sanitize_plate)
    {
        Some(p) => p,
        None => return PostVerifyPlan::Skip("缺少合法车牌".into()),
    };
    let waste = sanitize_waste_type(
        args.get("waste_type")
            .and_then(|w| w.as_str())
            .unwrap_or(""),
    );
    if waste.is_empty() {
        return PostVerifyPlan::Skip("缺少固废种类".into());
    }
    let sql = format!(
        "SELECT license_plate, waste_type FROM vehicle_whitelist WHERE license_plate = '{}'",
        plate
    );
    PostVerifyPlan::ReadSql {
        sql,
        params: vec![],
        expected: waste,
        label: format!("{} {} 固废种类", spec.label, plate),
    }
}

/// 受控改库写（cw_write）回读计划：用参数化 SELECT 核验目标列已落地。
fn plan_db_write(spec: &ControlledWriteSpec, args: &serde_json::Value) -> PostVerifyPlan {
    let table = match args.get("table").and_then(|v| v.as_str()) {
        Some(t) if crate::db_write::is_allowed_table(t) => t.to_string(),
        _ => return PostVerifyPlan::Skip("cw_write 缺合法表".into()),
    };
    let column = match args.get("column").and_then(|v| v.as_str()) {
        Some(c) if crate::db_write::is_allowed_column(c) => c.to_string(),
        _ => return PostVerifyPlan::Skip("cw_write 缺合法列".into()),
    };
    let value = args
        .get("value")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let where_column = args
        .get("where_column")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let where_value = args
        .get("where_value")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let (sql, params) = if !where_column.is_empty() {
        (
            format!("SELECT {} FROM {} WHERE {} = ?", column, table, where_column),
            vec![where_value],
        )
    } else {
        // 无 where：回读该列是否存在目标值（仅允许白名单列，杜绝拼接）
        (format!("SELECT {} FROM {}", column, table), vec![])
    };
    PostVerifyPlan::ReadSql {
        sql,
        params,
        expected: value,
        label: format!("{} 校验 {}.{}", spec.label, table, column),
    }
}

/// 本机白名单仓写（repo_ws_write / repo_ws_diff）回读计划：独立重读文件内容比对。
fn plan_repo_ws(
    spec: &ControlledWriteSpec,
    args: &serde_json::Value,
    write_result: &str,
) -> PostVerifyPlan {
    // 优先用写回执中的已解析绝对路径，否则用参数 path
    let path = serde_json::from_str::<serde_json::Value>(write_result)
        .ok()
        .and_then(|v| v.get("path").and_then(|p| p.as_str()).map(|s| s.to_string()))
        .or_else(|| {
            args.get("path")
                .and_then(|p| p.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_default();
    let expected = args
        .get("content")
        .and_then(|c| c.as_str())
        .unwrap_or("")
        .to_string();
    if path.is_empty() || expected.is_empty() {
        return PostVerifyPlan::Skip("repo_ws 缺 path/content".into());
    }
    PostVerifyPlan::ReadFile {
        path,
        expected,
        label: spec.label.to_string(),
    }
}

/// 固废种类消毒：仅保留中文/字母数字与常见连接符，最长 32。
pub fn sanitize_waste_type(raw: &str) -> String {
    let s: String = raw
        .chars()
        .filter(|c| {
            ('\u{4e00}'..='\u{9fff}').contains(c)
                || c.is_ascii_alphanumeric()
                || matches!(c, '-' | '_' | '/' | '（' | '）' | '(' | ')')
        })
        .take(32)
        .collect();
    s.trim().to_string()
}

fn plan_local_fs(
    spec: &ControlledWriteSpec,
    args: &serde_json::Value,
    write_result: &str,
) -> PostVerifyPlan {
    // 写工具自身已做回读时，写回执 verify_pass=true 即可
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(write_result) {
        if v.get("verify_pass").and_then(|x| x.as_bool()) == Some(true) {
            return PostVerifyPlan::FromWriteJson {
                result_field: "path".into(),
                expected: args
                    .get("path")
                    .and_then(|p| p.as_str())
                    .unwrap_or("")
                    .to_string(),
                label: spec.label.to_string(),
            };
        }
    }
    let path = args
        .get("path")
        .and_then(|p| p.as_str())
        .unwrap_or("")
        .to_string();
    let expected = args
        .get("content")
        .and_then(|c| c.as_str())
        .unwrap_or("")
        .to_string();
    if path.is_empty() || expected.is_empty() {
        return PostVerifyPlan::Skip("local_fs_write 缺 path/content".into());
    }
    PostVerifyPlan::ReadFile {
        path,
        expected,
        label: spec.label.to_string(),
    }
}

/// 文件写后回读：全文或等长前缀一致即通过。
pub fn verify_file_writeback(path: &str, expected: &str, readback: &str) -> VerifyOutcome {
    if expected == readback {
        return VerifyOutcome::Pass {
            detail: format!("{} 全文一致（{} bytes）", path, expected.len()),
        };
    }
    let prefix_len = expected.len().min(256);
    if !expected.is_empty()
        && readback.len() >= prefix_len
        && readback.as_bytes()[..prefix_len] == expected.as_bytes()[..prefix_len]
        && readback.len() == expected.len()
    {
        return VerifyOutcome::Pass {
            detail: format!("{} 长度与前缀一致", path),
        };
    }
    VerifyOutcome::Fail {
        detail: format!(
            "{} 回读与写入不一致（期望 {} bytes，实际 {} bytes）",
            path,
            expected.len(),
            readback.len()
        ),
    }
}

/// 通用：从写工具 JSON 回执中取字段与期望比对。
pub fn verify_json_field(write_result: &str, field: &str, expected: &str) -> Option<VerifyOutcome> {
    let v: serde_json::Value = serde_json::from_str(write_result).ok()?;
    if v.get("success").and_then(|x| x.as_bool()) != Some(true) {
        return None;
    }
    let got = v.get(field)?.as_str()?;
    if expected.is_empty() {
        return Some(VerifyOutcome::Pass {
            detail: format!("写回执 {}={}", field, got),
        });
    }
    if got == expected || got.contains(expected) || expected.contains(got) {
        Some(VerifyOutcome::Pass {
            detail: format!("写回执 {}「{}」", field, got),
        })
    } else {
        Some(VerifyOutcome::Fail {
            detail: format!("写回执 {}「{}」≠ 期望「{}」", field, got, expected),
        })
    }
}

/// 若 `expected` 非空且出现在 `readback` 中 → Pass；否则 Fail。
pub fn match_expected_in_readback(label: &str, expected: &str, readback: &str) -> VerifyOutcome {
    let expected = expected.trim();
    if expected.is_empty() {
        return VerifyOutcome::Skip {
            reason: format!("{}：无期望值可核对", label),
        };
    }
    if readback.contains(expected) {
        VerifyOutcome::Pass {
            detail: format!("{} 已出现期望值「{}」", label, expected),
        }
    } else {
        let snip: String = readback.chars().take(240).collect();
        VerifyOutcome::Fail {
            detail: format!("{} 未找到「{}」。回读摘录：{}", label, expected, snip),
        }
    }
}

/// 车牌字符白名单（防回读 SQL/参数注入）：汉字省简称 + 字母数字。
pub fn sanitize_plate(plate: &str) -> Option<String> {
    let s: String = plate
        .chars()
        .filter(|c| {
            ('\u{4e00}'..='\u{9fff}').contains(c) || c.is_ascii_alphanumeric()
        })
        .take(16)
        .collect();
    if s.chars().count() >= 5 {
        Some(s)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_pass_and_fail() {
        assert!(match_expected_in_readback("白名单", "[scrub-short-2]", "公司=[scrub-short-2]环境").is_pass());
        assert!(!match_expected_in_readback("白名单", "[scrub-short-2]", "公司=其他").is_pass());
    }

    #[test]
    fn sanitize_plate_ok() {
        assert_eq!(sanitize_plate("[scrub-plate-109]").as_deref(), Some("[scrub-plate-109]"));
        assert!(sanitize_plate("'; DROP").is_none());
    }

    #[test]
    fn file_writeback_and_json_field() {
        assert!(verify_file_writeback("a.txt", "abc", "abc").is_pass());
        assert!(!verify_file_writeback("a.txt", "abc", "ab").is_pass());
        let ok = verify_json_field(
            r#"{"success":true,"new_company":"[scrub-short-2]"}"#,
            "new_company",
            "[scrub-short-2]",
        );
        assert!(ok.unwrap().is_pass());
    }

    #[test]
    fn registry_whitelist_plans_safe_sql() {
        let args = serde_json::json!({
            "action": "update_company",
            "plate": "[scrub-plate-109]",
            "company_name": "[scrub-short-2]环境工程有限公司"
        });
        let plan = plan_post_verify("sync_whitelist_plates", &args, r#"{"success":true}"#);
        match plan {
            PostVerifyPlan::ReadSql { sql, expected, .. } => {
                assert!(sql.contains("license_plate"));
                assert!(sql.contains("[scrub-plate-109]"));
                assert!(!sql.to_lowercase().contains("drop"));
                assert_eq!(expected, "[scrub-short-2]环境工程有限公司");
            }
            other => panic!("unexpected {:?}", other),
        }
    }

    #[test]
    fn unregistered_tool_skips() {
        let plan = plan_post_verify("random_write", &serde_json::json!({}), "{}");
        assert!(matches!(plan, PostVerifyPlan::Skip(_)));
    }

    #[test]
    fn registry_waste_and_edit_code_plans() {
        let waste = plan_post_verify(
            "manage_whitelist",
            &serde_json::json!({
                "action": "update_waste_type",
                "plate": "[scrub-plate-109]",
                "waste_type": "农林垃圾"
            }),
            "{}",
        );
        match waste {
            PostVerifyPlan::ReadSql { sql, expected, .. } => {
                assert!(sql.contains("waste_type"));
                assert_eq!(expected, "农林垃圾");
            }
            other => panic!("{:?}", other),
        }
        let edit = plan_post_verify("edit_code", &serde_json::json!({}), "ok\n【自动 verify_code】\nok");
        assert!(matches!(edit, PostVerifyPlan::ContainsInWriteResult { .. }));
        let exc = plan_post_verify(
            "sync_exception_correction",
            &serde_json::json!({"dry_run": false}),
            r#"{"updated_db":1,"updated_log":1}"#,
        );
        match exc {
            PostVerifyPlan::ContainsInWriteResult { needle, anti_needle, .. } => {
                assert_eq!(needle, "updated_db");
                assert!(anti_needle.contains("error"));
            }
            other => panic!("{:?}", other),
        }
        let samples = plan_post_verify(
            "manage_samples",
            &serde_json::json!({"action": "sync"}),
            r#"{"success":true,"count":3}"#,
        );
        assert!(matches!(samples, PostVerifyPlan::ContainsInWriteResult { .. }));
    }

    #[test]
    fn db_write_and_repo_ws_plans() {
        let db = plan_post_verify(
            "cw_write",
            &serde_json::json!({
                "table": "vehicle_whitelist",
                "column": "company_name",
                "value": "[scrub-short-2]环境",
                "where_column": "license_plate",
                "where_value": "[scrub-plate-109]"
            }),
            "{}",
        );
        match db {
            PostVerifyPlan::ReadSql { sql, params, expected, .. } => {
                assert!(sql.contains("WHERE license_plate = ?"));
                assert!(!sql.contains("[scrub-plate-109]"));
                assert_eq!(params, vec!["[scrub-plate-109]".to_string()]);
                assert_eq!(expected, "[scrub-short-2]环境");
            }
            other => panic!("{:?}", other),
        }

        let repo = plan_post_verify(
            "repo_ws_write",
            &serde_json::json!({
                "path": "/repo/foo.txt",
                "content": "hello"
            }),
            r#"{"success":true,"path":"/repo/foo.txt"}"#,
        );
        match repo {
            PostVerifyPlan::ReadFile { path, expected, .. } => {
                assert_eq!(path, "/repo/foo.txt");
                assert_eq!(expected, "hello");
            }
            other => panic!("{:?}", other),
        }
    }

    /// P0-2/BizBuddy WriteDedup：哈希规范化——顶层剥离 confirmed / dry_run / reason，
    /// 其余键（含嵌套）不变；非对象参数直通；剥离前后指纹一致。
    #[test]
    fn normalize_dedup_args_strips_confirm_keys() {
        let args = serde_json::json!({
            "action": "update_company",
            "plate": "[scrub-plate-109]",
            "company_name": "[scrub-short-2]环境",
            "confirmed": true,
            "dry_run": false,
            "reason": "审批注入"
        });
        let n = normalize_dedup_args("sync_whitelist_plates", &args);
        assert!(n.get("confirmed").is_none());
        assert!(n.get("dry_run").is_none());
        assert!(n.get("reason").is_none());
        assert_eq!(n["action"], "update_company");
        assert_eq!(n["plate"], "[scrub-plate-109]");
        // 嵌套对象不受影响（只剥顶层）
        let nested = normalize_dedup_args(
            "t",
            &serde_json::json!({"where": {"confirmed": true, "col": "id"}}),
        );
        assert_eq!(nested["where"]["confirmed"], serde_json::json!(true));
        assert_eq!(nested["where"]["col"], "id");
        // 非对象形态（数组 / 标量）直通
        assert_eq!(
            normalize_dedup_args("t", &serde_json::json!([1, 2, 3])),
            serde_json::json!([1, 2, 3])
        );
        assert_eq!(
            normalize_dedup_args("t", &serde_json::json!("plain")),
            serde_json::json!("plain")
        );
        // 审批链路注入 confirmed 前后，规范化后指纹一致
        let with_confirm = serde_json::json!({"a": 1, "confirmed": true});
        let without_confirm = serde_json::json!({"a": 1});
        let h1 = crate::approval::compute_operation_hash(
            "cw_write",
            &normalize_dedup_args("cw_write", &with_confirm),
        );
        let h2 = crate::approval::compute_operation_hash(
            "cw_write",
            &normalize_dedup_args("cw_write", &without_confirm),
        );
        assert_eq!(h1, h2);
    }

    /// P0-2/BizBuddy WriteDedup：注册表开关逐条显式（除 repo_ws_diff 外全部 true）；
    /// manage_whitelist 纯查询排除；dry_run=true 预览不占坑；普通写参与去重。
    #[test]
    fn dedup_applicable_registry_gates() {
        // 逐条显式赋值：写/外呼类 true，repo_ws_diff（只读查看）false
        for spec in CONTROLLED_WRITES {
            let expect = spec.tool != "repo_ws_diff";
            assert_eq!(spec.dedup, expect, "tool {}", spec.tool);
        }
        // 只读查看类不参与去重
        let diff = lookup("repo_ws_diff").unwrap();
        assert!(!dedup_applicable(diff, &serde_json::json!({"path": "/repo/a"})));
        // manage_whitelist 纯查询排除，管理写参与
        let mw = lookup("manage_whitelist").unwrap();
        assert!(!dedup_applicable(mw, &serde_json::json!({"action": "query"})));
        assert!(dedup_applicable(
            mw,
            &serde_json::json!({"action": "update_waste_type", "plate": "[scrub-plate-109]"})
        ));
        // dry_run=true 预览不占坑（保证审批后实写可执行）
        let edit = lookup("edit_code").unwrap();
        assert!(!dedup_applicable(edit, &serde_json::json!({"dry_run": true})));
        assert!(dedup_applicable(edit, &serde_json::json!({"dry_run": false})));
        assert!(dedup_applicable(edit, &serde_json::json!({})));
        // 普通写参与
        let cw = lookup("cw_write").unwrap();
        assert!(dedup_applicable(cw, &serde_json::json!({"table": "vehicle_whitelist"})));
    }
}
