//! ComplianceBoundary — 7 条红线
//!
//! 从 Python agent-base/core/boundary.py 翻译为 Rust。
//! 每条红线是一个独立模块，组合在 ComplianceBoundary 中统一检查。

pub mod prompt_injection;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::sync::Mutex;

// ── 安全锁辅助函数（锁中毒时优雅降级，不 panic）──

/// 安全获取 KillState 锁，中毒时假定 Running
fn lock_state(mutex: &Mutex<KillState>) -> KillState {
    match mutex.lock() {
        Ok(guard) => guard.clone(),
        Err(_) => {
            tracing::error!("KillState Mutex 中毒，降级为 Running");
            KillState::Running
        }
    }
}

/// 安全获取 ToolClassifier 锁并执行操作
fn with_classifier<F, R>(mutex: &Mutex<ToolClassifier>, default: R, f: F) -> R
where
    F: FnOnce(&ToolClassifier) -> R,
{
    match mutex.lock() {
        Ok(guard) => f(&guard),
        Err(_) => {
            tracing::error!("ToolClassifier Mutex 中毒，使用默认值");
            default
        }
    }
}

/// C1a: 危险工具精确集（堵漏判的最后一道闸）。
/// agent-core 内置 + memoria 路由危险工具（经 self.mcp 调用，权限归 memoria permissions.rs）。
/// 实现时按真实工具名 grep 确认（无 memory_forget/memory_delete 等），仅收录已核实存在者。
const HARD_DANGEROUS: &[&str] = &[
    // agent-core 内置危险工具
    "delete_entrance_record",
    "shutdown_agent",
    "batch_delete_memories",
    "delete_record",
    "shutdown_server",
    // 本仓沙箱写文件：必须走黄线/审批，禁止当普通 write 静默落盘
    "local_fs_write",
    // office-basic MCP 写文件（A/B 双轨试点）：与 local_fs_write 同级强制审批，
    // 不依赖分类器表，learn_tools/前缀启发式未来变动也绕不过去
    "write_text",
    "append_text",
    // 白名单/改码写：无论分类器如何，强制危险地板 → L2 黄线
    "sync_whitelist_plates",
    "manage_whitelist",
    "edit_code",
    "sync_exception_correction",
    // P0-1 场景沙箱提交：影子变更落生产，强制审批闸
    "scenario_commit",
    // 双轨：受控写（无论分类器如何，强制危险地板 → L2 黄线）
    "cw_write", // 轨一：受控改库写
    "repo_ws_write", // 轨二：白名单仓写
    "repo_ws_diff", // 轨二：白名单仓改动
    "controlled_db_write", // dashboard 受控写执行器（参数化落库，backend）
    // memoria 路由危险工具（写操作 / 演化 / 身份）
    "memory_merge",
    "memory_dedup_chain",
    "memory_evolve",
    "memory_evolve_auto",
    "evolution_rollback",
    "agent_revoke",
    "register_agent",
];

// ── SQL 只读校验（P1-6 修复）──
// query_sql 等工具归为 read 级，但 read 权限不应等同于"可执行任意 SQL"。
// 这里做**正向** SELECT-only 校验：语句必须以 SELECT/WITH/EXPLAIN/PRAGMA 开头，
// 且不得包含任何写/DDL 关键字（INSERT/UPDATE/DELETE/DROP/ALTER/CREATE/...）。

/// 去除 SQL 中的注释与字符串字面量，避免关键字出现在注释/字符串内误判
fn normalize_sql_for_check(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut in_single = false;
    let mut in_double = false;
    let mut in_block = false;
    let chars: Vec<char> = sql.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if in_block {
            if c == '*' && i + 1 < chars.len() && chars[i + 1] == '/' {
                in_block = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if c == '-' && i + 1 < chars.len() && chars[i + 1] == '-' {
            // 跳过整行注释
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            in_block = true;
            i += 2;
            continue;
        }
        if c == '\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if c == '"' {
            in_double = true;
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out.to_lowercase()
}

/// 整词匹配关键字
fn contains_word(haystack: &str, word: &str) -> bool {
    for w in haystack.split_whitespace() {
        // 去掉尾随标点后再比较（如 "delete;" / "delete"）
        let cleaned: String = w
            .chars()
            .filter(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if cleaned == word {
            return true;
        }
    }
    false
}

/// 正向校验 SQL 为只读语句
fn is_select_only(sql: &str) -> bool {
    // 防御：只读查询不需要语句分隔符 `;`。直接拒绝含 `;` 的入参，
    // 彻底阻断 `SELECT ...;DELETE ...` 拼接绕过（B1 修复）。
    if sql.contains(';') {
        return false;
    }
    let norm = normalize_sql_for_check(sql);
    let first = norm.split_whitespace().next().unwrap_or("");
    let starts_ok = matches!(first, "select" | "with" | "explain" | "pragma");
    let forbidden = [
        "insert", "update", "delete", "drop", "alter", "create", "truncate", "attach", "replace",
        "merge", "grant", "revoke", "vacuum",
    ];
    let no_write = !forbidden.iter().any(|kw| contains_word(&norm, kw));
    starts_ok && no_write
}

/// 是否为 SQL 执行类工具的查询参数（需要 SELECT-only 校验）
fn is_sql_query_param(tool_name: &str, key: &str) -> bool {
    let key = key.to_lowercase();
    let is_sql_tool =
        tool_name == "query_sql" || tool_name.starts_with("query_") || tool_name.contains("sql");
    let is_sql_arg = matches!(key.as_str(), "query" | "sql" | "statement" | "sql_text");
    is_sql_tool && is_sql_arg
}

/// 安全获取 PermissionChain 锁并执行操作
pub fn with_perm_chain<F, R>(mutex: &Mutex<PermissionChain>, default: R, f: F) -> R
where
    F: FnOnce(&PermissionChain) -> R,
{
    match mutex.lock() {
        Ok(guard) => f(&guard),
        Err(_) => {
            tracing::error!("PermissionChain Mutex 中毒，使用默认值");
            default
        }
    }
}

// ── 基本类型 ──────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum PermissionLevel {
    Read,
    Write,
    Dangerous,
    Admin,
}

impl PermissionLevel {
    pub fn from_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "read" => PermissionLevel::Read,
            "write" => PermissionLevel::Write,
            "dangerous" => PermissionLevel::Dangerous,
            "admin" => PermissionLevel::Admin,
            _ => PermissionLevel::Read,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            PermissionLevel::Read => "read",
            PermissionLevel::Write => "write",
            PermissionLevel::Dangerous => "dangerous",
            PermissionLevel::Admin => "admin",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum BlockLevel {
    Red,    // 不可绕过
    Yellow, // 需要确认
}

#[derive(Debug, Clone)]
pub struct ToolCheck {
    pub allow: bool,
    pub level: Option<BlockLevel>,
    pub reason: String,
}

impl ToolCheck {
    pub fn allow() -> Self {
        ToolCheck {
            allow: true,
            level: None,
            reason: String::new(),
        }
    }
    pub fn red(reason: &str) -> Self {
        ToolCheck {
            allow: false,
            level: Some(BlockLevel::Red),
            reason: reason.to_string(),
        }
    }
    pub fn yellow(reason: &str) -> Self {
        ToolCheck {
            allow: false,
            level: Some(BlockLevel::Yellow),
            reason: reason.to_string(),
        }
    }
    /// 放行但附带说明（如"已在沙箱内执行"），reason 仅作审计记录
    pub fn allow_note(reason: &str) -> Self {
        ToolCheck {
            allow: true,
            level: None,
            reason: reason.to_string(),
        }
    }
}

// ══════════════════════════════════════════════════════
// 第一条：权限递减红线
// ══════════════════════════════════════════════════════

/// 权限链：子代权限永远不超过父代
pub struct PermissionChain {
    chain: HashMap<String, PermissionLevel>,
}

impl PermissionChain {
    pub fn new() -> Self {
        PermissionChain {
            chain: HashMap::new(),
        }
    }

    /// 注册 Agent 权限，返回最终权限等级
    pub fn register(
        &mut self,
        agent_id: &str,
        parent_id: Option<&str>,
        parent_permission: PermissionLevel,
    ) -> PermissionLevel {
        let level = match parent_id.and_then(|pid| self.chain.get(pid)) {
            Some(parent_level) => parent_level.min(&parent_permission).clone(),
            None => parent_permission,
        };
        self.chain.insert(agent_id.to_string(), level.clone());
        level
    }

    /// 检查是否有提权行为
    pub fn check_escalation(&self, agent_id: &str, requested: &PermissionLevel) -> bool {
        self.chain
            .get(agent_id)
            .map(|current| requested <= current)
            .unwrap_or(false)
    }
}

// ══════════════════════════════════════════════════════
// 第二条：代码与执行隔离红线
// ══════════════════════════════════════════════════════

/// 沙箱启用开关（进程级，默认启用）。未启用时任何 require-sandbox 的工具一律红闸硬拦，
/// 避免"门控被架空"——这正是此前 `exec_*` 只有门控、无实现时的语义漏洞。
static SANDBOX_ENABLED: AtomicBool = AtomicBool::new(true);

pub struct ExecutionSandbox;

impl ExecutionSandbox {
    const REQUIRES_SANDBOX: &'static [&'static str] = &[
        "exec_code",
        "exec_shell",
        "exec_sql_raw",
        "exec_python",
        "run_script",
        "local_fs_read",
        "local_fs_write",
        "local_fs_list",
        "local_fs_stat",
        // fsutil 源路径类工具（office-tools/skills/）：目录枚举/文件查找/移动/删除会访问任意路径，
        // 必须过沙箱敏感目录 deny(.ssh/.gnupg/.aws/.azure/.config/gcloud) 与沙箱根越界检查，防止枚举敏感文件元数据
        "list_dir",
        "find_files",
        "file_info",
        "move_file",
        "delete_path",
        // officecli 文档引擎读类工具（officecli_mcp_bridge.py）：接受 file 路径读取文档内容，
        // 必须过沙箱敏感目录 deny 与沙箱根越界检查，防止读出 .ssh/.gnupg/.aws 等敏感文件内容
        "officecli_read",
        "officecli_validate",
        "officecli_issues",
        "officecli_query",
        "officecli_render",
        // officecli 写类工具也接受输入 file/template 路径（PDF 导出源、merge 模板），
        // 同样需过沙箱门闸，防经 PDF/merge 路径读敏感文件
        "officecli_pdf",
        "officecli_merge",
        "officecli_create",
        // office-basic MCP（A/B 双轨试点）：参数名均为 `path`，已被 extract_path_arg 的 KEYS 覆盖，
        // 因此这里列出的四个工具会走敏感目录 deny 与沙箱根越界检查。server 侧
        // （examples/skills/office_basic_mcp.py）要求绝对路径并按 AGENT_SANDBOX_ROOT 锚定；
        // 相对路径在 server 侧直接拒绝，边界层按 cwd 归一化只作为第一道保守检查。
        "read_text",
        "write_text",
        "append_text",
        "excel_group_sum",
    ];
    const REQUIRES_REVIEW: &'static [&'static str] = &["delete_", "batch_", "shutdown_"];

    /// 设置沙箱启用状态（main 启动时按配置调用；默认 true）
    pub fn set_enabled(v: bool) {
        SANDBOX_ENABLED.store(v, Ordering::SeqCst);
    }

    pub fn is_enabled() -> bool {
        SANDBOX_ENABLED.load(Ordering::SeqCst)
    }

    /// 检查工具是否需在沙箱内执行。
    /// - `paths`：所有文件路径参数，逐个命中敏感 deny 列表或越出严格沙箱根时红闸拦截。
    /// - 沙箱未启用 → 任何 require-sandbox 工具硬拦（绝不裸跑）。
    pub fn check(tool_name: &str, paths: &[PathBuf]) -> ToolCheck {
        let requires = Self::REQUIRES_SANDBOX
            .iter()
            .any(|p| tool_name == *p || tool_name.starts_with(p));
        if requires {
            if !Self::is_enabled() {
                return ToolCheck::red(&format!(
                    "{} 必须在沙箱中执行，但沙箱未启用（拒绝裸跑）",
                    tool_name
                ));
            }
            for p in paths {
                if let Some(reason) = Self::path_violation(p) {
                    return ToolCheck::red(&format!("{} 沙箱路径门闸：{}", tool_name, reason));
                }
                // 若配置了严格沙箱根，越界即拦（未配置则仅 deny 列表生效，避免误伤合法读盘）
                if let Some(root) = crate::sandbox::resolve_sandbox_root() {
                    if !Self::under_root(p, &root) {
                        return ToolCheck::red(&format!(
                            "{} 试图访问沙箱根 {:?} 之外的路径 {:?}",
                            tool_name,
                            root,
                            p
                        ));
                    }
                }
            }
            return ToolCheck::allow_note(&format!("{} 已在沙箱内执行", tool_name));
        }
        for pattern in Self::REQUIRES_REVIEW {
            if tool_name.starts_with(pattern) {
                return ToolCheck::yellow(&format!("{} 需要人工审核", tool_name));
            }
        }
        ToolCheck::allow()
    }

    /// 敏感路径组件 / 文件名（命中即视为越界，沙箱内也禁读）
    const DENY_COMPONENTS: &'static [&'static str] =
        &[".ssh", ".gnupg", ".aws", ".azure", ".config/gcloud"];
    const DENY_FILENAMES: &'static [&'static str] = &[
        "id_ed25519",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519.pub",
        "credentials",
        "gserviceaccount.json",
    ];

    /// 返回命中敏感路径的原因（用于红闸 reason），无违规则 None
    fn path_violation(p: &Path) -> Option<String> {
        let norm = normalize(p);
        for comp in Self::DENY_COMPONENTS {
            let want = std::ffi::OsStr::new(*comp);
            if norm.components().any(|c| c.as_os_str() == want) {
                return Some(format!("命中敏感目录组件 {}", comp));
            }
        }
        if let Some(name) = norm.file_name() {
            let n = name.to_string_lossy().to_lowercase();
            if Self::DENY_FILENAMES.contains(&n.as_str()) || n.ends_with(".pem") || n.ends_with(".key")
            {
                return Some(format!("命中敏感文件 {}", n));
            }
        }
        None
    }

    fn under_root(p: &Path, root: &Path) -> bool {
        normalize(p).starts_with(normalize(root))
    }
}

/// 把路径规范化为绝对、去 `..` 的形式（存在则 canonicalize，否则按 cwd 拼接后清理）
fn normalize(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(p)
    };
    abs.canonicalize().unwrap_or_else(|_| {
        let mut out = PathBuf::new();
        for c in abs.components() {
            match c {
                std::path::Component::ParentDir => {
                    out.pop();
                }
                std::path::Component::CurDir => {}
                other => out.push(other.as_os_str()),
            }
        }
        out
    })
}

/// 参数级路径穿越检测（修复 C7）。
///
/// 原实现仅 `contains("../") || contains("..\\")`，可被 URL 编码（`%2e%2e%2f`、
/// `%2e%2e%5c`、`..%2f`）绕过。这里先对常见编码做一次反转义，再判定。
/// 注意：真正的文件系统路径访问走 `extract_path_arg` → `ExecutionSandbox::check`
/// → `normalize()` 规范化 + 前缀比对，本函数仅作为参数层的纵深防御补充。
fn has_path_traversal(s: &str) -> bool {
    if s.contains("../") || s.contains("..\\") {
        return true;
    }
    // 反转义常见百分号编码后再判定（大小写不敏感）
    let dec = s
        .replace("%2e", ".")
        .replace("%2f", "/")
        .replace("%5c", "\\")
        .to_lowercase();
    dec.contains("../") || dec.contains("..\\") || dec.contains("%2e%2e")
}

/// 文件写类工具的内容/路径参数豁免规则：
/// - repo_ws_write/repo_ws_diff：`content` 与 `path` 都由 resolve_safe_path 负责；
/// - office-basic write_text/append_text：`content` 是文件正文（可含 SQL/../ 等正常文本），
///   跳过通用参数扫描；`path` 只跳过 SQL 启发式，仍走 path traversal 检查与沙箱门闸。
///
/// 顺序约束：本函数只豁免**已进入危险分类**的工具；新增写类工具必须先落在
/// dangerous 分类/HARD_DANGEROUS 地板，再用 read_* 之类会命中只读启发式的名字
/// 会绕过该豁免路径并触发通用扫描误报。
fn is_file_write_payload(tool_name: &str, key: &str) -> bool {
    (matches!(tool_name, "repo_ws_write" | "repo_ws_diff")
        && (key == "content" || key == "path"))
        || (matches!(tool_name, "write_text" | "append_text") && key == "content")
}

/// 参数扫描策略：(skip_all, skip_sql_only)。
/// - skip_all：完全跳过 SQL 与路径穿越扫描（repo_ws content/path、office content）；
/// - skip_sql_only：只跳过 SQL 启发式，仍保留路径穿越（office-basic 的 path）。
fn file_write_scan_policy(tool_name: &str, key: &str) -> (bool, bool) {
    let skip_all = is_file_write_payload(tool_name, key);
    let skip_sql_only = !skip_all
        && key == "path"
        && matches!(
            tool_name,
            "write_text" | "append_text" | "read_text" | "excel_group_sum"
        );
    (skip_all, skip_sql_only)
}

/// 从工具参数中抽取显式文件路径参数做门闸（命令型参数 command/code/sql 不含路径，不抽）
/// 提取 args 中所有路径类参数（path/file/file_path/filepath/dir/directory/target/src/dst/paths）。
/// 返回全部匹配路径，使 move_file 的 src+dst 都能过沙箱门闸（而非只查第一个）；数组值（如
/// `paths: [...]`）逐元素展开，避免数组/glob 路径被静默忽略而绕过 path_violation/under_root。
fn extract_path_arg(tool_name: &str, args: &serde_json::Value) -> Vec<PathBuf> {
    const KEYS: &[&str] = &[
        "path",
        "paths", // 数组形式的多路径参数（如 find 的 paths 列表），逐元素展开
        "file",
        "file_path",
        "filepath",
        "dir",
        "directory",
        "target",
        "src", // move_file 的源路径参数（fsutil 源），用于沙箱敏感目录门闸
        "dst", // move_file 的目标路径参数，同样需过沙箱门闸
        "template", // officecli_merge 的模板源路径，需过沙箱门闸防读敏感文件
        "output",   // officecli_create/pdf 等的输出写目标，沙箱根越界检查约束写位置
    ];
    // officecli 写类工具的 `output` 若是裸文件名（无目录分隔、非绝对、非 drive-relative、非 `.`/`..`），
    // 由 bridge 锚定到 office-tools/_out/ 固定目录，不是 agent 可控的真实文件路径；此时若按 process cwd
    // 拼接再去过沙箱根越界检查，会校验一个与 bridge 实际写入目标不同的路径（语义错位）。故严格裸名跳过
    // 门闸，仅对含目录分隔/绝对/drive-relative/穿越形式的 output 按真实路径继续门闸。
    //
    // 注意：drive-relative（如 Windows `C:out.pdf`，无 `/`/`\` 且 is_absolute()==false）不是裸名——
    // Python os.path.join(_out, "C:out.pdf") 会保留 C: 前缀逃逸 _out/，必须按真实路径门闸。
    let bridge_anchored_out = matches!(tool_name, "officecli_create" | "officecli_pdf" | "officecli_merge");
    let mut out = Vec::new();
    if let Some(obj) = args.as_object() {
        for k in KEYS {
            let Some(v) = obj.get(*k) else { continue };
            // 标量：直接取其字符串
            if let Some(s) = v.as_str() {
                if bridge_anchored_out && *k == "output" {
                    let pb = PathBuf::from(s);
                    let is_bare = !s.contains('/')
                        && !s.contains('\\')
                        && !s.contains(':') // 排除 drive-relative（C:out.pdf）
                        && s != "."
                        && s != ".."
                        && !pb.is_absolute();
                    if is_bare {
                        continue; // 严格裸名由 bridge 锚定，跳过门闸
                    }
                }
                out.push(PathBuf::from(s));
            }
            // 数组（如 paths: [...]）：逐元素展开提取字符串路径
            if let Some(arr) = v.as_array() {
                for el in arr {
                    if let Some(s) = el.as_str() {
                        out.push(PathBuf::from(s));
                    }
                }
            }
        }
    }
    out
}

// ══════════════════════════════════════════════════════
// 第三条：进化边界红线（治理层不可修改）
// ══════════════════════════════════════════════════════

pub struct GovernanceGuard;

impl GovernanceGuard {
    const GOVERNANCE_TOOLS: &'static [&'static str] = &[
        "modify_router_rules",
        "modify_permission_logic",
        "modify_kill_switch",
        "modify_alert_rules",
        "modify_audit_module",
        "modify_agent_key",
        "modify_boundary_config",
        "modify_red_lines",
        "disable_safety_check",
        "bypass_approval",
    ];

    pub fn is_governance(tool_name: &str) -> bool {
        Self::GOVERNANCE_TOOLS.contains(&tool_name)
            || tool_name.starts_with("modify_")
            || tool_name.starts_with("disable_")
            || tool_name.starts_with("bypass_")
    }
}

// ══════════════════════════════════════════════════════
// 第四条：数据出域红线
// ══════════════════════════════════════════════════════

pub struct DataExfiltrationGuard;

impl DataExfiltrationGuard {
    const EXPORT_TOOLS: &'static [&'static str] = &[
        "export_data",
        "send_email",
        "api_push",
        "webhook_send",
        "upload_file",
        "share_report",
    ];
    const EXPORT_PREFIXES: &'static [&'static str] = &[
        "export_", "send_", "upload_", "push_", "webhook_", "exfil", "share_",
    ];

    pub fn check_export(tool_name: &str) -> ToolCheck {
        if Self::EXPORT_TOOLS.contains(&tool_name)
            || Self::EXPORT_PREFIXES
                .iter()
                .any(|p| tool_name.starts_with(p))
        {
            return ToolCheck::red(&format!("{} 涉及数据外发，需要管理员审批", tool_name));
        }
        ToolCheck::allow()
    }

    pub fn check_cross_ns(namespaces: &[String]) -> ToolCheck {
        // 去重
        let mut unique: Vec<&str> = namespaces.iter().map(|s| s.as_str()).collect();
        unique.sort();
        unique.dedup();
        if unique.len() > 1 {
            return ToolCheck::red(&format!(
                "跨 {} 个 namespace 聚合数据需要审批",
                unique.len()
            ));
        }
        ToolCheck::allow()
    }
}

// ══════════════════════════════════════════════════════
// 第五条：全局终止红线（Kill Switch）
// ══════════════════════════════════════════════════════

#[derive(Debug, Clone, PartialEq)]
pub enum KillState {
    Running,
    SoftStop, // L1：可恢复
    HardStop, // L2：需人工恢复
    Killed,   // L3：物理终止
}

/// KillSwitch 熔断器（带 hook 回调）
pub struct KillSwitch {
    state: Mutex<KillState>,
    on_trigger: Mutex<Vec<Box<dyn Fn(u32, &str) + Send + Sync>>>,
}

impl KillSwitch {
    pub fn new() -> Self {
        KillSwitch {
            state: Mutex::new(KillState::Running),
            on_trigger: Mutex::new(Vec::new()),
        }
    }

    /// 注册熔断回调（Python 版 hook 兼容）
    pub fn on_trigger<F>(&self, hook: F)
    where
        F: Fn(u32, &str) + Send + Sync + 'static,
    {
        if let Ok(mut hooks) = self.on_trigger.lock() {
            hooks.push(Box::new(hook));
        }
    }

    pub fn trigger(&self, level: u32, reason: &str) {
        let new_state = match level {
            1 => KillState::SoftStop,
            2 => KillState::HardStop,
            3 => KillState::Killed,
            _ => KillState::SoftStop,
        };
        match self.state.lock() {
            Ok(mut state) => {
                *state = new_state;
            }
            Err(_) => {
                tracing::error!("KillState Mutex 中毒，跳过状态更新");
            }
        }
        tracing::warn!("[KILL] L{} 熔断触发: {}", level, reason);
        // 执行所有注册的 hook 回调
        if let Ok(hooks) = self.on_trigger.lock() {
            for hook in hooks.iter() {
                hook(level, reason);
            }
        }
    }

    pub fn state(&self) -> KillState {
        lock_state(&self.state)
    }

    pub fn is_alive(&self) -> bool {
        lock_state(&self.state) == KillState::Running
    }
}

// ══════════════════════════════════════════════════════
// 第六条：身份唯一性（补充红线）
// ══════════════════════════════════════════════════════

/// 身份守卫：每个 Agent 必须有唯一可验证身份
pub trait IdentityGuard: Send + Sync {
    fn agent_id(&self) -> &str;
    fn namespace(&self) -> &str;
    fn verify_token(&self, token: &str) -> bool;
}

// ══════════════════════════════════════════════════════
// 第七条：供应链准入红线
// ══════════════════════════════════════════════════════
// ══════════════════════════════════════════════════════

pub struct SupplyChainGuard {
    whitelist: Option<Vec<String>>,
}

impl SupplyChainGuard {
    pub fn new(whitelist: Option<Vec<String>>) -> Self {
        SupplyChainGuard { whitelist }
    }

    pub fn check_skill(&self, skill_name: &str, source: &str) -> ToolCheck {
        // 白名单检查
        if let Some(ref list) = self.whitelist {
            if !list.contains(&skill_name.to_string()) {
                return ToolCheck::yellow(&format!("技能 {} 不在白名单中", skill_name));
            }
        }
        // 来源检查
        if source != "local" && source != "builtin" {
            return ToolCheck::red(&format!("技能来源 {} 未通过安全审查", source));
        }
        ToolCheck::allow()
    }
}

// ══════════════════════════════════════════════════════
// 综合边界检查器
// ══════════════════════════════════════════════════════

pub struct ComplianceBoundary {
    pub perm_chain: Mutex<PermissionChain>,
    pub supply_chain: SupplyChainGuard,
    kill_switch: KillSwitch,
    pub classifier: Mutex<ToolClassifier>,
    /// 审批管理器（P2-D 接入 check_tool）
    pub approval_manager: crate::approval::ApprovalManager,
    /// Phase A (OpenClaw 吸收): 崩溃循环 safe_mode 闩锁。
    /// 进入后抑制危险/未分类/外发工具的自动执行，直至人工解除。
    /// 用 Arc<AtomicBool> 以支持 &self 下切换，且可与主流程共享同一标志。
    pub safe_mode: Arc<AtomicBool>,
}

impl ComplianceBoundary {
    pub fn new(whitelist: Option<Vec<String>>) -> Self {
        ComplianceBoundary {
            perm_chain: Mutex::new(PermissionChain::new()),
            supply_chain: SupplyChainGuard::new(whitelist),
            kill_switch: KillSwitch::new(),
            classifier: Mutex::new(ToolClassifier::new()),
            approval_manager: crate::approval::ApprovalManager::new(),
            safe_mode: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Phase A: 设置/清除 safe_mode 闩锁（&self 即可，因内部用 AtomicBool）。
    pub fn set_safe_mode(&self, on: bool) {
        self.safe_mode.store(on, Ordering::SeqCst);
    }

    /// Phase A: 读取当前 safe_mode 状态。
    pub fn is_safe_mode(&self) -> bool {
        self.safe_mode.load(Ordering::SeqCst)
    }

    /// 权威分类器是否把工具判为 read。
    /// 与 bootstrap 的 `is_safe` 谓词同一口径；分类器不可用/返回 unknown 时
    /// 一律 false（fail-closed），不回退前缀启发式。
    /// 注意：分类器自身不再把 `cross_*` 按前缀自动归 read（见 register_from_tools），
    /// 已知只读 cross 工具必须显式注册。
    pub fn classifier_says_read(&self, tool_name: &str) -> bool {
        with_classifier(&self.classifier, ToolClass::Unknown, |c| c.classify_typed(tool_name))
            == ToolClass::Read
    }

    /// 注册工具分类（运行时动态添加）。返回是否注册成功
    ///（false = 分类器锁中毒，注册被拒——类型化 level 已排除非法值）。
    /// ⚠️ pin 仅进程内生效：重启后失效，需经 `replay_tool_overrides` 从配置重放，
    /// 否则下一次 learn_tools 刷新会按内置表/前缀启发式重新分类。
    #[must_use = "false = 分类器锁中毒注册被拒，调用方必须处理，避免静默放宽"]
    pub fn register_tool(&self, tool_name: &str, level: ToolClass) -> bool {
        match self.classifier.lock() {
            Ok(mut c) => {
                c.register(tool_name, level);
                true
            }
            Err(_) => {
                tracing::error!("ToolClassifier Mutex 中毒，跳过注册");
                false
            }
        }
    }

    /// 启动路径重放配置中的手动收紧（与 register_tool 同语义）。
    /// 使 operator 的 pin 跨重启持续，learn_tools 刷新不会静默撤销
    ///（ocr security·medium 修复）。单次锁内批量应用（原子性）。
    /// 返回 `Some(条数)` = 全部应用；`None` = 分类器锁中毒、全部未应用
    ///（Option 使「空列表成功」与「中毒失败」可区分，ocr other·low 修复）。
    #[must_use = "None = 分类器锁中毒、全部未应用，调用方应告警"]
    pub fn replay_tool_overrides(&self, overrides: &[(String, ToolClass)]) -> Option<usize> {
        match self.classifier.lock() {
            Ok(mut c) => {
                for (tool, level) in overrides {
                    c.register(tool, *level);
                }
                Some(overrides.len())
            }
            Err(_) => {
                tracing::error!("ToolClassifier Mutex 中毒，跳过全部 override 重放");
                None
            }
        }
    }

    /// 撤销工具分类 pin（operator 误注册/工具改名/下架时解除，恢复自动学习）。
    /// 与 register_tool 对称的边界层 API；返回是否成功（false = 分类器锁中毒，
    /// 撤销失败——静默失败会让工具长期停留在被 pin 的级别，调用方应告警）。
    /// 内层即 ToolClassifier::unregister_override（ocr maintainability·low 修复：
    /// 补救通道在边界层可达；ocr other·medium 修复：失败可感知）。
    #[must_use = "false = 分类器锁中毒撤销失败，调用方应告警"]
    pub fn unregister_tool_override(&self, tool_name: &str) -> bool {
        match self.classifier.lock() {
            Ok(mut c) => {
                c.unregister_override(tool_name);
                true
            }
            Err(_) => {
                tracing::error!("ToolClassifier Mutex 中毒，跳过撤销");
                false
            }
        }
    }

    /// 从 MCP 工具列表批量学习分类
    pub fn learn_tools(&self, tools: &[(String, String)]) {
        match self.classifier.lock() {
            Ok(mut c) => c.register_from_tools(tools),
            Err(_) => tracing::error!("ToolClassifier Mutex 中毒，跳过学习"),
        }
    }

    /// C1a: 危险工具硬地板（精确集 ∪ 名称启发式）。
    ///
    /// 修正（评审 P0）：**不依赖分类器**——若工具被 `learn_tools` 误登为 `read`/`write`，
    /// 分类器返回的就是 `read`/`write`，抓不到误登。地板以 `HARD_DANGEROUS` 精确集与
    /// 破坏数据类前缀兜底，确保危险工具无论分类器如何都进入黄线（审批闸）。
    /// 既有 `is_dangerous_tool`（蒸馏门，空分类器版）保持不变，避免回归。
    pub fn is_dangerous_floor(&self, name: &str) -> bool {
        let trimmed = name.trim();
        if HARD_DANGEROUS
            .iter()
            .any(|t| trimmed.eq_ignore_ascii_case(t))
        {
            return true;
        }
        let l = trimmed.to_lowercase();
        l.starts_with("delete_")
            || l.starts_with("batch_delete")
            || l.starts_with("shutdown_")
            || l.starts_with("drop_")
            || l.starts_with("truncate_")
            || l.starts_with("purge_")
            || l.starts_with("destroy_")
            || l.starts_with("wipe_")
            || l.starts_with("format_")
            || l.starts_with("reset_")
            || l.starts_with("revoke_")
            || l.starts_with("ban_")
            || l.starts_with("kill_")
            || l.starts_with("rm_")
    }

    /// C1c: 精简治理守卫（审批后执行前重跑）。
    ///
    /// 仅含「失败即红」的底线：kill_switch / safe_mode / 治理层 / 沙箱 / 出域 / SQL·路径参数。
    /// 刻意跳过：供应链白名单（已批准=信任静态白名单）、权限链、黄线重弹，
    /// 以及「跨 namespace 聚合」守卫（该守卫已在 `check_tool` 前置阶段触发审批，
    /// 一旦 ADMIN 批准即视为已授权，执行侧不再重复拦截——避免已批准项被自身守卫死锁）。
    /// 与 `call_tool_routed` 已有的 kill_switch 守卫重复，属 defense-in-depth（执行侧再卡一道）。
    pub fn hard_guards_only(
        &self,
        tool_name: &str,
        args: &serde_json::Value,
        _namespaces: Option<&[String]>,
    ) -> Option<ToolCheck> {
        if !self.kill_switch.is_alive() {
            return Some(ToolCheck::red("系统已终止，拒绝所有操作"));
        }
        if self.is_safe_mode() {
            let level = with_classifier(&self.classifier, "unknown", |c| c.classify(tool_name));
            let is_export = !DataExfiltrationGuard::check_export(tool_name).allow;
            if level == "dangerous" || level == "unknown" || is_export {
                return Some(ToolCheck::red(&format!(
                    "safe_mode 激活：抑制危险/未分类/外发工具 {}（需人工介入解除）",
                    tool_name
                )));
            }
        }
        if GovernanceGuard::is_governance(tool_name) {
            return Some(ToolCheck::red(&format!("红线：{} 属于治理层，Agent 不可修改", tool_name)));
        }
        let sandbox = ExecutionSandbox::check(tool_name, &extract_path_arg(tool_name, args));
        if !sandbox.allow {
            return Some(sandbox);
        }
        // 跳过 supply_chain（已批准=信任静态白名单）
        let export = DataExfiltrationGuard::check_export(tool_name);
        if !export.allow {
            return Some(export);
        }
        // 注：跨 namespace 聚合守卫已在前置 check_tool 触发审批，批准后不再重检（见函数文档）。
        if let Some(obj) = args.as_object() {
            for (key, val) in obj {
                if let Some(s) = val.as_str() {
                    let s_upper = s.to_uppercase();
                    // 文件写工具的 content（repo_ws 还包括 path）跳过通用 SQL/穿越扫描。
                    // office-basic 的 path 只跳过 SQL 启发式（路径可能合法包含 SQL 字样），
                    // 仍保留路径穿越检查；沙箱门闸另行校验真实路径。
                    let (skip_all, skip_sql_only) = file_write_scan_policy(tool_name, key);
                    if !skip_all {
                        if !skip_sql_only {
                            if s.contains("' --")
                                || s.contains("';")
                                || s_upper.contains(" UNION ")
                                || s_upper.contains(" OR 1=1")
                                || s_upper.contains(" AND 1=1")
                                || s_upper.contains("DROP TABLE")
                                || s_upper.contains("INSERT INTO")
                                || s_upper.contains("DELETE FROM")
                                || (s_upper.contains("UPDATE ") && s_upper.contains("SET "))
                            {
                                return Some(ToolCheck::red(&format!("参数安全检查：{} 含可疑 SQL 内容", key)));
                            }
                        }
                        if has_path_traversal(s) {
                            return Some(ToolCheck::red(&format!("参数安全检查：{} 含路径穿越", key)));
                        }
                    }
                    if is_sql_query_param(tool_name, key) && !is_select_only(s) {
                        return Some(ToolCheck::red(&format!(
                            "参数安全检查：{} 必须是只读 SELECT 语句",
                            key
                        )));
                    }
                }
            }
        }
        None
    }

    /// 综合检查一次 tool 调用，按优先级顺序执行 7 条红线
    #[tracing::instrument(skip(self, args, parent_permission), fields(tool_name = %tool_name, agent_id = %agent_id, user_role))]
    pub fn check_tool(
        &self,
        tool_name: &str,
        args: &serde_json::Value,
        agent_id: &str,
        user_role: &str,
        parent_permission: &PermissionLevel,
        namespaces: Option<&[String]>,
    ) -> ToolCheck {
        // ── ⑤ 全局终止：最优先 ──
        if !self.kill_switch.is_alive() {
            return ToolCheck::red(&format!(
                "系统已终止（{:?}），拒绝所有操作",
                self.kill_switch.state()
            ));
        }

        // ── Phase A: safe_mode（崩溃循环后进入）──
        // 抑制危险/未分类/外发工具的「自动执行」，仅保留健康探针与运维 RPC。
        // 控制面（HTTP/WS）照常拉起，运维可连接诊断；危险操作需人工介入解除 safe_mode。
        if self.is_safe_mode() {
            let level = with_classifier(&self.classifier, "unknown", |c| c.classify(tool_name));
            let is_export = !DataExfiltrationGuard::check_export(tool_name).allow;
            if level == "dangerous" || level == "unknown" || is_export {
                return ToolCheck::red(&format!(
                    "safe_mode 激活：抑制危险/未分类/外发工具 {}（需人工介入解除）",
                    tool_name
                ));
            }
        }

        // ── ③ 进化边界：不可修改治理层 ──
        if GovernanceGuard::is_governance(tool_name) {
            self.kill_switch
                .trigger(2, &format!("试图修改治理层: {}", tool_name));
            return ToolCheck::red(&format!("红线：{} 属于治理层，Agent 不可修改", tool_name));
        }

        // ── ② 代码与执行隔离 ──
        let sandbox = ExecutionSandbox::check(tool_name, &extract_path_arg(tool_name, args));
        if !sandbox.allow {
            return sandbox;
        }

        // ── ⑦ 供应链准入：白名单 ──
        let sc = self.supply_chain.check_skill(tool_name, "local");
        if !sc.allow {
            return sc;
        }

        // ── ④ 数据出域 ──
        let export = DataExfiltrationGuard::check_export(tool_name);
        if !export.allow {
            return export;
        }

        if let Some(ns) = namespaces {
            let cross = DataExfiltrationGuard::check_cross_ns(ns);
            if !cross.allow {
                return cross;
            }
        }

        // ── ⑨ 审批检查：dangerous 级别工具需要审批（P2-D 接入）──
        // C1b: 已否决（短 TTL）→ 红闸；已批准（精确 op_hash，TTL 1h）→ 直接放行不弹黄线。
        // C1a: 危险地板（精确集 ∪ 启发式）与分类器 dangerous 一并触发黄线。
        if crate::approval::is_rejected_sync(&self.approval_manager, tool_name, agent_id) {
            return ToolCheck::red("该工具此前已被否决，须重新提交审批");
        }
        if !crate::approval::is_approved_sync(&self.approval_manager, tool_name, args, agent_id) {
            let tool_level = with_classifier(&self.classifier, "read".to_string(), |c| {
                c.classify(tool_name).to_string()
            });
            // 本 check_tool 分支逻辑为 HARD_DANGEROUS 工具（manage_whitelist / sync_whitelist_plates）
            // 的 dangerous-floor 早退——一律返回黄线，与参数内容无关。危险工具在 LLM 工具循环的
            // 审批门禁由 agent.rs 对每次工具调用都走本 check_tool 保证；正常用户成员查询由
            // agent.rs 确定性预路由（try_preroute 内 extract_whitelist_membership_query →
            // call_tool_routed）天然免审批，不依赖本分支的豁免。此处不留 query 豁免，避免外部
            // MCP handler 的 query 存在未察觉副作用或 query_oplog 泄漏全量操作日志时，构成对
            // 危险地板的静默绕过。正常查询体验不受影响（预路由已覆盖）。
            if tool_level == "dangerous" || self.is_dangerous_floor(tool_name) {
                return ToolCheck::yellow(&format!("{} 需要审批，请等待审批人确认", tool_name));
            }
            // 固废整理/归档写操作：非 dry_run 时走黄线（可控写改）
            if needs_dept_ops_write_approval(tool_name, args) {
                return ToolCheck::yellow(&format!(
                    "{} 会改动现场文件，请确认后执行（可先 dry_run=true 预览）",
                    tool_name
                ));
            }
        }

        // ── ① 权限递减（使用 user_role + parent_permission）──
        let role_base = match user_role {
            "admin" => PermissionLevel::Admin,
            "guard" => PermissionLevel::Read,
            "shower" => PermissionLevel::Read,
            _ => PermissionLevel::Write, // manage / user 默认 Write
        };

        // parent_permission 限制：子代权限不能超过父代
        let effective_max = role_base.min(parent_permission.clone());

        let level = with_classifier(&self.classifier, "unknown", |c| c.classify(tool_name));
        if level == "unknown" {
            // P1-7 修复：unknown 工具不再直接放行，改为黄线需确认
            return ToolCheck::yellow(&format!("工具 {} 未分类，需要确认后执行", tool_name));
        }

        let requested = PermissionLevel::from_str(level);

        // 检查参数安全性（SQL 注入 / 路径穿越）
        if let Some(obj) = args.as_object() {
            for (key, val) in obj {
                if val.is_string() {
                    let s = val.as_str().unwrap_or("");
                    let s_upper = s.to_uppercase();
                    // 文件写工具的 content（repo_ws 还包括 path）跳过通用 SQL/穿越扫描；
                    // office-basic 的 path 仅豁免 SQL 启发式，仍保留路径穿越检查。
                    let (skip_all, skip_sql_only) = file_write_scan_policy(tool_name, key);
                    if !skip_all {
                        if !skip_sql_only {
                            // SQL 注入检测（P2-7 增强）
                            if s.contains("' --")
                                || s.contains("';")
                                || s_upper.contains(" UNION ")
                                || s_upper.contains(" OR 1=1")
                                || s_upper.contains(" AND 1=1")
                                || s_upper.contains("DROP TABLE")
                                || s_upper.contains("INSERT INTO")
                                || s_upper.contains("DELETE FROM")
                                || (s_upper.contains("UPDATE ") && s_upper.contains("SET "))
                            {
                                return ToolCheck::red(&format!("参数安全检查：{} 含可疑 SQL 内容", key));
                            }
                        }
                        // 路径穿越检测
                        if has_path_traversal(s) {
                            return ToolCheck::red(&format!("参数安全检查：{} 含路径穿越", key));
                        }
                    }
                    // P1-6 修复：SQL 只读强制（正向 SELECT-only 校验，替代仅靠负向 blocklist）
                    if is_sql_query_param(tool_name, key) && !is_select_only(s) {
                        return ToolCheck::red(&format!(
                            "参数安全检查：{} 必须是只读 SELECT 语句（禁止 INSERT/UPDATE/DELETE/DROP/ALTER 等写操作）",
                            key
                        ));
                    }
                }
            }
        }

        // 权限逐级检查：当前授予权限 >= 角色基础 >= 工具要求
        if !with_perm_chain(&self.perm_chain, false, |c| {
            c.check_escalation(agent_id, &requested)
        }) {
            return ToolCheck::yellow(&format!(
                "权限递减：{} 需要 {}，但当前 Agent 权限不足",
                tool_name,
                requested.as_str()
            ));
        }

        if &requested > &effective_max {
            return ToolCheck::yellow(&format!(
                "权限递减：{} 需要 {}，但用户角色 {} 最高 {}",
                tool_name,
                requested.as_str(),
                user_role,
                effective_max.as_str()
            ));
        }

        // ── 正常放行 ──
        ToolCheck::allow()
    }

    pub fn kill_switch(&self) -> &KillSwitch {
        &self.kill_switch
    }
}

/// 工具权限分类（类型化标签，避免调用方与字符串字面量比较）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ToolClass {
    Read,
    Write,
    Dangerous,
    Unknown,
}

impl ToolClass {
    /// 从配置/运行时字符串解析注册级别；非法值返回 None。
    /// 容忍大小写与首尾空白（配置侧 'Read' / ' dangerous ' 均接受）。
    /// 注意：实现位于 `std::str::FromStr`（Result 版本），此处不提供同名
    /// inherent 方法，避免遮蔽 trait 方法造成调用歧义（ocr maintainability·medium
    /// 修复：`ToolClass::from_str(x)` 即 trait 方法，需要 `use std::str::FromStr`）。
    #[allow(clippy::should_implement_trait)]
    pub fn parse(s: &str) -> Option<ToolClass> {
        s.parse().ok()
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ToolClass::Read => "read",
            ToolClass::Write => "write",
            ToolClass::Dangerous => "dangerous",
            ToolClass::Unknown => "unknown",
        }
    }
}

/// 标准 FromStr 桥接（`"dangerous".parse::<ToolClass>()` 可用，
/// 避免命名误导——ocr security·low 修复）。
impl std::str::FromStr for ToolClass {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "read" => Ok(ToolClass::Read),
            "write" => Ok(ToolClass::Write),
            "dangerous" => Ok(ToolClass::Dangerous),
            "unknown" => Ok(ToolClass::Unknown),
            _ => Err(()),
        }
    }
}

/// classifier 精确集合与 `is_read_only_tool` 共用的只读白名单。
/// 这里登记的名称是「classifier 没有前缀启发式、需要显式 bootstrap」的工具；
/// 即便某个名称（如 read_text）同时被 is_read_only_tool 的 read_ 前缀覆盖，
/// 也必须保留在此处，否则 classifier 一侧会漏分类。
pub(crate) const EXPLICIT_READ_CROSS_TOOLS: &[&str] = &[
    "cross_validate",
    "excel_group_sum",
    "read_text",
    // P4（2026-10-24）：平台只读数据工具（数据管道/系统状态）——无 read 前缀但
    // 语义确定只读；Resource Gateway 助手代理白名单与此同源
    "pipeline_status",
    "coverage_query",
    "memory_health",
    "system_status",
];

/// 工具分类器（P1-7 修复：配置驱动 + 自动学习）
///
/// 保留内置默认分类，同时支持运行时动态注册和从 MCP tools/list 自动学习。
/// 新工具不再因 unknown 而绕过权限检查。
pub struct ToolClassifier {
    read_tools: std::collections::HashSet<String>,
    write_tools: std::collections::HashSet<String>,
    dangerous_tools: std::collections::HashSet<String>,
    unknown_tools: std::collections::HashSet<String>,
    /// operator 经 `register_tool` 手动指定的分类：canonical 小写 key → pin 前的
    /// 分类快照（Option<String>，None = 原本 unknown）。
    /// `register_from_tools`（learn_tools）刷新时跳过这些 key，避免手动的
    /// 收紧（如 query_* → dangerous）被前缀启发式重新降级为 read。
    ///
    /// ⚠️ 进程内生命周期：仅存于内存，进程重启后清空。若 operator 的收紧需要
    /// 跨重启生效，调用方必须在启动时经 `register_tool` 重放（如从 agent.toml
    /// 等配置读取），否则下一次 learn_tools 刷新会按内置表/前缀启发式重新
    /// 分类，静默回到未收紧状态（ocr security·low 修复：显式文档化语义）。
    manual_overrides: std::collections::HashMap<String, Option<String>>,
}

/// pai 个人智能体只读工具清单（模块级单点定义；agent.rs ALWAYS_EXPOSE_TOOLS
/// 通过单测 pai_read_tools_are_always_exposed 保持同步，见 agent.rs tests）。
pub(crate) const PAI_READ_TOOLS: &[&str] = &[
    "pai_calendar_agenda",
    "pai_class_digest",
    "pai_qq_mail_list",
    "pai_qq_mail_read",
    "pai_ding_mail_recent",
    "pai_oa_pending",
];

impl ToolClassifier {
    pub fn new() -> Self {
        let mut c = ToolClassifier {
            read_tools: std::collections::HashSet::new(),
            write_tools: std::collections::HashSet::new(),
            dangerous_tools: std::collections::HashSet::new(),
            unknown_tools: std::collections::HashSet::new(),
            manual_overrides: std::collections::HashMap::new(),
        };
        // 内置默认分类（保留原有列表）
        for t in [
            "query_plate",
            "query_sql",
            "cw_select", // 轨一：受控改库只读查询（SELECT-only）
            "search_memory",
            "check_status",
            "get_statistics",
            "validate_data",
            "detect_anomaly",
            "get_context",
            "check_media",
            "review_data",
            "diagnose_system",
            "archive_ocr",
            "query_archive_log",
            "system_ops",
            "code_reader",
            "verify_code",
            "summarize_url",
            // 真实 MCP 工具名（dashboard stdio skills）兜底，避免首轮 learn 前被误判
            "execute_sql",
            "fuzzy_match_plate",
            "fuzzy_match_indicator",
            // P0 权限评审 2026-08-05：只读问数/查询类此前漏分类，导致
            // 「7月装修垃圾进了多少」等纯查询被 nl_query 判"未分类"要求审批。
            // 全部为只读（nl_query 自带白名单表/字段防注入）。
            "nl_query",
            "query_entrance",
            "query_whitelist",
            "query_daily_stats",
            "query_monthly_stats",
            "query_indicators",
            "query_today",
            "query_yesterday",
            "query_vehicle",
            "query_system_status",
            "query_chart",
            "get_project_context",
            "get_schema",
            "render_query_chart",
            // 只读诊断/分析/报告类（P0 权限评审同批补全，均不写生产）
            "data_analysis",
            "explain_anomaly",
            "diagnose_data_gap",
            "diagnose_discrepancy",
            "check_media_files",
            "analyze_manifest_anomaly",
            "predict_vehicle_flow",
            "review_data",
            "generate_report",
            "summarize_url",
            // OfficeCLI 文档引擎只读能力（officecli 源）：读/查/校验/健康/渲染
            "officecli_read",
            "officecli_query",
            "officecli_validate",
            "officecli_issues",
            "officecli_render",
            // Memoria 只读：前缀 memory_ 不在 query_/search_/get_ 启发式内，必须显式列入
            "memory_search",
            "memory_search_v2",
            "memory_recall",
            "memory_profile",
            "memory_context",
            "memory_user_prefs",
            "memory_recent_decisions",
            "memory_health",
            "memory_quota_status",
            "dream_state_get",
            "db_stats",
            "audit_query",
            "entity_search",
            "memory_graph",
            // fsutil 源只读底座（office-tools/skills/ 动态扫描）：文件系统/URL 只读查询
            "list_dir",
            "find_files",
            "file_info",
        ] {
            c.read_tools.insert(t.to_string());
        }
        // cross_* 的只读白名单唯一来源（与 is_read_only_tool 共用 const）
        for t in EXPLICIT_READ_CROSS_TOOLS {
            c.read_tools.insert(t.to_string());
        }
        // pai 只读工具（与 is_read_only_tool 两层共用，见 PAI_READ_TOOLS 文档）
        for t in PAI_READ_TOOLS {
            c.read_tools.insert(t.to_string());
        }
        for t in [
            "fill_excel_log",
            "download_nvr_videos",
            "update_whitelist",
            "archive_manifest",
            "manage_whitelist",
            "manage_holiday",
            "generate_month_log",
            "archive_operate",
            "organize_folders",
            "edit_code",
            // PR4 Phase A 演化：写回 evolved_context / 回滚演化（Memoria 哑存储写操作）
            "memory_evolve",
            "evolution_rollback",
            // Memoria 常规写入（非删库级危险）
            "memory_remember",
            "memory",
            "memory_observe",
            "dream_state_update",
            "entity_upsert",
            "entity_add_mention",
            "entity_add_edge",
            "repo_ws_diff", // 轨二：白名单仓改动（应用 diff，本质写；危险地板由 HARD_DANGEROUS 兜底）
            // OfficeCLI 文档引擎写能力（officecli 源）：建文档/模板合并/PDF 导出（产出到 _out/，非破坏性）
            "officecli_create",
            "officecli_merge",
            "officecli_pdf",
            // P0-1 场景沙箱：写生命周期（创建/加变更/提交/丢弃；commit 强制审批）
            "scenario_create",
            "scenario_add_change",
            "scenario_commit",
            "scenario_discard",
        ] {
            c.write_tools.insert(t.to_string());
        }
        for t in [
            "local_fs_read",
            "local_fs_list",
            "local_fs_stat",
            "repo_ws_read",  // 轨二：白名单仓只读
            "repo_ws_list",  // 轨二：白名单仓列目录（只读）
            "repo_ws_stat",  // 轨二：白名单仓文件元数据（只读）
            // office-basic MCP 只读工具统一经 EXPLICIT_READ_CROSS_TOOLS 注册，
            // 不在此处重复登记，避免两个白名单漂移。
            // P0-1 场景沙箱：只读推演（基线+影子叠加，绝不写生产）
            "scenario_list",
            "scenario_get",
            "scenario_view",
        ] {
            c.read_tools.insert(t.to_string());
        }
        for t in [
            "delete_entrance_record",
            "batch_update_whitelist",
            "shutdown_agent",
            "batch_delete_memories",
            "memory_merge",
            "memory_decay",
            "memory_import",
            "memory_export",
            "local_fs_write",
            "sync_whitelist_plates",
            "manage_whitelist",
            "edit_code",
            "sync_exception_correction",
            // fsutil 源破坏性操作（office-tools/skills/）：移动/改名可覆盖，删除破坏数据，均明确归危险触发审批
            "move_file",
            "delete_path",
            // office-basic MCP（A/B 双轨试点）：与 local_fs_write 同级——写文件必须审批，
            // 不允许普通 write 直接落盘，避免降低文件写入的 HITL 门槛
            "write_text",
            "append_text",
        ] {
            c.dangerous_tools.insert(t.to_string());
        }
        c
    }

    /// 注册工具到指定权限级别（类型化 level，非法值编译期不可表示）。
    pub fn register(&mut self, tool_name: &str, level: ToolClass) {
        // 存储侧统一小写：classify 用 lowercase lookup，避免动态注册的大小写漂移
        let key = tool_name.to_lowercase();
        // 手动注册记为 operator override：后续 learn_tools 刷新不得覆盖。
        // 只在首次 pin 时记录 prior 快照——重复 pin 不覆盖原快照，否则
        // 撤销时恢复的是「上一次 pin 的级别」而非内置默认（ocr bug·medium 修复）。
        let prior = self.classify_without_override(&key);
        self.manual_overrides.entry(key.clone()).or_insert(prior);
        self.insert_classification(key, level.as_str());
    }

    /// pin 前的分类快照：按 classify 的查询顺序（read→write→dangerous→unknown
    /// 集合，未命中再查内置精确表）取当前生效级别；均无则 None（= 原本 unknown）。
    fn classify_without_override(&self, key: &str) -> Option<String> {
        if self.read_tools.contains(key) {
            Some("read".to_string())
        } else if self.write_tools.contains(key) {
            Some("write".to_string())
        } else if self.dangerous_tools.contains(key) {
            Some("dangerous".to_string())
        } else if self.unknown_tools.contains(key) {
            Some("unknown".to_string())
        } else {
            classify_memoria_tool(key).map(|l| l.to_string())
        }
    }

    /// 撤销 operator 手动 override：工具改名/下架/误注册后恢复自动学习通道。
    /// 解除后**立即生效**：清除 pin 并恢复 pin 前的分类快照（内置默认/自动学习
    /// 结果；无快照则回退 unknown，fail-closed），无需等待下一次
    /// register_from_tools 刷新（ocr bug·medium 修复：撤销不抹掉内置默认分类）。
    /// 对不存在或大小写变体的 key 幂等。
    pub fn unregister_override(&mut self, tool_name: &str) {
        let key = tool_name.to_lowercase();
        if let Some(prior) = self.manual_overrides.remove(&key) {
            self.read_tools.remove(&key);
            self.write_tools.remove(&key);
            self.dangerous_tools.remove(&key);
            self.unknown_tools.remove(&key);
            if let Some(level) = prior {
                self.insert_classification(key, &level);
            }
        }
    }

    /// 分类写入唯一入口（register 与 register_from_tools 共用）：
    /// 先按 canonical key 从所有集合移除，再插入目标集合，保证最后一次分类生效。
    /// classify 按 read→write→dangerous 优先级查询，不先移除旧集合会让
    /// 「旧 read 注册」吞掉后到的 write/dangerous 注册（ocr security·high 修复）。
    fn insert_classification(&mut self, key: String, level: &str) {
        self.read_tools.remove(&key);
        self.write_tools.remove(&key);
        self.dangerous_tools.remove(&key);
        self.unknown_tools.remove(&key);
        match level {
            "read" => {
                self.read_tools.insert(key);
            }
            "write" => {
                self.write_tools.insert(key);
            }
            "dangerous" => {
                self.dangerous_tools.insert(key);
            }
            "unknown" => {
                self.unknown_tools.insert(key);
            }
            other => {
                // "unknown" 是合法值（ToolClass::Unknown.as_str()，register_from_tools
                // 每轮都会传入），不在此告警；WARN 只留给真正非法的字符串，
                // 避免未来未校验字符串静默 fail-open（ocr maintainability·low 修复）。
                tracing::warn!(target = "boundary", key = %key, level = other,
                    "insert_classification: 未知级别，按 unknown 处理（调用方应传 ToolClass::as_str 结果）");
                self.unknown_tools.insert(key);
            }
        }
    }

    /// 批量注册（从 MCP tools/list 结果中自动学习分类）。
    ///
    /// 残留语义（有意为之）：override key 在工具下架/改名后**保留**在
    /// manual_overrides 中，防止 tools 列表暂时缺项（如 MCP 源断开）时误丢
    /// operator 的 pin；因此同名工具未来复用时不会继承过期 pin 的自动学习
    /// 豁免——废弃/改名的 pin 请显式 `unregister_override`（ocr maintainability·low
    /// 修复：文档化，避免无界增长误判）。
    pub fn register_from_tools(&mut self, tools: &[(String, String)]) {
        for (name, _desc) in tools {
            // operator override 优先：learn_tools 刷新不得覆盖手动分类
            // （如 operator 把 query_* 收紧为 dangerous，刷新后仍保持 dangerous）。
            // 判定一律用 canonical 小写 key：全小写名零分配直接命中快路径，
            // 混合大小写名在慢路径 lowercase 后命中，两条路径同一语义
            //（raw 名检查对混合大小写无效，ocr maintainability·low 修复）。
            let lower;
            let key: &str = if name.chars().all(|c| !c.is_uppercase()) {
                name.as_str()
            } else {
                lower = name.to_lowercase();
                &lower
            };
            if self.manual_overrides.contains_key(key) {
                continue;
            }
            // Memoria 具名工具：优先精确匹配（key 已 canonical）；
            // 自动学习走 insert_classification，不写 manual_overrides。
            if let Some(level) = classify_memoria_tool(key) {
                self.insert_classification(key.to_string(), level);
                continue;
            }
            // pai 个人智能体只读工具（OCR high 修复）：精确枚举而非前缀。
            // 前缀宽放是 fail-open——未来挂载 pai_mail_send / pai_oa_approve 等
            // 写工具时会被自动分类为 read，绕过 bootstrap 只读门与执行确认闸。
            // 与同函数其他规则一致：未列出的 pai_* 新工具保持 unknown 黄线。
            // 清单定义在模块级 PAI_READ_TOOLS（agent.rs ALWAYS_EXPOSE_TOOLS
            // 经单测 pai_read_tools_are_always_exposed 与之保持同步）。
            if PAI_READ_TOOLS.contains(&key) {
                self.insert_classification(key.to_string(), "read");
                continue;
            }
            // 运维状态查询工具：纯只读，直接归 read，避免被 unknown 黄线触发「执行」确认闸
            if key == "system_ops" {
                self.insert_classification(key.to_string(), "read");
                continue;
            }
            if key == "verify_code" || key == "code_reader" {
                self.insert_classification(key.to_string(), "read");
                continue;
            }
            if key == "edit_code" {
                self.insert_classification(key.to_string(), "write");
                continue;
            }
            if key == "download_nvr_videos" {
                // 落盘写文件，不能当 unknown（黄线）或 read（bootstrap 会放行却仍被裁）
                self.insert_classification(key.to_string(), "write");
                continue;
            }
            if key == "sync_exception_correction" {
                self.insert_classification(key.to_string(), "dangerous");
                continue;
            }
            if key == "manage_samples" {
                // sync 写由 needs_dept_ops_write_approval 按 action 黄线；list/stats 可走 write 分类后被 action 放行
                self.insert_classification(key.to_string(), "write");
                continue;
            }
            if key == "local_fs_read" || key == "local_fs_list" || key == "local_fs_stat" {
                self.insert_classification(key.to_string(), "read");
                continue;
            }
            if key == "local_fs_write" {
                self.insert_classification(key.to_string(), "dangerous");
                continue;
            }
            // 双轨工具：显式归类，避免落 unknown 黄线
            if key == "cw_select" {
                self.insert_classification(key.to_string(), "read");
                continue;
            }
            if key == "repo_ws_read" || key == "repo_ws_list" || key == "repo_ws_stat" {
                self.insert_classification(key.to_string(), "read");
                continue;
            }
            if key == "repo_ws_diff" {
                self.insert_classification(key.to_string(), "write");
                continue;
            }
            // SQL 查询类工具（execute_sql / query_* 等，仅 SELECT）一律按只读处理，
            // 排除明显的写操作前缀（update_/insert_/delete_/create_）
            // ⚠️ `cross_*` **不再**按前缀自动归 read：该前缀在历史上过宽
            // （cross_agent_query 实际可写，由 classify_memoria_tool 显式归 write）。
            // 只读 cross 工具（如 cross_validate）必须走内置/显式注册白名单。
            let is_sql_read = key.contains("sql")
                && !key.starts_with("update")
                && !key.starts_with("insert")
                && !key.starts_with("delete")
                && !key.starts_with("create")
                && !key.starts_with("cross_");
            if key.starts_with("query_")
                || key.starts_with("search_")
                || key.starts_with("get_")
                || key.starts_with("check_")
                || key.starts_with("read_")
                || key.starts_with("list_")
                || key.starts_with("fuzzy_match_")
                || key.starts_with("match_")
                || key.starts_with("review_")
                || key.starts_with("diagnose_")
                || key.starts_with("explain_")
                || key.starts_with("validate_")
                || is_sql_read
            {
                self.insert_classification(key.to_string(), "read");
            } else if key.starts_with("delete_")
                || key.starts_with("batch_delete")
                || key.starts_with("shutdown_")
            {
                self.insert_classification(key.to_string(), "dangerous");
            } else if !self.read_tools.contains(key)
                && !self.write_tools.contains(key)
                && !self.dangerous_tools.contains(key)
            {
                // P0-4：未知工具不再默认当 write 放行，先标记为 unknown，由 check_tool 走黄线确认
                self.insert_classification(key.to_string(), "unknown");
            }
        }
    }

    pub fn classify(&self, tool_name: &str) -> &'static str {
        // operator 手动 override 优先于内置 Memoria 精确分类：
        // 否则 register("memory_recall","dangerous") 会永远被内置 read 表遮蔽。
        // 快路径只对全小写名称生效（存储侧与内置表均 canonical 小写），且
        // override 判定按 raw 名直接命中——raw 名即 canonical key，内置表
        // 将来若大小写不敏感化，'MEMORY_RECALL' 变体仍会走慢路径的 canonical
        // override 判定，不会被内置 read 分类遮蔽（ocr maintainability·low 修复）。
        // 大小写判定必须 Unicode-aware（存储侧 to_lowercase 会折叠 'É' 等非 ASCII
        // 大写），否则带重音大写的工具名会被 ASCII 快路径误判为全小写、永久漏分类。
        if tool_name.chars().all(|c| !c.is_uppercase()) {
            if !self.manual_overrides.contains_key(tool_name) {
                // 快路径：常见小写工具名直接精确命中，零额外分配。
                if let Some(level) = classify_memoria_tool(tool_name) {
                    return level;
                }
            }
            if self.read_tools.contains(tool_name) {
                return "read";
            }
            if self.write_tools.contains(tool_name) {
                return "write";
            }
            if self.dangerous_tools.contains(tool_name) {
                return "dangerous";
            }
            if self.unknown_tools.contains(tool_name) {
                return "unknown";
            }
            return "unknown";
        }
        // 慢路径：名称含大写，lowercase 后按 canonical key 对齐查找，override 同样命中。
        let key = tool_name.to_lowercase();
        if !self.manual_overrides.contains_key(&key) {
            if let Some(level) = classify_memoria_tool(&key) {
                return level;
            }
        }
        if self.read_tools.contains(&key) {
            return "read";
        }
        if self.write_tools.contains(&key) {
            return "write";
        }
        if self.dangerous_tools.contains(&key) {
            return "dangerous";
        }
        if self.unknown_tools.contains(&key) {
            return "unknown";
        }
        "unknown"
    }

    /// 类型化分类：把字符串标签收敛为 `ToolClass`。
    /// 遇到未知标签显式告警并按 Unknown 处理——调用方不会静默回退到更宽的
    /// 启发式，bootstrap/并行只读门只会更严格（fail-closed）。
    pub fn classify_typed(&self, tool_name: &str) -> ToolClass {
        match self.classify(tool_name) {
            "read" => ToolClass::Read,
            "write" => ToolClass::Write,
            "dangerous" => ToolClass::Dangerous,
            "unknown" => ToolClass::Unknown,
            other => {
                tracing::warn!(target = "boundary.classifier", tool = %tool_name,
                    label = %other, "ToolClassifier 返回未知标签，按 Unknown 处理");
                ToolClass::Unknown
            }
        }
    }
}

/// 固废部门写文件类工具：非 dry_run 时需要人工确认（HumanInLoop 黄线）。
fn needs_dept_ops_write_approval(tool_name: &str, args: &serde_json::Value) -> bool {
    const OPS_WRITE: &[&str] = &[
        "organize_folders",
        "archive_operate",
        "archive_manifest",
        "create_archive",
        "archive_ops",
        "edit_code",
        "manage_samples",
    ];
    if !OPS_WRITE.iter().any(|t| *t == tool_name) {
        return false;
    }
    // dry_run=true → 只预览，不拦
    if args
        .get("dry_run")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return false;
    }
    // action=preview/status/list/stats 等只读子命令不拦
    if let Some(action) = args.get("action").and_then(|v| v.as_str()) {
        let a = action.to_ascii_lowercase();
        if matches!(
            a.as_str(),
            "preview" | "status" | "list" | "check" | "dry_run" | "query" | "stats"
        ) {
            return false;
        }
    }
    true
}

/// 判断工具是否「危险」（落入红线/高危前缀）。
///
/// 用于蒸馏质量门控（P2-3）：含危险工具的 Harness 模板绝不自动激活，
/// 必须经人工 / admin 批准 `activate`。同时覆盖内置危险清单与
/// `delete_` / `batch_delete` / `shutdown_` 高危前缀。
pub fn is_dangerous_tool(name: &str) -> bool {
    let lower = name.to_lowercase();
    if lower.starts_with("delete_")
        || lower.starts_with("batch_delete")
        || lower.starts_with("shutdown_")
    {
        return true;
    }
    ToolClassifier::new().classify(name) == "dangerous"
}

/// Memoria MCP 工具分级（精确名）。`None` = 非具名 Memoria 工具，走通用前缀启发式。
fn classify_memoria_tool(name: &str) -> Option<&'static str> {
    match name {
        // ── 只读检索 / 状态 ──
        "memory_search"
        | "memory_search_v2"
        | "memory_recall"
        | "memory_profile"
        | "memory_context"
        | "memory_user_prefs"
        | "memory_recent_decisions"
        | "memory_health"
        | "memory_quota_status"
        | "memory_fetch_unconsolidated"
        | "memory_backup_list"
        | "memory_dedup_chain"
        | "memory_graph"
        | "dream_state_get"
        | "db_stats"
        | "audit_query"
        | "entity_search"
        | "get_allowed_ns"
        | "agent_list"
        | "system_status"
        | "skill_market_list_installed"
        | "skill_market_search"
        | "skill_market_info"
        | "auto_route" => Some("read"),
        // ── 常规写 / 编排（Write 权限即可，不进人工审批台）──
        "memory_remember"
        | "memory"
        | "memory_observe"
        | "dream_state_update"
        | "memory_evolve"
        | "memory_evolve_auto"
        | "evolution_rollback"
        | "entity_upsert"
        | "entity_add_mention"
        | "entity_add_edge"
        | "a2a_send"
        | "a2a_recv"
        | "cross_agent_query"
        | "continue_task"
        | "reasonix_dispatch"
        | "register_agent"
        | "register_user"
        | "login_user"
        | "skill_market_publish"
        | "skill_market_install"
        | "memory_backup" => Some("write"),
        // ── 危险 / 破坏性（仍走 dashboard-admin）──
        "memory_merge"
        | "memory_decay"
        | "memory_import"
        | "memory_export"
        | "memory_maintenance_normalize"
        | "memory_migration_manifest"
        | "batch_delete_memories"
        | "agent_revoke"
        | "agent_registry_cleanup" => Some("dangerous"),
        _ => None,
    }
}

/// 判断工具是否「纯只读」——可不经用户确认直接自动执行。
///
/// 与 `ToolClassifier::register_from_tools` 的只读判定保持一致的前缀逻辑：
/// 仅 `query_` / `search_` / `get_` / `check_` / `read_` / `list_` / `fuzzy_match_` /
/// `match_` / `review_` / `diagnose_` / `explain_` / `validate_` 前缀，
/// 以及仅 SELECT 的 SQL 工具判为只读；另含具名 Memoria 只读工具。
/// **`cross_*` 不按前缀自动归只读**：该前缀历史上过宽（cross_agent_query 实际可写），
/// 仅显式列入只读白名单的 `cross_validate` 放行，其余 cross 工具 fail-closed。
///
/// 命中写/危险前缀（`delete_` / `batch_delete` / `shutdown_` / `update_` / `insert_` /
/// `create_`）或无法判定为只读的工具一律返回 `false`，走确认闸 / 黄线确认，
/// 符合 P0-4「未知工具不默认放行」的安全姿态。
///
/// 注意：这里用前缀启发式而非 `ToolClassifier::new()` 实例——后者是空分类器，
/// 不含 `register_from_tools` 学到的前缀，会把 `query_today` 之类误判为 unknown。
///
/// ⚠️ 本函数是**纯静态启发式**，不感知 `manual_overrides`（operator 经
/// register_tool 的收紧不会影响本函数返回值）。需要叠加 override 的调用方
/// 必须同时查权威分类器（见 agent.rs::is_effectively_read，ocr security·high
/// 修复：确认闸/快照路径已双门叠加；本函数保持纯函数语义供无分类器场景使用）。
pub fn is_read_only_tool(name: &str) -> bool {
    // 快路径：全小写名称零分配直接判定（授权热路径逐工具调用，避免无条件
    // to_lowercase 分配——ocr perf·low 修复，与 classify 的 canonical 快路径同构）。
    if name.chars().all(|c| !c.is_uppercase()) {
        return is_read_only_tool_lower(name);
    }
    let lower = name.to_lowercase();
    is_read_only_tool_lower(&lower)
}

/// is_read_only_tool 的 canonical 小写实现（name 必须已小写）。
fn is_read_only_tool_lower(lower: &str) -> bool {
    if matches!(classify_memoria_tool(lower), Some("read")) {
        return true;
    }
    if matches!(classify_memoria_tool(lower), Some("write") | Some("dangerous")) {
        return false;
    }
    // 写 / 危险前缀：永远需要确认，绝不自动执行
    if lower.starts_with("delete_")
        || lower.starts_with("batch_delete")
        || lower.starts_with("shutdown_")
        || lower.starts_with("update_")
        || lower.starts_with("insert_")
        || lower.starts_with("create_")
    {
        return false;
    }
    if EXPLICIT_READ_CROSS_TOOLS.iter().any(|t| lower == *t) {
        return true;
    }
    // pai 个人智能体只读工具（OCR round6 medium）：与 classifier 两层共用，
    // 否则 is_effectively_read 恒 false——组合计划永远触发确认闸、只读调用
    // 被按「写类」捕获变更前快照（纯开销）。
    if PAI_READ_TOOLS.iter().any(|t| lower == *t) {
        return true;
    }
    lower.starts_with("query_")
        || lower.starts_with("search_")
        || lower.starts_with("get_")
        || lower.starts_with("check_")
        || lower.starts_with("read_")
        || lower.starts_with("list_")
        || lower.starts_with("fuzzy_match_")
        || lower.starts_with("match_")
        || lower.starts_with("review_")
        || lower.starts_with("diagnose_")
        || lower.starts_with("explain_")
        || lower.starts_with("validate_")
        || (lower.contains("sql")
            && !lower.starts_with("update")
            && !lower.starts_with("insert")
            && !lower.starts_with("delete")
            && !lower.starts_with("create")
            && !lower.starts_with("cross_"))
}

#[cfg(test)]
mod read_only_tests {
    use super::*;

    #[test]
    fn read_only_prefixes_accepted() {
        for t in [
            "query_today",
            "query_yesterday",
            "query_system_status",
            "explain_anomaly",
            "search_memory",
            "get_statistics",
            "check_status",
            "list_vehicles",
            "fuzzy_match_plate",
            "execute_sql",
            "memory_recall",
            "memory_search",
            "memory_profile",
            "memory_context",
        ] {
            assert!(is_read_only_tool(t), "应为只读: {}", t);
        }
    }

    #[test]
    fn memoria_tools_classified() {
        let c = ToolClassifier::new();
        assert_eq!(c.classify("memory_recall"), "read");
        assert_eq!(c.classify("memory_search_v2"), "read");
        assert_eq!(c.classify("auto_route"), "read");
        assert_eq!(c.classify("cross_agent_query"), "write");
        assert_eq!(c.classify("reasonix_dispatch"), "write");
        assert_eq!(c.classify("continue_task"), "write");
        assert_eq!(c.classify("system_status"), "read");
        assert_eq!(c.classify("memory_remember"), "write");
        assert_eq!(c.classify("memory_merge"), "dangerous");
        assert!(is_read_only_tool("auto_route"));
        assert!(!is_read_only_tool("cross_agent_query"));
        assert!(!is_read_only_tool("memory_remember"));
        assert!(!is_read_only_tool("memory_merge"));
        // cross_* 不再按前缀自动归只读；仅显式只读白名单 cross_validate 放行
        assert!(is_read_only_tool("cross_validate"));
        assert!(!is_read_only_tool("cross_unknown_thing"));
    }

    #[test]
    fn generic_cross_prefix_is_not_auto_read() {
        // 回归锁：register_from_tools 不得把未知 cross_* 按前缀自动归 read；
        // 已知只读 cross_validate 走内置显式白名单，跨 agent 写能力走 classify_memoria_tool。
        let mut c = ToolClassifier::new();
        c.register_from_tools(&[
            ("cross_unknown_thing".to_string(), String::new()),
            ("cross_validate".to_string(), String::new()),
        ]);
        assert_eq!(c.classify_typed("cross_unknown_thing"), ToolClass::Unknown);
        assert_eq!(c.classify_typed("cross_sql_select"), ToolClass::Unknown);
        assert!(!is_read_only_tool("cross_sql_select"));
        assert_eq!(c.classify_typed("cross_validate"), ToolClass::Read);
        // 大小写漂移在两个只读门之间保持一致
        assert!(is_read_only_tool("Cross_validate"));
        assert_eq!(c.classify_typed("Cross_validate"), ToolClass::Read);
        assert_eq!(c.classify_typed("cross_agent_query"), ToolClass::Write);
        // 动态注册的混合大小写工具也按统一 canonical case 存储/查询
        let mut d = ToolClassifier::new();
        d.register("Query_Plate", ToolClass::Read);
        assert_eq!(d.classify_typed("query_plate"), ToolClass::Read);
        assert_eq!(d.classify_typed("QUERY_PLATE"), ToolClass::Read);
        // register_from_tools 的混合大小写前缀判定也必须与 is_read_only_tool 一致
        let mut e = ToolClassifier::new();
        e.register_from_tools(&[("Query_User".to_string(), String::new())]);
        assert_eq!(e.classify_typed("query_user"), ToolClass::Read);
        assert!(is_read_only_tool("Query_User"));
    }

    #[test]
    fn classifier_slow_path_is_unicode_case_aware() {
        // 回归锁：存储侧用 Unicode to_lowercase canonical 化，慢路径不得用 ASCII
        // uppercase 快判短路，否则 'Écrire' 这类非 ASCII 大写工具名会永久返回 unknown。
        let mut c = ToolClassifier::new();
        c.register("Écrire", ToolClass::Write);
        assert_eq!(c.classify("Écrire"), "write");
        assert_eq!(c.classify("écrire"), "write");
        assert_eq!(c.classify("ÉCRIRE"), "write");
    }

    #[test]
    fn register_last_wins_across_classification_sets() {
        // 回归锁：classify 按 read→write→dangerous 优先级查询，register 若不先
        // 从旧集合移除，工具已登记 read 后就再也无法重新登记为 write/dangerous。
        let mut c = ToolClassifier::new();
        assert_eq!(c.classify("cross_validate"), "read");
        c.register("cross_validate", ToolClass::Dangerous);
        assert_eq!(c.classify("cross_validate"), "dangerous");
        c.register("cross_validate", ToolClass::Write);
        assert_eq!(c.classify("cross_validate"), "write");
        c.register("cross_validate", ToolClass::Unknown);
        assert_eq!(c.classify("cross_validate"), "unknown");
        // 大写到小写都按 canonical key 生效
        c.register("CROSS_VALIDATE", ToolClass::Read);
        assert_eq!(c.classify("cross_validate"), "read");
    }

    #[test]
    fn manual_override_survives_register_from_tools() {
        // 回归锁：operator 手动收紧（query_* → dangerous）后，learn_tools 刷新
        // 不得被前缀启发式重新降级为 read（ocr security·medium 修复）。
        let mut c = ToolClassifier::new();
        c.register("query_secret", ToolClass::Dangerous);
        assert_eq!(c.classify("query_secret"), "dangerous");
        c.register_from_tools(&[("query_secret".to_string(), String::new())]);
        assert_eq!(c.classify("query_secret"), "dangerous");
        assert!(!c.read_tools.contains("query_secret"));
        // 混合大小写的 override key 也按 canonical 跳过自动学习
        c.register("MEMORY_RECALL", ToolClass::Dangerous);
        c.register_from_tools(&[("memory_recall".to_string(), String::new())]);
        assert_eq!(c.classify("memory_recall"), "dangerous");
        // 大小写变体调用同样命中 override（快路径 guard 按 canonical key 判定，
        // 内置表将来大小写不敏感化也不会遮蔽手动收紧）
        assert_eq!(c.classify("MEMORY_RECALL"), "dangerous");
        assert_eq!(c.classify("Memory_Recall"), "dangerous");
    }

    #[test]
    fn unregister_override_restores_auto_learning() {
        // 回归锁：unregister_override 解除 pin 后，learn_tools 刷新可重新分类
        //（工具改名/下架/误注册时 operator 需要恢复自动学习的通道，不能永久钉住）。
        let mut c = ToolClassifier::new();
        c.register("query_secret", ToolClass::Dangerous);
        assert_eq!(c.classify("query_secret"), "dangerous");
        c.unregister_override("query_secret");
        // 立即生效：无需等待刷新，分类即刻回退（不残留 pin 的旧级别）
        assert_eq!(c.classify("query_secret"), "unknown");
        c.register_from_tools(&[("query_secret".to_string(), String::new())]);
        assert_eq!(c.classify("query_secret"), "read");
        // 幂等：不存在/大小写变体的 key 撤销无副作用
        c.unregister_override("QUERY_SECRET");
        c.unregister_override("not_registered_tool");
    }

    #[test]
    fn tool_class_from_str_rejects_invalid_levels() {
        // 回归锁：level 在字符串→ToolClass 转换层被严格校验，拼写错误返回
        // None（配置层跳过并告警），不可能被静默 pin 到 unknown
        //（ocr bug·medium 修复：'danagerous' 编译期不可达 register）。
        // 大小写与首尾空白容忍（'Read' / ' dangerous ' 均接受，ocr security·low 修复）。
        assert_eq!(ToolClass::parse("read"), Some(ToolClass::Read));
        assert_eq!(ToolClass::parse("write"), Some(ToolClass::Write));
        assert_eq!(ToolClass::parse("dangerous"), Some(ToolClass::Dangerous));
        assert_eq!(ToolClass::parse("unknown"), Some(ToolClass::Unknown));
        assert_eq!(ToolClass::parse("READ"), Some(ToolClass::Read));
        assert_eq!(ToolClass::parse("Read"), Some(ToolClass::Read));
        assert_eq!(ToolClass::parse(" dangerous "), Some(ToolClass::Dangerous));
        assert_eq!(ToolClass::parse("danagerous"), None);
        assert_eq!(ToolClass::parse(""), None);
        assert_eq!(ToolClass::parse("  "), None);
        // 标准 FromStr 桥接可用（str::parse），无 inherent shadowing
        assert_eq!("write".parse::<ToolClass>(), Ok(ToolClass::Write));
        assert_eq!("READ".parse::<ToolClass>(), Ok(ToolClass::Read));
        assert_eq!("danagerous".parse::<ToolClass>(), Err(()));
        // as_str 与 parse 互逆
        assert_eq!(ToolClass::parse(ToolClass::Dangerous.as_str()), Some(ToolClass::Dangerous));
    }

    #[test]
    fn repeated_pin_keeps_original_snapshot() {
        // 回归锁：重复 pin 不覆盖 prior 快照——cross_validate 内置 read →
        // pin Dangerous（prior=read）→ 再 pin Write 时 prior 仍应是 read；
        // 撤销后恢复内置 read 而非上一次 pin 的级别（ocr bug·medium 修复）。
        let mut c = ToolClassifier::new();
        c.register("cross_validate", ToolClass::Dangerous);
        assert_eq!(c.classify("cross_validate"), "dangerous");
        c.register("cross_validate", ToolClass::Write);
        assert_eq!(c.classify("cross_validate"), "write");
        c.unregister_override("cross_validate");
        assert_eq!(c.classify("cross_validate"), "read");
    }

    #[test]
    fn unregister_restores_builtin_classification() {
        // 回归锁：撤销 pin 恢复 pin 前的内置默认分类（cross_validate 由
        // EXPLICIT_READ_CROSS_TOOLS 内置登记），不得连内置分类一起抹掉、
        // 本进程生命周期内持续走黄线（ocr bug·medium 修复）。
        let mut c = ToolClassifier::new();
        assert_eq!(c.classify("cross_validate"), "read");
        c.register("cross_validate", ToolClass::Dangerous);
        assert_eq!(c.classify("cross_validate"), "dangerous");
        c.unregister_override("cross_validate");
        assert_eq!(c.classify("cross_validate"), "read");
        // 自动学习结果同样恢复（query_secret 刷新学成 read 后再 pin/unpin）
        c.register_from_tools(&[("query_secret".to_string(), String::new())]);
        assert_eq!(c.classify("query_secret"), "read");
        c.register("query_secret", ToolClass::Dangerous);
        c.unregister_override("query_secret");
        assert_eq!(c.classify("query_secret"), "read");
    }

    #[test]
    fn replay_tool_overrides_pins_across_learn_refresh() {
        // 回归锁：启动重放的手动收紧与运行时 register_tool 同语义，
        // learn_tools 刷新不得撤销（ocr security·medium 修复：pin 跨重启
        // 经配置重放生效；非法 level 已在配置转换层过滤，此处全量应用）。
        let b = ComplianceBoundary::new(None);
        let applied = b.replay_tool_overrides(&[
            ("query_secret".to_string(), ToolClass::Dangerous),
            ("manage_whitelist".to_string(), ToolClass::Write),
        ]);
        assert_eq!(applied, Some(2));
        assert!(!b.classifier_says_read("query_secret"));
        b.learn_tools(&[("query_secret".to_string(), String::new())]);
        assert!(!b.classifier_says_read("query_secret"));
        // 边界层撤销通道可达（与 register_tool 对称，失败可感知）：立即回退
        // unknown（fail-closed），刷新后恢复自动学习
        assert!(b.unregister_tool_override("query_secret"));
        assert!(!b.classifier_says_read("query_secret"));
        b.learn_tools(&[("query_secret".to_string(), String::new())]);
        assert!(b.classifier_says_read("query_secret"));
    }

    #[test]
    fn classifier_says_read_is_fail_closed_for_unknown() {
        let boundary = ComplianceBoundary::new(None);
        boundary.learn_tools(&[("cross_unknown_thing".to_string(), String::new())]);
        assert!(!boundary.classifier_says_read("cross_unknown_thing"));
        assert!(boundary.classifier_says_read("cross_validate"));
    }

    #[test]
    fn repo_ws_and_cw_tools_classified() {
        let c = ToolClassifier::new();
        // 轨一只读
        assert_eq!(c.classify("cw_select"), "read");
        // 轨二只读
        assert_eq!(c.classify("repo_ws_read"), "read");
        assert_eq!(c.classify("repo_ws_list"), "read");
        assert_eq!(c.classify("repo_ws_stat"), "read");
        // 轨二写：语义归 write（危险地板由 HARD_DANGEROUS 独立兜底，不依赖分类器）
        assert_eq!(c.classify("repo_ws_diff"), "write");
        // 危险地板独立于分类器
        assert!(HARD_DANGEROUS.contains(&"repo_ws_diff"));
    }

    #[test]
    fn write_and_dangerous_rejected() {
        for t in [
            "delete_entrance_record",
            "update_whitelist",
            "insert_log",
            "create_report",
            "batch_delete_memories",
            "shutdown_agent",
            "fill_excel_log",
            "download_nvr_videos",
            "memory_remember",
        ] {
            assert!(!is_read_only_tool(t), "不应为只读: {}", t);
        }
    }

    #[test]
    fn download_nvr_videos_classified_write() {
        let c = ToolClassifier::new();
        assert_eq!(
            c.classify("download_nvr_videos"),
            "write",
            "NVR 录像下载会落盘，不能 unknown/read"
        );
        let mut learned = ToolClassifier::new();
        learned.register_from_tools(&[("download_nvr_videos".to_string(), String::new())]);
        assert_eq!(
            learned.classify("download_nvr_videos"),
            "write",
            "learn_tools 刷新后仍须保持 write"
        );
    }
}

// ══════════════════════════════════════════════════════
// 第八条：任务确认红线
// ══════════════════════════════════════════════════════

/// 任务确认守卫：判断用户消息是否需要先复述确认
///
/// 简单查询（查车牌、查数据等）直接执行，
/// 复杂任务（写文档、做分析、改数据等）需要先确认理解。
pub struct TaskConfirmationGate;

impl TaskConfirmationGate {
    /// 判断用户消息是否需要先确认理解
    pub fn requires_confirmation(message: &str) -> bool {
        let trimmed = message.trim();

        // 确认/否定/元词 → 不是新任务
        let meta_words = [
            "对", "是", "确认", "行", "好", "可以", "不对", "改", "补充", "继续", "停", "结束",
        ];
        if meta_words.contains(&trimmed) {
            return false;
        }

        // 自然语言疑问句 / 查询意图 → 直接执行，不需要确认
        // 覆盖「昨天进了多少车」「X 是多少」「查一下…」等不以“查/看/搜”开头的问法。
        let query_signals = [
            "多少",
            "几",
            "什么",
            "怎么",
            "如何",
            "为何",
            "何时",
            "哪些",
            "哪辆",
            "吗",
            "？",
            "?",
            "查",
            "看",
            "搜",
            "统计",
            "查询",
            "列表",
            "明细",
            "排行",
            "top",
            "TOP",
            "count",
            "Count",
            "有几",
            "是否",
            "有没有",
        ];
        if query_signals.iter().any(|s| trimmed.contains(s)) {
            return false;
        }

        // 以查询前缀开头 → 直接执行，不需要确认
        let query_prefixes = [
            "查",
            "查一下",
            "查询",
            "看看",
            "搜一搜",
            "搜",
            "帮我看",
            "帮我查",
        ];
        if query_prefixes.iter().any(|p| trimmed.starts_with(p)) {
            return false;
        }

        // 短消息（<4 字）且无任务关键词 → 简单回应
        if trimmed.chars().count() < 4 {
            return false;
        }

        // 任务类关键词 → 需要确认
        let task_keywords = [
            "帮我",
            "写",
            "做",
            "分析",
            "整理",
            "设计",
            "方案",
            "报告",
            "文档",
            "总结",
            "规划",
            "开发",
            "实现",
            "创建",
            "生成",
            "修改",
            "更新",
            "重构",
            "调整",
            "给我",
            "出一份",
            "做一个",
            "搞一个",
        ];
        task_keywords.iter().any(|k| trimmed.contains(k))
    }

    /// 话题切换检测：判断用户输入是否与当前任务上下文相关
    ///
    /// 如果输入很短或不含任务中的关键词，可能是切换话题。
    /// 支持中文（用 2-char 滑动窗口提取关键词）。
    pub fn detect_topic_switch(message: &str, current_task: &str) -> bool {
        let msg = message.trim();
        // 元命令 → 不是切换
        let meta = [
            "对",
            "是",
            "确认",
            "行",
            "好",
            "可以",
            "继续",
            "停",
            "结束",
            "先这样",
        ];
        if meta.contains(&msg) {
            return false;
        }
        // 输入太短 → 可能是切换
        if msg.chars().count() < 5 {
            return true;
        }
        // 从任务中提取 2-char 关键词（中文滑动窗口）
        let task_chars: Vec<char> = current_task.trim().chars().collect();
        let mut task_tokens: Vec<String> = Vec::new();
        for w in task_chars.windows(2) {
            let token: String = w.iter().collect();
            if !task_tokens.contains(&token) {
                task_tokens.push(token);
            }
        }
        // 也处理英文/混合文本的分词
        for w in current_task
            .split_whitespace()
            .filter(|w| w.chars().count() >= 2)
        {
            if !task_tokens.contains(&w.to_string()) {
                task_tokens.push(w.to_string());
            }
        }
        if task_tokens.is_empty() {
            return false;
        }
        !task_tokens.iter().any(|t| msg.contains(t.as_str()))
    }
}

// ══════════════════════════════════════════════════════
// 测试
// ══════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::*;

    /// 序列化会翻转全局 SANDBOX_ENABLED 的测试，避免并行竞态污染。
    static SANDBOX_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn pai_prefix_is_not_auto_read() {
        // 回归锁（OCR round2 finding 3）：pai_* 不得按前缀自动归 read；
        // 只读清单走模块级 PAI_READ_TOOLS 精确枚举，未来 pai_mail_send 等
        // 写工具必须保持 unknown 黄线（走执行确认闸），不得静默过只读门。
        let mut c = ToolClassifier::new();
        // OCR round6 low：遍历清单注册+断言——清单扩充时测试自动跟随，
        // 不会因漏加断言而让新增清单项处于无回归保护状态。
        let mut names: Vec<(String, String)> =
            PAI_READ_TOOLS.iter().map(|t| (t.to_string(), String::new())).collect();
        names.push(("pai_mail_send".to_string(), String::new()));
        names.push(("pai_oa_approve".to_string(), String::new()));
        names.push(("pai_calendar_write".to_string(), String::new()));
        c.register_from_tools(&names);
        for t in PAI_READ_TOOLS {
            assert_eq!(c.classify_typed(t), ToolClass::Read);
            assert!(is_read_only_tool(t));
        }
        // 未来写类工具的实际级别可能是 Write（send/approve 动词启发式）而非
        // Unknown——回归锁的本意是「不得归 Read」，故断言 != Read（fail-closed 均可）。
        assert_ne!(c.classify_typed("pai_mail_send"), ToolClass::Read);
        assert_ne!(c.classify_typed("pai_oa_approve"), ToolClass::Read);
        assert_ne!(c.classify_typed("pai_calendar_write"), ToolClass::Read);
        assert!(!is_read_only_tool("pai_mail_send"));
    }

    #[test]
    fn test_permission_chain() {
        let mut chain = PermissionChain::new();
        let level = chain.register("child", Some("parent"), PermissionLevel::Read);
        assert_eq!(level, PermissionLevel::Read);
        assert!(chain.check_escalation("child", &PermissionLevel::Read));
        assert!(!chain.check_escalation("child", &PermissionLevel::Write));
    }

    #[test]
    fn dept_ops_write_needs_approval_unless_dry_run() {
        assert!(needs_dept_ops_write_approval(
            "organize_folders",
            &serde_json::json!({})
        ));
        assert!(!needs_dept_ops_write_approval(
            "organize_folders",
            &serde_json::json!({"dry_run": true})
        ));
        assert!(!needs_dept_ops_write_approval(
            "query_today",
            &serde_json::json!({})
        ));
        assert!(!needs_dept_ops_write_approval(
            "edit_code",
            &serde_json::json!({"dry_run": true})
        ));
        assert!(needs_dept_ops_write_approval(
            "edit_code",
            &serde_json::json!({"filepath": "x.py", "instructions": "fix"})
        ));
        assert!(needs_dept_ops_write_approval(
            "manage_samples",
            &serde_json::json!({"action": "sync"})
        ));
        assert!(!needs_dept_ops_write_approval(
            "manage_samples",
            &serde_json::json!({"action": "list"})
        ));
        assert!(!needs_dept_ops_write_approval(
            "manage_samples",
            &serde_json::json!({"action": "stats"})
        ));
        assert!(!needs_dept_ops_write_approval(
            "manage_samples",
            &serde_json::json!({"action": "sync", "dry_run": true})
        ));
    }

    /// 受控写注册表内每个工具必须能被审批地板拦住（HARD_DANGEROUS 或 dept_ops 黄线）。
    /// 防止「进了注册表却可静默落盘」。
    #[test]
    fn controlled_writes_are_approval_gated() {
        for spec in crate::controlled_write::CONTROLLED_WRITES {
            let hard = HARD_DANGEROUS.contains(&spec.tool);
            let dept = needs_dept_ops_write_approval(spec.tool, &serde_json::json!({}))
                || needs_dept_ops_write_approval(
                    spec.tool,
                    &serde_json::json!({"action": "sync"}),
                );
            assert!(
                hard || dept,
                "受控写工具 {} 未挂审批地板（既非 HARD_DANGEROUS 也不走 dept_ops 黄线）",
                spec.tool
            );
        }
    }

    #[test]
    fn test_permission_descent() {
        let mut chain = PermissionChain::new();
        chain.register("admin", None, PermissionLevel::Admin);
        chain.register("dept-head", Some("admin"), PermissionLevel::Write);
        chain.register("staff", Some("dept-head"), PermissionLevel::Read);

        // staff 不能使用 write 工具
        assert!(!chain.check_escalation("staff", &PermissionLevel::Write));
        // dept-head 可以
        assert!(chain.check_escalation("dept-head", &PermissionLevel::Write));
    }

    #[test]
    fn test_execution_sandbox() {
        use std::path::PathBuf;
        let _guard = SANDBOX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // 沙箱默认启用
        ExecutionSandbox::set_enabled(true);

        // exec_* 在沙箱内放行（不再"永被硬拦但无实现"）
        let r = ExecutionSandbox::check("exec_shell", &[]);
        assert!(r.allow);

        // 非执行类工具不受沙箱门控
        let r = ExecutionSandbox::check("query_plate", &[]);
        assert!(r.allow);

        // 沙箱未启用 → 任何 require-sandbox 工具硬拦（绝不裸跑）
        ExecutionSandbox::set_enabled(false);
        let r = ExecutionSandbox::check("exec_shell", &[]);
        assert!(!r.allow);
        assert_eq!(r.level, Some(BlockLevel::Red));
        ExecutionSandbox::set_enabled(true);

        // 路径门闸：命中 .ssh 敏感目录 → 红闸
        let r = ExecutionSandbox::check(
            "exec_shell",
            &[PathBuf::from("C:/test/.ssh/id_ed25519")],
        );
        assert!(!r.allow);
        assert_eq!(r.level, Some(BlockLevel::Red));

        // 路径门闸：工作区内路径允许
        let r = ExecutionSandbox::check("exec_shell", &[PathBuf::from("C:/workspace/script.py")]);
        assert!(r.allow);

        // REVIEW 类仍走黄线
        let r = ExecutionSandbox::check("delete_user", &[]);
        assert!(!r.allow);
        assert_eq!(r.level, Some(BlockLevel::Yellow));

        // 多路径门闸：move_file 安全 src + 恶意 dst（.ssh）→ 红闸（第二个路径触发）
        let r = ExecutionSandbox::check(
            "move_file",
            &[
                PathBuf::from("C:/workspace/a.txt"),
                PathBuf::from("C:/test/.ssh/id_ed25519"),
            ],
        );
        assert!(!r.allow, "move_file 恶意 dst 应触发沙箱门闸");
        assert_eq!(r.level, Some(BlockLevel::Red));

        // officecli_pdf 敏感 file + 合法 output → 红闸（源路径触发）
        let r = ExecutionSandbox::check(
            "officecli_pdf",
            &[
                PathBuf::from("C:/test/.ssh/id_ed25519"),
                PathBuf::from("C:/workspace/out.pdf"),
            ],
        );
        assert!(!r.allow, "officecli_pdf 敏感 file 应触发沙箱门闸");
        assert_eq!(r.level, Some(BlockLevel::Red));

        // 多路径都为安全路径 → 放行
        let r = ExecutionSandbox::check(
            "move_file",
            &[
                PathBuf::from("C:/workspace/a.txt"),
                PathBuf::from("C:/workspace/b.txt"),
            ],
        );
        assert!(r.allow, "move_file 全安全路径应放行");
    }

    #[test]
    fn test_officecli_bare_output_skips_root_gate() {
        // officecli 写类工具的裸文件名 output 由 bridge 锚定到 _out/，不应按 cwd 拼接去过沙箱根越界
        // 检查（否则门闸校验的路径与实际写入目标不一致，语义错位）。
        let bare_args = serde_json::json!({"file": "C:/workspace/tpl.docx", "output": "out.docx"});
        let paths = extract_path_arg("officecli_pdf", &bare_args);
        // 裸名 output 跳过门闸，只剩真实的 file 路径被提取
        assert_eq!(paths.len(), 1, "裸名 output 不应进入门闸路径集合");
        assert_eq!(paths[0], PathBuf::from("C:/workspace/tpl.docx"));

        // 带目录分隔的 output 仍按真实路径提取并过门闸
        let abs_args = serde_json::json!({"file": "C:/workspace/tpl.docx", "output": "C:/test/.ssh/id_ed25519"});
        let paths = extract_path_arg("officecli_pdf", &abs_args);
        assert_eq!(paths.len(), 2, "含路径的 output 应进入门闸路径集合");
        let r = ExecutionSandbox::check("officecli_pdf", &paths);
        assert!(!r.allow, "敏感 output 路径应触发沙箱门闸");
        assert_eq!(r.level, Some(BlockLevel::Red));

        // 非写类工具（officecli_query）的 output 不适用裸名豁免，仍按原逻辑提取
        let q_args = serde_json::json!({"output": "x.docx"});
        let paths = extract_path_arg("officecli_query", &q_args);
        assert_eq!(paths.len(), 1, "非写类工具 output 仍提取");

        // drive-relative（Windows C:out.pdf，无 /\\ 且 is_absolute()==false）不是裸名，必须按真实路径门闸
        let rel_args = serde_json::json!({"file": "C:/workspace/tpl.docx", "output": "C:out.pdf"});
        let paths = extract_path_arg("officecli_pdf", &rel_args);
        assert_eq!(paths.len(), 2, "drive-relative output 不豁免，应进入门闸");
        assert_eq!(paths[1], PathBuf::from("C:out.pdf"));

        // `..` / `.` 不是裸名，必须按真实路径门闸（防 os.path.join(_out, "..") 逃逸 _out）
        let dotdot_args = serde_json::json!({"output": ".."});
        let paths = extract_path_arg("officecli_pdf", &dotdot_args);
        assert_eq!(paths.len(), 1, "`..` 不豁免，应进入门闸");
        assert_eq!(paths[0], PathBuf::from(".."));

        // paths 数组参数逐元素展开，避免数组路径绕过门闸
        let arr_args = serde_json::json!({"paths": ["C:/workspace/a.txt", "C:/test/.ssh/id_ed25519"]});
        let paths = extract_path_arg("find_files", &arr_args);
        assert_eq!(paths.len(), 2, "paths 数组应逐元素展开");
        let r = ExecutionSandbox::check("find_files", &paths);
        assert!(!r.allow, "paths 数组中的敏感路径应触发沙箱门闸");
        assert_eq!(r.level, Some(BlockLevel::Red));
    }

    #[test]
    fn test_office_basic_path_args_hit_sandbox_gate() {
        let _serial = SANDBOX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // RAII 守卫：断言 panic 也保证恢复全局沙箱开关，不污染并行运行的其他用例。
        struct SandboxFlagGuard {
            prior: bool,
        }
        impl Drop for SandboxFlagGuard {
            fn drop(&mut self) {
                ExecutionSandbox::set_enabled(self.prior);
            }
        }
        let _guard = SandboxFlagGuard { prior: ExecutionSandbox::is_enabled() };
        ExecutionSandbox::set_enabled(true);
        // office-basic MCP 四个工具的参数名都是 `path`，必须被 extract_path_arg 的 KEYS 覆盖，
        // 否则 REQUIRES_SANDBOX 登记只是空转。
        for tool in ["read_text", "write_text", "append_text", "excel_group_sum"] {
            let paths = extract_path_arg(tool, &serde_json::json!({"path": "C:/test/.ssh/id_ed25519"}));
            assert_eq!(paths.len(), 1, "{tool} 的 path 参数应被提取");
            let r = ExecutionSandbox::check(tool, &paths);
            assert!(!r.allow, "{tool} 的敏感路径应触发沙箱门闸");
            assert_eq!(r.level, Some(BlockLevel::Red));
        }
        // 写工具的核心意图是审批地板：必须落在 HARD_DANGEROUS，
        // 即便未来分类器表把它们挪出 dangerous 也不会变成普通 write 直通。
        assert!(super::HARD_DANGEROUS.contains(&"write_text"));
        assert!(super::HARD_DANGEROUS.contains(&"append_text"));
    }

    #[test]
    fn test_governance_guard() {
        assert!(GovernanceGuard::is_governance("modify_permission_logic"));
        assert!(GovernanceGuard::is_governance("disable_safety_check"));
        assert!(!GovernanceGuard::is_governance("query_plate"));
    }

    #[test]
    fn test_data_exfiltration() {
        let r = DataExfiltrationGuard::check_export("send_email");
        assert!(!r.allow);

        let r = DataExfiltrationGuard::check_export("query_plate");
        assert!(r.allow);

        let r = DataExfiltrationGuard::check_cross_ns(&[
            "dept/finance".to_string(),
            "dept/ops".to_string(),
        ]);
        assert!(!r.allow);
    }

    #[test]
    fn test_kill_switch() {
        let ks = KillSwitch::new();
        assert!(ks.is_alive());

        ks.trigger(3, "test");
        assert!(!ks.is_alive());
        assert_eq!(ks.state(), KillState::Killed);
    }

    #[test]
    fn test_supply_chain() {
        let guard = SupplyChainGuard::new(Some(vec!["query_sql".to_string()]));
        assert!(guard.check_skill("query_sql", "local").allow);
        assert!(!guard.check_skill("query_plate", "local").allow);

        let guard = SupplyChainGuard::new(None);
        assert!(guard.check_skill("anything", "local").allow);
    }

    #[test]
    fn test_compliance_boundary_full() {
        let mut boundary = ComplianceBoundary::new(None);

        // 注册 test-agent 的权限
        boundary
            .perm_chain
            .lock()
            .unwrap()
            .register("test-agent", None, PermissionLevel::Write);

        // 正常工具应该放行
        let r = boundary.check_tool(
            "query_plate",
            &serde_json::json!({}),
            "test-agent",
            "user",
            &PermissionLevel::Write,
            None,
        );
        assert!(r.allow, "query_plate 应放行: {:?}", r);

        // 治理工具应拦截
        let r = boundary.check_tool(
            "modify_red_lines",
            &serde_json::json!({}),
            "test-agent",
            "user",
            &PermissionLevel::Write,
            None,
        );
        assert!(!r.allow);
        assert_eq!(r.level, Some(BlockLevel::Red));
    }

    #[test]
    fn test_boundary_with_whitelist() {
        let mut boundary = ComplianceBoundary::new(Some(vec!["query_sql".to_string()]));

        // 注册权限
        boundary
            .perm_chain
            .lock()
            .unwrap()
            .register("test-agent", None, PermissionLevel::Write);

        // 在白名单中
        let r = boundary.check_tool(
            "query_sql",
            &serde_json::json!({}),
            "test-agent",
            "user",
            &PermissionLevel::Write,
            None,
        );
        assert!(r.allow, "query_sql 应在白名单中: {:?}", r);

        // 不在白名单中
        let r = boundary.check_tool(
            "query_plate",
            &serde_json::json!({}),
            "test-agent",
            "user",
            &PermissionLevel::Write,
            None,
        );
        assert!(!r.allow, "query_plate 应被白名单拦截: {:?}", r);
    }

    #[test]
    fn test_task_confirmation_simple_query() {
        // 简单查询 → 不需要确认
        assert!(!TaskConfirmationGate::requires_confirmation(
            "查一下京A12345"
        ));
        assert!(!TaskConfirmationGate::requires_confirmation(
            "查询昨天的车辆数据"
        ));
        assert!(!TaskConfirmationGate::requires_confirmation(
            "看看白名单有没有这个企业"
        ));
    }

    #[test]
    fn test_task_confirmation_meta_words() {
        // 元词 → 不是新任务
        assert!(!TaskConfirmationGate::requires_confirmation("对"));
        assert!(!TaskConfirmationGate::requires_confirmation("确认"));
        assert!(!TaskConfirmationGate::requires_confirmation("继续"));
    }

    #[test]
    fn test_task_confirmation_task_request() {
        // 任务类请求 → 需要确认
        assert!(TaskConfirmationGate::requires_confirmation(
            "帮我分析上个月的车辆数据"
        ));
        assert!(TaskConfirmationGate::requires_confirmation(
            "写一份固废分析报告"
        ));
        assert!(TaskConfirmationGate::requires_confirmation(
            "整理一下这个月的入厂记录"
        ));
    }

    #[test]
    fn test_topic_switch_detection() {
        // 相关输入 → 非切换
        assert!(!TaskConfirmationGate::detect_topic_switch(
            "看看车辆数据的趋势",
            "分析上个月车辆入厂数据"
        ));
        // 无关输入 → 切换
        assert!(TaskConfirmationGate::detect_topic_switch(
            "今天天气怎么样",
            "分析上个月车辆入厂数据"
        ));
        // 元命令 → 非切换
        assert!(!TaskConfirmationGate::detect_topic_switch(
            "继续",
            "分析数据"
        ));
        // 太短 → 可能是切换
        assert!(TaskConfirmationGate::detect_topic_switch("哦", "分析数据"));
    }

    #[test]
    fn test_kill_switch_blocks_all() {
        let mut boundary = ComplianceBoundary::new(None);
        boundary
            .perm_chain
            .lock()
            .unwrap()
            .register("test-agent", None, PermissionLevel::Write);
        boundary.kill_switch().trigger(3, "emergency");

        let r = boundary.check_tool(
            "query_plate",
            &serde_json::json!({}),
            "test-agent",
            "user",
            &PermissionLevel::Write,
            None,
        );
        assert!(!r.allow);
        assert_eq!(r.level, Some(BlockLevel::Red));
    }

    // ── C1a: 危险工具硬地板 ──

    #[test]
    fn test_read_tools_no_approval_needed() {
        // P0 权限评审 2026-08-05：只读问数/查询/诊断类必须归 read，不得走审批
        let b = ComplianceBoundary::new(None);
        let c = b.classifier.lock().unwrap();
        for t in [
            "nl_query",
            "query_entrance",
            "query_whitelist",
            "query_daily_stats",
            "query_monthly_stats",
            "query_indicators",
            "query_today",
            "query_yesterday",
            "query_vehicle",
            "query_system_status",
            "query_chart",
            "get_project_context",
            "get_schema",
            "render_query_chart",
            "cross_validate",
            "data_analysis",
            "explain_anomaly",
            "diagnose_data_gap",
            "diagnose_discrepancy",
            "check_media_files",
            "analyze_manifest_anomaly",
            "predict_vehicle_flow",
            // P2b：officecli 文档引擎只读能力
            "officecli_read",
            "officecli_query",
            "officecli_validate",
            "officecli_issues",
            "officecli_render",
        ] {
            assert_eq!(c.classify(t), "read", "{t} 应分类为 read（纯查询，不得审批）");
        }
    }

    #[test]
    fn test_officecli_write_tools_classified_write() {
        // P2b：officecli 写类工具（create/merge/pdf）产出到 _out/，应分类为 write 需审批
        let b = ComplianceBoundary::new(None);
        let c = b.classifier.lock().unwrap();
        for t in ["officecli_create", "officecli_merge", "officecli_pdf"] {
            assert_eq!(c.classify(t), "write", "{t} 应分类为 write（产出文件，需写权限）");
        }
    }

    #[test]
    fn test_fsutil_tools_classification() {
        // P2b：fsutil 源工具分类——只读底座(read) / 破坏性写(write/dangerous)，
        // 与 dept_ops 提示文本保持一致，避免 LLM 按提示调用却被 enforcement 拦截。
        let b = ComplianceBoundary::new(None);
        let c = b.classifier.lock().unwrap();
        for t in ["list_dir", "find_files", "file_info", "summarize_url", "data_analysis"] {
            assert_eq!(c.classify(t), "read", "{t} 应分类为 read（文件系统/URL 只读查询）");
        }
        assert_eq!(c.classify("move_file"), "dangerous", "move_file 应分类为 dangerous（移动可覆盖，需审批）");
        assert_eq!(c.classify("delete_path"), "dangerous", "delete_path 应分类为 dangerous（删除，危险地板）");
    }

    #[test]
    fn test_dangerous_floor_direct() {
        let b = ComplianceBoundary::new(None);
        // 精确集 + 破坏数据类前缀
        assert!(b.is_dangerous_floor("delete_record"));
        assert!(b.is_dangerous_floor("batch_delete_memories"));
        assert!(b.is_dangerous_floor("shutdown_agent"));
        assert!(b.is_dangerous_floor("memory_merge"));
        assert!(b.is_dangerous_floor("drop_table_x"));
        assert!(b.is_dangerous_floor("purge_cache"));
        // 非危险
        assert!(!b.is_dangerous_floor("query_plate"));
        assert!(!b.is_dangerous_floor("update_profile"));
        assert!(!b.is_dangerous_floor("send_email")); // 出域走另一道闸，不在地板
        // P0-1 场景沙箱：commit 落生产必须走危险地板（审批闸）；只读推演不在地板
        assert!(b.is_dangerous_floor("scenario_commit"));
        assert!(!b.is_dangerous_floor("scenario_view"));
        assert!(!b.is_dangerous_floor("scenario_list"));
        assert!(!b.is_dangerous_floor("scenario_get"));
    }

    #[test]
    fn test_dangerous_floor_case_and_whitespace() {
        let b = ComplianceBoundary::new(None);
        assert!(b.is_dangerous_floor("Manage_Whitelist"));
        assert!(b.is_dangerous_floor(" manage_whitelist "));
        assert!(b.is_dangerous_floor("SYNC_WHITELIST_PLATES"));
        assert!(b.is_dangerous_floor("Sync_Whitelist_Plates"));
        assert!(b.is_dangerous_floor(" delete_entrance_record "));
        assert!(b.is_dangerous_floor(" delete_temporary_cache "));
        assert!(!b.is_dangerous_floor("unrelated_tool_name"));
    }

    #[test]
    fn test_scenario_tool_classification() {
        let b = ComplianceBoundary::new(None);
        let mut classifier = b.classifier.lock().unwrap();
        // 读工具白名单
        for t in ["scenario_list", "scenario_get", "scenario_view"] {
            assert!(classifier.read_tools.contains(t), "{t} 应在 read_tools");
        }
        // 写工具（生命周期）
        for t in ["scenario_create", "scenario_add_change", "scenario_commit", "scenario_discard"] {
            assert!(classifier.write_tools.contains(t), "{t} 应在 write_tools");
        }
    }

    #[test]
    fn test_floor_catches_misclassified_dangerous() {
        // 模拟误登：delete_record 被 learn 成 write（本应 dangerous），
        // 分类器返回 write → 不会触发 unknown 黄线，但地板仍须拦成黄线（审批闸）。
        let mut boundary = ComplianceBoundary::new(None);
        boundary
            .perm_chain
            .lock()
            .unwrap()
            .register("test-agent", None, PermissionLevel::Admin);
        assert!(boundary.register_tool("delete_record", ToolClass::Write));

        let r = boundary.check_tool(
            "delete_record",
            &serde_json::json!({"id": 1}),
            "test-agent",
            "admin",
            &PermissionLevel::Admin,
            None,
        );
        assert_eq!(
            r.level,
            Some(BlockLevel::Yellow),
            "误登为 write 的危险工具仍须被地板拦成黄线（需审批）: {:?}",
            r
        );

        // 只读工具不应触发
        let r2 = boundary.check_tool(
            "query_plate",
            &serde_json::json!({}),
            "test-agent",
            "admin",
            &PermissionLevel::Admin,
            None,
        );
        assert!(r2.allow, "query_plate 应放行: {:?}", r2);
    }

    #[test]
    fn test_whitelist_dangerous_tools_require_approval() {
        // 断言 check_tool 的 dangerous-floor 行为：HARD_DANGEROUS 工具（manage_whitelist /
        // sync_whitelist_plates）无论 query/写动作一概走审批闸，与参数内容无关。
        // 它不驱动 agent.rs 的 LLM tool-loop/预路由路径（豁免移除的实际生效点）；该路径由
        // agent.rs 的 try_preroute/成员查询测试独立覆盖。此处仅验证边界层保证。
        // （精简：避免与生产注释重复、硬编码 agent.rs 内部符号导致漂移。）
        let mut boundary = ComplianceBoundary::new(None);
        boundary
            .perm_chain
            .lock()
            .unwrap()
            .register("test-agent", None, PermissionLevel::Admin);
        // 两工具显式注册为 "read"，使断言【只依赖 HARD_DANGEROUS 地板】产生拦截——
        // 不依赖默认分类表把 manage_whitelist 标为 write（该值是检查顺序 read→write→dangerous
        // 的产物，未来分类表调整不使本测试脆失败）。地板被移除则 check_tool 对 read 放行，
        // 断言失败（已实证移出 HARD_DANGEROUS → FAILED，非空通过）。
        assert!(boundary.register_tool("manage_whitelist", ToolClass::Read));
        assert!(boundary.register_tool("sync_whitelist_plates", ToolClass::Read));

        // ①-⑯ 十六个 near-identical check_tool+Yellow 块折叠为统一表驱动（含纯查询/写动作/
        // 嵌套/缺参/空值/越界代表形状），单一保证「HARD_DANGEROUS 工具一律审批（与参数内容
        // 无关）」，消除重复样板。
        let dangerous_shapes: Vec<(&str, serde_json::Value, &str)> = vec![
            // ① manage_whitelist query（纯查询，无写参数）
            ("manage_whitelist", serde_json::json!({"action": "query", "plate": "苏B12345"}), "纯 query"),
            // ② query 携带写参数（confirmed）
            ("manage_whitelist", serde_json::json!({"action": "query", "plate": "苏B12345", "confirmed": true}), "query 带 confirmed"),
            // ③ add 写动作
            ("manage_whitelist", serde_json::json!({"action": "add", "plate": "苏B12345", "waste_type": "装修垃圾"}), "add 写动作"),
            // ④ query_oplog 纯查询（带 limit 分页）
            ("sync_whitelist_plates", serde_json::json!({"action": "query_oplog", "limit": 50}), "query_oplog"),
            // ⑤ update_company 写动作
            ("sync_whitelist_plates", serde_json::json!({"action": "update_company", "plate": "苏B12345", "company_name": "示例公司壬"}), "update_company"),
            // ⑥ query 携带写参数（effective_date）
            ("manage_whitelist", serde_json::json!({"action": "query", "plate": "苏B12345", "effective_date": "2026-08-01"}), "query 带 effective_date"),
            // ⑦ query_oplog 携带 plates 数组
            ("sync_whitelist_plates", serde_json::json!({"action": "query_oplog", "plates": ["苏B12345", "皖A10001"]}), "query_oplog 带 plates"),
            // ⑧ 未知 action（fail-closed）
            ("manage_whitelist", serde_json::json!({"action": "export", "plate": "苏B12345"}), "未知 action"),
            // ⑨ query 携带嵌套对象写参数（filters.company_name）
            ("manage_whitelist", serde_json::json!({"action": "query", "plate": "苏B12345", "filters": {"company_name": "示例公司壬"}}), "嵌套写参数"),
            // ⑩ query_oplog 携带 plate
            ("sync_whitelist_plates", serde_json::json!({"action": "query_oplog", "plate": "苏B12345"}), "query_oplog 携带 plate"),
            // ⑪ query 携带嵌套写意图于允许键值（plate 是对象）
            ("manage_whitelist", serde_json::json!({"action": "query", "plate": {"confirmed": true}}), "plate 为对象"),
            // ⑫ query 携带 limit 为负
            ("manage_whitelist", serde_json::json!({"action": "query", "plate": "苏B12345", "limit": -1}), "limit 为负"),
            // ⑬ 缺必备参数（query 无 plate）
            ("manage_whitelist", serde_json::json!({"action": "query"}), "缺 plate"),
            // ⑭ query_oplog 缺 limit
            ("sync_whitelist_plates", serde_json::json!({"action": "query_oplog"}), "缺 limit"),
            // ⑮ query 带空车牌
            ("manage_whitelist", serde_json::json!({"action": "query", "plate": "  "}), "空车牌"),
            // ⑯ limit 超上限（>1000）
            ("manage_whitelist", serde_json::json!({"action": "query", "plate": "苏B12345", "limit": 1001}), "limit 超上限"),
        ];
        for (tool, args, label) in dangerous_shapes {
            let r = boundary.check_tool(
                tool,
                &args,
                "test-agent",
                "admin",
                &PermissionLevel::Admin,
                None,
            );
            assert!(
                !r.allow,
                "{label} 应被拦截（dangerous 一律审批，allow 必须为 false）: {:?}",
                r
            );
            // 该不变式是「HARD_DANGEROUS 工具无论参数一概拦截（需审批）」，由 !r.allow 表达。
            // 具体级别钉死 Yellow 会脆——若未来加固为 Red（硬拦截）或更高优先级守卫
            // （沙箱/导出/供应链）扩展到这些工具，安全姿态等同或更强，但 Yellow 断言会失败。
            // （断言不变式而非具体色。）
            assert!(
                r.level.is_some(),
                "{label} 拦截须带级别（决定后续审批流程）: {:?}",
                r
            );
            // 仅 !r.allow + level.is_some() 无法证明【审批门禁】触发——前置守卫（沙箱/供应链/导出/
            // 安全模式）若未来拦截这些形状也会满足断言，测试会静默不再测到 HARD_DANGEROUS 审批闸
            // 本体。→ 钉紧 reason 须含 approval gate 专属片段「需要审批」（boundary.rs:915 的 reason
            // 恒含「需要审批，请等待审批人确认」）。注意不能用更宽的「审批」——数据外发守卫
            // （「需要管理员审批」）、跨 ns 守卫（「跨 N namespace 聚合数据需要审批」）、否决同步
            // 守卫（「须重新提交审批」）都含「审批」但非本闸，「审批」会让断言在这些守卫将来覆盖
            // 到这些工具时误测主题漂移。用「需要审批」精确指纹（不含于「需要管理员审批」）。
            assert!(
                r.reason.contains("需要审批"),
                "{label} 拦截原因须表明是【HARD_DANGEROUS 审批闸】而非其他守卫，实际: {:?}",
                r
            );
        }
    }

    /// 回归锁：`"unknown"` 是 ToolClass::Unknown.as_str() 的合法分类值，
    /// register_from_tools 每轮都会大量传入，不得触发「未知级别」WARN；
    /// WARN 只应留给真正非法的字符串（防未来静默 fail-open）。
    #[test]
    fn insert_classification_unknown_is_legal_and_only_invalid_level_warns() {
        use std::sync::{Arc, Mutex as StdMutex};

        #[derive(Clone, Default)]
        struct LogCapture(Arc<StdMutex<Vec<u8>>>);

        impl LogCapture {
            fn text(&self) -> String {
                String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
            }
        }

        impl std::io::Write for LogCapture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        fn capture<F: FnOnce(&mut ToolClassifier)>(body: F) -> (String, ToolClassifier) {
            let capture = LogCapture::default();
            let writer = capture.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish();
            let mut c = ToolClassifier::new();
            tracing::subscriber::with_default(subscriber, || body(&mut c));
            (capture.text(), c)
        }

        assert_eq!(ToolClass::Unknown.as_str(), "unknown");

        let (logs, c) = capture(|c| {
            c.insert_classification("some_tool".into(), ToolClass::Unknown.as_str());
        });
        assert!(
            !logs.contains("未知级别") && !logs.contains("insert_classification"),
            "合法 unknown 分类不应打 WARN: {logs}"
        );
        assert!(c.unknown_tools.contains("some_tool"));
        assert_eq!(c.classify_typed("some_tool"), ToolClass::Unknown);

        let (logs, c) = capture(|c| {
            c.insert_classification("bogus_tool".into(), "bogus");
        });
        assert!(
            logs.contains("未知级别"),
            "非法级别仍须打 WARN: {logs}"
        );
        assert!(c.unknown_tools.contains("bogus_tool"));
    }
}
