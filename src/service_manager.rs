//! 服务编排（P2，2026-10-22）：托管本机常驻服务的启停与保活。
//!
//! # 为什么需要它
//! 此前「谁负责拉起/保活本机服务」由 PowerShell 托盘（`start_both_tray.ps1`）承担，
//! 结果是托盘成了一个服务注册表：每加一个服务就要改脚本 + 加一项 UI，越滚越大，
//! 且托盘是 GUI 进程，依赖登录桌面，崩溃即全体失管。本模块把这层职责上移到
//! agent-core（常驻 Rust 服务），托盘退化为纯状态面板。
//!
//! # 与 `sandbox::Job Object` 的语义差异（关键，别搞混）
//! `sandbox.rs` 是 **kill-on-job-close**：agent-core 退出时把 MCP 子进程一起清掉，用于
//! 防孤儿。服务编排要的恰恰相反——**agent-core 重启/升级时被管服务必须继续跑**，
//! 否则编排层一升级就把生产服务全带走，比托盘的脆弱性更糟。因此：
//! - 子进程用 `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP` 启动；
//! - **绝不**把服务进程交给 [`crate::sandbox`] 的 Job Object。
//!
//! # 状态模型
//! **进程存活 ≠ 服务可用**。判定以「端口监听 + 可选 HTTP 健康路径」为准
//! （对齐托盘 E4 口径：ox 必须看 `/healthz`，nvr 旧构建 `/health` 返回 404 需
//! `fallback_port`）。进程句柄只用于优雅停机，不作为可用性依据——进程假死时
//! 端口探测能发现，而 `Child::try_wait` 不能。
//!
//! # 配置
//! 落 `agent.toml` 的 `[[services]]` 表（该文件已 gitignore，可写本机路径）。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// 子进程脱离父进程控制台：agent-core 退出/重启后服务继续跑。
#[cfg(windows)]
const DETACHED_PROCESS: u32 = 0x0000_0008;
#[cfg(windows)]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// 脱离父进程所在的 Job Object。
///
/// **这是「agent-core 重启，被管服务继续跑」这条承诺的技术前提**。
/// 实测教训（2026-10-22）：仅用 DETACHED_PROCESS 时，若 agent-core 自身处在某个
/// Job 里（CodeBuddy/托盘/服务包装器创建的都可能），子进程会**默认继承同一个 Job**，
/// 那么父进程被 kill 时 Job 关闭 → 被管服务被一起收走。
/// 当天 emb(:8778) 就这样被带走了两次，进而拖慢 memoria /health 触发上层误判。
///
/// 注意：若 Job 未设 `JOB_OBJECT_LIMIT_BREAKAWAY_OK`，带此标志会 CreateProcess 失败
/// （拒绝访问），故调用处必须能回退到不带该标志。
#[cfg(windows)]
const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

fn default_expect() -> u16 {
    200
}
fn default_stop_timeout() -> u64 {
    10
}
fn default_restart_policy() -> String {
    "on-failure".to_string()
}
fn default_true() -> bool {
    true
}
fn default_probe_timeout() -> u64 {
    3
}
fn default_keepalive_fails() -> u32 {
    4
}
fn default_slow_confirm() -> u64 {
    10
}
fn default_startup_grace_sec() -> u64 {
    120
}

/// 被管服务日志单文件软上限（字节）：拉起时发现当天文件已达上限则换用
/// `.<n>.log` 分卷；运行期达到此大小仅在 tick 告警一次（不截断）。
const SVC_LOG_MAX_BYTES: u64 = 16 * 1024 * 1024;
/// 被管服务日志运行期硬上限（字节）：tick 发现运行中服务日志达到此大小即
/// 原地清空（30 秒粒度，期间可能超出上限），确保长存活服务日志不会无限增长。
const SVC_LOG_HARD_CAP_BYTES: u64 = 64 * 1024 * 1024;
/// 被管服务日志按 mtime 保留天数。仓库内没有既有的 agentcore 日志清理策略，取 7 天。
const SVC_LOG_RETENTION_DAYS: i64 = 7;

/// 单个被管服务的配置（`[[services]]` 表）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceConfig {
    /// 唯一短名，API 用它定位服务（如 `dashboard`）。
    pub key: String,
    /// 显示名（UI/日志用）。
    #[serde(default)]
    pub name: String,
    pub port: u16,
    /// HTTP 健康路径（如 `/health`）。空串则只做端口探测。
    #[serde(default)]
    pub health: String,
    /// 期望的 HTTP 状态码。
    #[serde(default = "default_expect")]
    pub expect: u16,
    /// 健康路径返回 404 时回退为「端口在听即正常」（nvr 旧构建场景）。
    #[serde(default)]
    pub fallback_port: bool,
    /// 可执行文件绝对路径（`task_name` 非空时可留空）。
    #[serde(default)]
    pub exe: String,
    /// 计划任务名（非空 = 该服务由 Windows 计划任务驱动，用 `schtasks` 启停）。
    ///
    /// 为什么需要两种类型：本机 `a2a`(A2A Bridge) 历史上是 `svc-a2a-bridge` 计划任务
    /// 拉起的，没有可直接 spawn 的 exe 路径。硬塞进 process 模型会起不来。
    /// 注意 `schtasks /end` 只结束任务、**不保证杀掉已运行进程**，故 stop 仍保留端口兜底。
    #[serde(default)]
    pub task_name: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// 工作目录。
    #[serde(default)]
    pub cwd: String,
    /// 启动前置校验：该路径不存在则不启动（防配置写错后疯狂重试）。
    #[serde(default)]
    pub require_path: String,
    /// 停机等待上限（秒）。
    #[serde(default = "default_stop_timeout")]
    pub stop_timeout_sec: u64,
    /// 保活策略：`off` / `on-failure`（默认）/ `always`。
    #[serde(default = "default_restart_policy")]
    pub restart: String,
    /// 优雅停机接口（POST）。空串则直接 TerminateProcess。
    #[serde(default)]
    pub stop_path: String,
    /// 端口仍被占用时，是否按端口找 PID 强杀（默认 true）。
    ///
    /// 必要性：迁移前启动的实例、跨代遗留实例都没有本模块的 `Child` 句柄，
    /// 不按端口杀就永远停不掉 → `restart` 会退化成「假成功」。
    /// agent-core 以 LocalSystem 运行，权限足以终止托盘/普通令牌杀不掉的外部实例。
    /// 保守场景可置 false（此时 stop 只会等待端口自然释放）。
    #[serde(default = "default_true")]
    pub kill_by_port: bool,
    /// 本服务专属环境变量。
    #[serde(default)]
    pub env: HashMap<String, String>,
    /// 单次健康探测的超时（秒）。默认 3。
    ///
    /// 为什么需要（2026-11-25）：此前写死 3 秒且挂在全局 reqwest client 上，
    /// 所有服务共用同一个判据。dashboard 的 `/health` 要走 WMI 扫全机进程再探
    /// 各端口，机器忙时经常超过 3 秒，「进程活着但应答慢」被当成「进程卡死」——
    /// 2026-11-25 10:48 与 11-23 两次把活进程树杀重启，同事页面无故瞬断。
    /// 改为按服务配置，配合 [`Self::slow_confirm_sec`] 区分「慢」与「死」。
    /// 注意：该值同时作用于 `start()` 里「拉起后等就绪」的轮询探测（40 轮），
    /// 配置过大会把一次启动的等待时间按比例放大，请保持在个位数秒。
    #[serde(default = "default_probe_timeout")]
    pub probe_timeout_sec: u64,
    /// `on-failure` 策略下连续失败多少轮才考虑动手。默认 4。
    ///
    /// 为什么需要（2026-11-25）：此前写死 2 轮，30s 周期下只有 60s 观察窗，
    /// 撞上机器繁忙的探测慢就可能误杀；放宽为可配置阈值（默认 4 轮 = 120s）
    /// 给慢服务更多恢复机会。`always` 策略不受此项影响（失败即动手）。
    #[serde(default = "default_keepalive_fails")]
    pub keepalive_fails: u32,
    /// 「慢确认」超时（秒）。默认 10。
    ///
    /// 为什么需要（2026-11-25）：超过宽限期、探测失败、准备树杀旧进程前，
    /// 先用这个更长的超时再探一次——成功则说明服务只是慢不是死，
    /// 不杀不重启。这是 2026-11-25 10:48「活进程被树杀」事故的直接对策。
    #[serde(default = "default_slow_confirm")]
    pub slow_confirm_sec: u64,
    /// 启动宽限期（秒）。默认 120。
    ///
    /// 从本模块拉起子进程的 `started_at` 起算，宽限期内探测失败视为「慢启动」，
    /// 保留句柄不树杀重启；超过宽限期仍探测失败才树杀旧进程。
    /// 为什么需要（2026-12-16）：memoria 冷启动 85–120s，硬编码的 120s 宽限期
    /// 刚好被保活轮次越过，导致保活树杀死循环（同日 01:09–09:15 重启 241 次）。
    /// 慢启动服务应配更大值（mem 建议 300），其他服务默认 120 行为不变。
    #[serde(default = "default_startup_grace_sec")]
    pub startup_grace_sec: u64,
}

/// 对外暴露的服务状态快照。
#[derive(Debug, Clone, Serialize)]
pub struct ServiceStatus {
    pub key: String,
    pub name: String,
    pub port: u16,
    /// 可用性（端口 + 健康路径），这是唯一可信的「在跑」判据。
    pub running: bool,
    /// 本模块拉起的进程 pid（跨代/外部启动时为 None）。
    pub pid: Option<u32>,
    /// 本模块拉起且进程仍存活。
    pub managed_alive: bool,
    pub uptime_sec: u64,
    pub fail_count: u32,
    pub last_error: String,
    pub restart: String,
}

/// 单次健康探测结果（2026-12-16）。
///
/// `probe()` 的 bool 语义不变，仅看 [`ProbeOutcome::healthy`]；带原因的结果
/// 只入日志，用来区分「端口未监听 / HTTP 超时 / 状态码不符 / HTTP 传输错误」。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProbeOutcome {
    /// 期望状态码命中（或 health 为空且端口在听）
    Healthy,
    /// fallback_port 回退命中：端口在听，健康路径未按期望应答
    HealthyFallback,
    /// 端口未监听
    PortClosed,
    /// 健康路径请求超时
    HttpTimeout,
    /// 健康路径返回状态码不符
    HttpStatus { got: u16, expect: u16 },
    /// 健康路径 HTTP 传输错误
    HttpTransport(String),
}

impl ProbeOutcome {
    fn healthy(&self) -> bool {
        matches!(self, ProbeOutcome::Healthy | ProbeOutcome::HealthyFallback)
    }

    fn reason(&self) -> String {
        match self {
            ProbeOutcome::Healthy => "ok".to_string(),
            ProbeOutcome::HealthyFallback => "fallback_port 回退命中（端口在听）".to_string(),
            ProbeOutcome::PortClosed => "端口未监听".to_string(),
            ProbeOutcome::HttpTimeout => "HTTP 超时".to_string(),
            ProbeOutcome::HttpStatus { got, expect } => {
                format!("HTTP 状态码不符（got={got}, expect={expect}）")
            }
            ProbeOutcome::HttpTransport(e) => format!("HTTP 传输错误（{e}）"),
        }
    }
}

/// 单服务的运行时状态。
#[derive(Default)]
struct Runtime {
    child: Option<Child>,
    started_at: Option<Instant>,
    fail_count: u32,
    last_error: String,
    /// 本次拉起子进程使用的日志文件路径（`tick()` 超限告警用）。
    log_path: Option<PathBuf>,
    /// 本进程生命周期内是否已发过日志超限 WARN（只告警一次）。
    log_over_limit_warned: bool,
}

/// 被管服务日志目录候选（优先级与 `bootstrap.rs::resolve_log_file_path` 一致）：
/// `AGENT_CORE_LOG_FILE`（目录；若为文件取其父目录）> 当前工作目录 > exe 同目录。
fn service_log_dir_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(p) = std::env::var("AGENT_CORE_LOG_FILE") {
        let p = PathBuf::from(p);
        if p.is_dir() {
            out.push(p);
        } else if p.extension().is_some() {
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    out.push(parent.to_path_buf());
                }
            }
        } else {
            out.push(p);
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        out.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            out.push(dir.to_path_buf());
        }
    }
    out
}

fn sanitize_log_key(key: &str) -> String {
    let s: String = key
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() {
        "service".to_string()
    } else {
        s
    }
}

/// 分卷序号最大位数（`YYYY-MM-DD.<n>.log` 的 n）。
const SVC_LOG_SEQ_MAX_DIGITS: usize = 9;

/// 严格日期段：恰好 10 字节 `DDDD-DD-DD` 且所有数字位均为 ASCII 数字
/// （chrono 的日期解析对不补零/前导空白/正负号宽容，不能单独作为文件名合法性依据）。
fn is_exact_date_segment(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[0..4].iter().all(|c| c.is_ascii_digit())
        && b[4] == b'-'
        && b[5..7].iter().all(|c| c.is_ascii_digit())
        && b[7] == b'-'
        && b[8..10].iter().all(|c| c.is_ascii_digit())
}

/// 符号链接或 Windows 重解析点（日志清理/截断一律跳过）。
#[cfg(windows)]
fn is_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_type().is_symlink() || (meta.file_attributes() & 0x400) != 0
}

/// 符号链接（日志清理/截断一律跳过）。
#[cfg(not(windows))]
fn is_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// 清理该服务超过保留期的日志文件：同目录 `svc_<key>_*.log` 中 mtime 早于 7 天的文件。
/// 活跃文件 mtime 一直在刷新，天然不会被删。
fn prune_old_svc_logs(dir: &Path, log_key: &str) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let Some(cutoff) = std::time::SystemTime::now().checked_sub(Duration::from_secs(
        (SVC_LOG_RETENTION_DAYS.max(0) as u64) * 24 * 60 * 60,
    )) else {
        return;
    };
    let prefix = format!("svc_{log_key}_");
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(rest) = name
            .strip_prefix(&prefix)
            .and_then(|r| r.strip_suffix(".log"))
        else {
            continue;
        };
        // 严格匹配本模块命名：`YYYY-MM-DD.log` 或 `YYYY-MM-DD.<n>.log`，日期段
        // 恰好 10 字节 `DDDD-DD-DD`（纯 ASCII 数字）且可解析，分卷序号非空、
        // 纯 ASCII 数字且不超过 9 位。chrono 本身对不补零/前导空白/正负号宽容，
        // 不能单独作准；只做裸前缀匹配会误删 `svc_mem_old_2026-01-01.log`。
        let valid_date = |date: &str| {
            is_exact_date_segment(date)
                && chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d").is_ok()
        };
        let valid_name = match rest.split_once('.') {
            None => valid_date(rest),
            Some((date, n)) => {
                valid_date(date)
                    && !n.is_empty()
                    && n.len() <= SVC_LOG_SEQ_MAX_DIGITS
                    && n.bytes().all(|b| b.is_ascii_digit())
            }
        };
        if !valid_name {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() || is_reparse_or_symlink(&meta) {
            continue;
        }
        if meta.modified().map(|t| t < cutoff).unwrap_or(false) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// 选定本次拉起的日志文件：当天基础文件未达上限就用它，否则从 `.1.log` 起
/// 取第一个未达上限的 `.n.log`（n 递增），保证每次拉起边界单文件大小有界。
fn pick_svc_log_path(dir: &Path, log_key: &str, today: &str, max_bytes: u64) -> PathBuf {
    let full = |p: &Path| {
        std::fs::metadata(p)
            .map(|m| m.len() >= max_bytes)
            .unwrap_or(false)
    };
    let base = dir.join(format!("svc_{log_key}_{today}.log"));
    if !full(&base) {
        return base;
    }
    let mut n: u32 = 1;
    loop {
        let p = dir.join(format!("svc_{log_key}_{today}.{n}.log"));
        if !full(&p) {
            return p;
        }
        n = n.saturating_add(1);
    }
}

/// 运行期日志硬上限：文件大小达到 `hard_cap` 时以写权限打开并 `set_len(0)`
/// 原地清空，返回是否清空；未达上限或打开/截断失败返回 false。
///
/// 为什么可以原地清空：子进程拿到的 stdout/stderr 是追加模式打开的日志文件
/// 句柄的复制，写入始终落在当前文件末尾；清空后后续写入仍落在文件末尾。
fn enforce_svc_log_hard_cap(path: &Path, hard_cap: u64) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_file() || is_reparse_or_symlink(&meta) {
        return false;
    }
    if meta.len() < hard_cap {
        return false;
    }
    match std::fs::OpenOptions::new().write(true).open(path) {
        Ok(file) => file.set_len(0).is_ok(),
        Err(_) => false,
    }
}

/// 给子进程的 stdout/stderr 接上日志文件句柄（追加写、文件句柄直连、不经 agent-core 中转）。
///
/// 为什么不能用管道 + 排空线程：被管服务被刻意设计成 agent-core 重启不带走
/// （见 `CREATE_BREAKAWAY_FROM_JOB` 注释）。agent-core 一退出管道读端即关闭，
/// 子进程下次写 stdout/stderr 会失败（Rust `tracing_subscriber`/`println!` 等直接
/// panic，退出码 120）。文件句柄由子进程直接持有，父进程退出不影响写入。
///
/// 日志生命周期：拉起时按 [`SVC_LOG_MAX_BYTES`]（16 MiB）分卷；运行期由
/// [`ServiceManager::tick`] 检查，达到 [`SVC_LOG_HARD_CAP_BYTES`]（64 MiB）即
/// 原地清空（30 秒粒度，期间可能超出上限）；保留 7 天，过期清理在下次拉起时执行。
///
/// 按候选目录顺序找首个可打开的位置，并先清理该服务过期日志。全部失败时
/// 回退 `Stdio::null()` 并打一条 WARN——日志问题绝不能阻塞服务启动。
fn attach_service_log_file(
    cmd: &mut Command,
    key: &str,
    dirs: &[PathBuf],
    today: &str,
    max_bytes: u64,
) -> Option<PathBuf> {
    let log_key = sanitize_log_key(key);
    for dir in dirs {
        if std::fs::create_dir_all(dir).is_err() {
            continue;
        }
        prune_old_svc_logs(dir, &log_key);
        let path = pick_svc_log_path(dir, &log_key, today, max_bytes);
        let file = match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            Ok(f) => f,
            Err(e) => {
                tracing::warn!(
                    target: "agent.services",
                    "被管服务 {} 日志文件 {} 打开失败: {e}，尝试下一候选目录",
                    key, path.display()
                );
                continue;
            }
        };
        let stderr_file = match file.try_clone() {
            Ok(f) => f,
            Err(e) => {
                tracing::warn!(
                    target: "agent.services",
                    "被管服务 {} 日志文件 {} 句柄复制失败: {e}，尝试下一候选目录",
                    key, path.display()
                );
                continue;
            }
        };
        cmd.stdout(Stdio::from(file))
            .stderr(Stdio::from(stderr_file));
        return Some(path);
    }
    tracing::warn!(
        target: "agent.services",
        "被管服务 {} 日志文件打开失败（候选目录均不可用），子进程输出将丢弃",
        key
    );
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    None
}

/// 服务编排器。克隆成本低（内部 Arc），可放进 `AppState` 共享。
#[derive(Clone)]
pub struct ServiceManager {
    configs: Vec<ServiceConfig>,
    rt: std::sync::Arc<Mutex<HashMap<String, Runtime>>>,
    /// 停机接口客户端（`stop_path` POST）：保留改动前的 3s 超时，stop() 行为不变。
    http: reqwest::Client,
    /// 健康探测客户端：client 级不设超时，逐请求超时按服务配置落实（2026-11-25）。
    probe_http: reqwest::Client,
}

impl ServiceManager {
    pub fn new(configs: Vec<ServiceConfig>) -> Self {
        // 停机用：维持改动前的 3s 全局超时（stop_path 不参与保活判据，行为不动）。
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            // 健康探测只打本机回环，禁跳转、禁代理
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default();
        // 探测用：**不设** client 级超时——改动前所有服务共用一个 3s 判据，
        // 「进程活着但应答慢」与「进程卡死」区分不了（2026-11-25 误杀根因）。
        // 每个服务的超时 = ServiceConfig::probe_timeout_sec，由 probe_with_timeout
        // 用 tokio::time::timeout 逐请求落实。
        let probe_http = reqwest::Client::builder()
            // 健康探测只打本机回环，禁跳转、禁代理
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default();
        Self {
            configs,
            rt: std::sync::Arc::new(Mutex::new(HashMap::new())),
            http,
            probe_http,
        }
    }

    /// 配置里的服务数量（0 表示编排未启用，热路径应零行为变化）。
    pub fn len(&self) -> usize {
        self.configs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.configs.is_empty()
    }

    fn cfg(&self, key: &str) -> Option<&ServiceConfig> {
        self.configs.iter().find(|c| c.key == key)
    }

    /// 端口是否在监听。同步、无 IO 阻塞风险（connect_timeout 200ms）。
    fn port_open(&self, port: u16) -> bool {
        use std::net::{SocketAddr, TcpStream};
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok()
    }

    /// 可用性判定：端口 + 健康路径（含 fallback_port 语义）。
    /// HTTP 阶段超时取该服务配置的 `probe_timeout_sec`。
    async fn probe(&self, c: &ServiceConfig) -> bool {
        self.probe_outcome(c).await.healthy()
    }

    /// 同 [`probe`](Self::probe)，但返回带失败原因的探测结果（仅日志观测用）。
    async fn probe_outcome(&self, c: &ServiceConfig) -> ProbeOutcome {
        self.probe_with_timeout(c, c.probe_timeout_sec).await
    }

    /// 同 [`probe`](Self::probe)，但 HTTP 超时由调用方给定（慢确认用更长的超时）。
    ///
    /// 超时与传输错误走同一 fallback 分支，成功判据（状态码 / fallback_port）
    /// 与改动前逐字一致——只是「多久算超时」从全局 3s 变成按服务配置。
    async fn probe_with_timeout(&self, c: &ServiceConfig, timeout_sec: u64) -> ProbeOutcome {
        if !self.port_open(c.port) {
            return ProbeOutcome::PortClosed;
        }
        if c.health.is_empty() {
            return ProbeOutcome::Healthy;
        }
        let url = format!("http://127.0.0.1:{}{}", c.port, c.health);
        // client 级不设超时，逐请求用 tokio::time::timeout 落实「这个服务的」超时
        // （2026-11-25：reqwest 的 client timeout 是全局的，无法按服务区分
        // 「进程活着但应答慢」与「进程卡死」，正是误杀根因）。
        let send = self.probe_http.get(&url).send();
        // 下限 1 秒：配置误写 0 时，带 health 路径的探测会「立即超时」恒失败
        // （有慢确认兜底不会误杀，但每轮都要白等一次慢确认）。
        let res = match tokio::time::timeout(Duration::from_secs(timeout_sec.max(1)), send).await {
            Ok(r) => r,
            // 超时与传输错误同语义：只有显式 fallback 才认定正常
            Err(_) => {
                return if c.fallback_port && self.port_open(c.port) {
                    ProbeOutcome::HealthyFallback
                } else {
                    ProbeOutcome::HttpTimeout
                };
            }
        };
        match res {
            Ok(r) => {
                let got = r.status().as_u16();
                if got == c.expect {
                    ProbeOutcome::Healthy
                } else if c.fallback_port && got == 404 {
                    // 404 且配置允许回退：端口在听即认为在跑（老版本健康路径未实现）
                    ProbeOutcome::HealthyFallback
                } else {
                    ProbeOutcome::HttpStatus {
                        got,
                        expect: c.expect,
                    }
                }
            }
            // 端口在听但 HTTP 栈异常：只有显式 fallback 才认定正常
            Err(e) => {
                if c.fallback_port && self.port_open(c.port) {
                    ProbeOutcome::HealthyFallback
                } else {
                    ProbeOutcome::HttpTransport(e.to_string())
                }
            }
        }
    }

    /// 「慢确认」探测：用服务配置的 `slow_confirm_sec` 超时再探一次。
    ///
    /// 与 [`probe`](Self::probe) 的成功判据完全相同，只是超时更长——
    /// 树杀旧进程前的最后一道闸（2026-11-25：区分「活着但慢」与「卡死」）。
    async fn slow_confirm(&self, c: &ServiceConfig) -> bool {
        self.probe_with_timeout(c, c.slow_confirm_sec)
            .await
            .healthy()
    }

    /// 启动一个服务。已在跑则直接返回其外部 pid 语义（不重复起）。
    pub async fn start(&self, key: &str) -> Result<String, String> {
        let c = self.cfg(key).ok_or_else(|| format!("未知服务: {key}"))?;
        let initial_outcome = self.probe_outcome(c).await;
        if initial_outcome.healthy() {
            return Ok(format!("{} 已在运行（端口 {}）", c.name, c.port));
        }
        let initial_reason = initial_outcome.reason();

        // ── 慢确认（2026-11-25）：探测失败不等于进程卡死 ──
        // 探测失败有三种可能：真卡死、还没起来、**活着但应答慢**。
        // dashboard 的 /health 要走 WMI 扫全机进程，机器忙时经常超过 3s——
        // 2026-11-25 10:48 与 11-23 两次，活进程因此被树杀重启、同事页面瞬断。
        // 所以探测失败后一律先用更长的 slow_confirm_sec 再探一次：成功则说明
        // 服务只是慢不是死，不杀不重启也不重复拉起；失败才落到下方原有逻辑。
        //
        // 为什么不限「手里有存活句柄」：本模块拉起的进程之外还有外部实例
        // （如旧看护脚本拉起的 memoria），它们没有句柄——探测超时若不拦，
        // 下方会直接再 spawn 一个重复进程。端口没开时 slow_confirm 立即返回
        // false，不会拖慢真正宕机时的拉起。
        //
        // 句柄在慢确认期间仍留在槽里（不 take）：成功路径天然没有
        // 「取出来又放回」的并发窗口，下方原有实现一字未改。
        if self.slow_confirm(c).await {
            // 慢确认成功：进程活着只是慢，不杀不重启，清零该服务失败计数
            {
                let mut rt = self.rt.lock().await;
                if let Some(slot) = rt.get_mut(key) {
                    slot.fail_count = 0;
                }
            }
            tracing::warn!(
                target: "agent.services",
                "服务 {} 探测超时但 {} 秒内慢确认成功，不重启",
                c.name, c.slow_confirm_sec
            );
            return Ok(format!(
                "{} 探测超时但 {} 秒内慢确认成功，不重启",
                c.name, c.slow_confirm_sec
            ));
        }

        // 修复泄漏（2026-11-03）：probe 失败但旧子进程可能还活着（卡死但占 CPU、
        // 不再监听端口）。此前走到下面直接覆盖 slot.child，把活句柄丢成孤儿——
        // 保活每轮重启就漏一个 pythonw，数天累积数十个。这里先树杀旧进程并
        // 回收句柄，再拉新。
        //
        // 宽限期：刚拉起还没来得及绑端口的服务是「慢启动」不是「卡死」，直接树杀
        // 会造成杀/起死循环（2026-11-03 二审意见）。超过 startup_grace_sec
        // （默认 120s）仍探测失败才动手。
        {
            let (old, fresh) = {
                let mut rt = self.rt.lock().await;
                match rt.get_mut(key) {
                    Some(s) => {
                        // 宽限期只保护「仍存活且未超时」的慢启动子进程：
                        // - spawn 失败残留的孤儿 started_at（child=None）不受保护，
                        //   否则无进程可管却拒绝重启（2026-11-03 三审）；
                        // - 拉起后立即退出的子进程不算慢启动（try_wait 返回
                        //   Ok(Some)），否则配了大宽限期时会白等满宽限期才重新拉起；
                        // - try_wait 出错视为存活未知，保守保持现状（仍算 fresh）。
                        let started_at = s.started_at;
                        let fresh = match s.child.as_mut() {
                            Some(ch) => {
                                let within_grace = started_at
                                    .map(|t| {
                                        t.elapsed() < Duration::from_secs(c.startup_grace_sec)
                                    })
                                    .unwrap_or(false);
                                within_grace && !matches!(ch.try_wait(), Ok(Some(_)))
                            }
                            None => false,
                        };
                        // 宽限期内不下手：句柄留在 slot，慢启动进程不失去管理
                        // （三审 HIGH 修：此前 take 后早退把句柄丢成孤儿）
                        if fresh {
                            (None, true)
                        } else {
                            (s.child.take(), false)
                        }
                    }
                    None => (None, false),
                }
            };
            if fresh {
                return Ok(format!(
                    "{} 启动宽限期内（<{}s），暂不重启（探测原因: {}）",
                    c.name, c.startup_grace_sec, initial_reason
                ));
            }
            if let Some(mut old) = old {
                // try_wait 出错视为存活未知：仍尝试树杀（对已退出 pid 是无害空操作）
                let alive_or_unknown = !matches!(old.try_wait(), Ok(Some(_)));
                if alive_or_unknown {
                    let pid = old.id();
                    tracing::warn!(
                        target: "agent.services",
                        "服务 {} 探测失败（原因: {}）但旧进程(pid={})存活或状态未知，树杀后重启",
                        c.name, initial_reason, pid
                    );
                    let task = tokio::task::spawn_blocking(move || {
                        crate::mcp_client::kill_pid(pid);
                        let _ = old.wait();
                    });
                    // kill_pid 失败（无权限/进程顽固）时 old.wait() 可能永不返回：
                    // 必须给 start() 出口，否则 tick 全量保活循环被卡死（三审）
                    if tokio::time::timeout(Duration::from_secs(10), task)
                        .await
                        .is_err()
                    {
                        tracing::warn!(
                            target: "agent.services",
                            "服务 {} 树杀后句柄回收超时（进程可能未被终止）",
                            c.name
                        );
                    }
                }
            }
        }

        // ── 计划任务型：用 schtasks /run 拉起 ──
        if !c.task_name.is_empty() {
            let out = Command::new("schtasks")
                .args(["/run", "/tn", &c.task_name])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|e| format!("schtasks /run {} 失败: {e}", c.task_name))?;
            if !out.success() {
                return Err(format!(
                    "schtasks /run {} 返回非零（任务不存在或无权限？）",
                    c.task_name
                ));
            }
            let mut last_outcome: Option<ProbeOutcome> = None;
            for _ in 0..40 {
                let outcome = self.probe_outcome(c).await;
                if outcome.healthy() {
                    return Ok(format!("{} 已启动（计划任务 {}）", c.name, c.task_name));
                }
                last_outcome = Some(outcome);
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            let reason = last_outcome
                .map(|o| o.reason())
                .unwrap_or_else(|| "未知".to_string());
            return Err(format!(
                "{} 计划任务已触发，但 20s 内端口 {} 未就绪（探测原因: {}）",
                c.name, c.port, reason
            ));
        }

        if !c.require_path.is_empty() && !Path::new(&c.require_path).exists() {
            return Err(format!("前置文件不存在: {}", c.require_path));
        }
        if c.exe.is_empty() {
            return Err(format!("{} 未配置 exe 也未配置 task_name", c.name));
        }

        let log_dirs = service_log_dir_candidates();
        let today = chrono::Local::now().format("%Y-%m-%d").to_string();
        let base_cmd = || {
            let mut cmd = Command::new(&c.exe);
            cmd.args(&c.args);
            if !c.cwd.is_empty() {
                cmd.current_dir(&c.cwd);
            }
            for (k, v) in &c.env {
                cmd.env(k, v);
            }
            cmd.stdin(Stdio::null());
            cmd
        };

        let mut cmd = base_cmd();
        // 子进程 stdout/stderr 直接写日志文件（文件句柄直连，不经 agent-core 中转：
        // agent-core 重启时管道读端关闭会让被管服务的下一次输出失败甚至崩溃）。
        let first_log_path =
            attach_service_log_file(&mut cmd, key, &log_dirs, &today, SVC_LOG_MAX_BYTES);
        #[cfg(windows)]
        {
            // 先尝试脱离父 Job（保证 agent-core 重启不带走被管服务）；
            // 若当前 Job 未允许 BREAKAWAY，CreateProcess 会失败，下面回退重试。
            cmd.creation_flags(
                DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
                    | CREATE_BREAKAWAY_FROM_JOB,
            );
        }

        let (child, log_path) = match cmd.spawn() {
            Ok(ch) => (ch, first_log_path),
            Err(first_err) => {
                #[cfg(windows)]
                {
                    tracing::warn!(
                        target: "agent.services",
                        "启动 {} 时无法脱离父 Job（{}），回退为普通脱离模式——\
                         若 agent-core 被强杀，该服务可能被一起收走",
                        c.name, first_err
                    );
                    // 回退：重建命令（Command 不能复用），去掉 BREAKAWAY
                    let mut c2 = base_cmd();
                    let p =
                        attach_service_log_file(&mut c2, key, &log_dirs, &today, SVC_LOG_MAX_BYTES);
                    c2.creation_flags(
                        DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
                    );
                    let ch = c2
                        .spawn()
                        .map_err(|e| format!("启动 {} 失败: {e}", c.name))?;
                    (ch, p)
                }
                #[cfg(not(windows))]
                {
                    return Err(format!("启动 {} 失败: {first_err}", c.name));
                }
            }
        };
        let pid = child.id();
        // 多余实例（duplicate 分支）的树杀 pid：须在锁块前捕获——锁块会以
        // Option::take 方式处置 child，之后不可再直用（三审借用修正）
        let dup_pid = pid;
        let mut child_opt = Some(child);

        let surplus = {
            let mut rt = self.rt.lock().await;
            let slot = rt.entry(key.to_string()).or_default();
            if slot.child.is_some() {
                // 并发 start 已登记活句柄（HTTP/tick/restart 三入口并发）：
                // 终止本次多余实例而不是覆盖，避免造出孤儿
                // （2026-11-03 二审：check-then-act 竞态补丁）
                child_opt.take()
            } else {
                slot.child = child_opt.take();
                slot.started_at = Some(Instant::now());
                slot.last_error.clear();
                slot.log_path = log_path;
                slot.log_over_limit_warned = false;
                None
            }
        };
        if let Some(mut dup) = surplus {
            // 锁下只做判定，阻塞的杀+回收放锁外（三审：wait 持全局锁会卡全部
            // start/stop/status）。树杀 kill_pid：多余实例同样带 worker 子进程，
            // 只杀本体会留孤儿；句柄在手 pid 不会被复用。
            let task = tokio::task::spawn_blocking(move || {
                crate::mcp_client::kill_pid(dup_pid);
                let _ = dup.wait();
            });
            let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
            return Ok(format!("{} 已由并发启动拉起（本次多余实例已终止）", c.name));
        }

        // 等端口就绪（最多 20s）：就绪才算启动成功，避免「假成功」后保活狂重试
        let mut last_outcome: Option<ProbeOutcome> = None;
        for _ in 0..40 {
            let outcome = self.probe_outcome(c).await;
            if outcome.healthy() {
                return Ok(format!("{} 已启动 pid={pid}", c.name));
            }
            last_outcome = Some(outcome);
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let reason = last_outcome
            .map(|o| o.reason())
            .unwrap_or_else(|| "未知".to_string());
        let mut rt = self.rt.lock().await;
        // 只报告子进程是否已退出（try_wait 回收僵尸），不改变重试节奏/判定
        let child_state = rt
            .get_mut(key)
            .and_then(|slot| slot.child.as_mut())
            .map(|ch| match ch.try_wait() {
                Ok(Some(_)) => "子进程已退出",
                Ok(None) => "子进程仍存活",
                Err(_) => "子进程状态未知",
            })
            .unwrap_or("无子进程句柄");
        let msg = format!(
            "{} 启动后 20s 内端口 {} 未就绪（探测原因: {}，{}）",
            c.name, c.port, reason, child_state
        );
        if let Some(slot) = rt.get_mut(key) {
            slot.last_error = msg.clone();
            slot.fail_count = slot.fail_count.saturating_add(1);
        }
        Err(msg)
    }

    /// 停止一个服务：优先走优雅停机接口，再退化为终止进程，最后按端口兜底。
    pub async fn stop(&self, key: &str) -> Result<String, String> {
        let c = self.cfg(key).ok_or_else(|| format!("未知服务: {key}"))?;

        // 0) 计划任务型：先结束任务。注意 schtasks /end 只结束任务实例，
        //    不保证杀掉已运行的进程，故后面仍要等端口释放。
        if !c.task_name.is_empty() {
            let _ = Command::new("schtasks")
                .args(["/end", "/tn", &c.task_name])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }

        // 1) 优雅停机（如 nvr_dl_service 的 /shutdown 需要先 DPSDK_Logout）
        if !c.stop_path.is_empty() {
            let url = format!("http://127.0.0.1:{}{}", c.port, c.stop_path);
            let _ = self.http.post(&url).send().await;
        }

        // 2) 终止本模块拉起的进程：先取出句柄并释放 rt 锁——阻塞的 taskkill/wait
        //    不能持有全局服务表锁（会卡住并发的 start/stop/status，2026-11-03 审查意见；
        //    与 start() 的「取句柄-放锁-再杀」模式保持一致）
        let mut killed = 0usize;
        let victim = {
            let mut rt = self.rt.lock().await;
            rt.get_mut(key).and_then(|slot| {
                slot.started_at = None;
                slot.log_path = None;
                slot.log_over_limit_warned = false;
                slot.child.take()
            })
        };
        if let Some(mut ch) = victim {
            // 先给它优雅退出的机会（锁外执行阻塞操作）
            let deadline = Instant::now() + Duration::from_secs(c.stop_timeout_sec);
            loop {
                match ch.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            // 树杀（taskkill /T /F）：pythonw 服务（dashboard/ox
                            // 等）常带 worker 子进程，只 kill 本体会把 worker
                            // 留成孤儿（2026-11-03 事故来源之一）。阻塞操作
                            // 放 spawn_blocking，避免占住执行器 worker。
                            let vpid = ch.id();
                            let task = tokio::task::spawn_blocking(move || {
                                crate::mcp_client::kill_pid(vpid);
                                let _ = ch.wait();
                            });
                            if let Err(je) = task.await {
                                tracing::warn!(
                                    target: "agent.services",
                                    "服务 {} 树杀阻塞任务未完成: {je}",
                                    c.name
                                );
                            }
                            killed += 1;
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(300)).await;
                    }
                    Err(_) => break,
                }
            }
        }

        // 3) 端口兜底：本模块没有句柄的实例（跨代/外部/迁移前的老进程）只能等；
        //    等不到就按端口找 PID 强杀。**这一步需要权限**——agent-core 以 LocalSystem
        //    运行，能杀掉托盘/普通令牌杀不掉的外部实例（这正是迁移后 restart 假成功
        //    的根因：老实例无句柄 → stop 杀不掉 → start 发现端口在听 → 报「已在运行」）。
        //    这些端口都是专用服务端口，误杀风险可控；可用 kill_by_port=false 关闭。
        for _ in 0..(c.stop_timeout_sec * 2) {
            if !self.port_open(c.port) {
                return Ok(format!("{} 已停止（终止 {killed} 个进程）", c.name));
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        if c.kill_by_port {
            // 并发 start 已登记新句柄 = 端口监听者是新拉起的实例，不能按端口强杀
            // （2026-11-03 三审：stop-vs-start check-then-act 窗口，netstat 复核
            // 只能发现监听者变化、发现不了合法新实例）
            let new_child_registered = {
                let rt = self.rt.lock().await;
                rt.get(key).map(|s| s.child.is_some()).unwrap_or(false)
            };
            if new_child_registered {
                return Err(format!(
                    "{} 检测到并发 start 已拉起新实例，跳过按端口强杀",
                    c.name
                ));
            }
            if let Some(pid) = Self::find_pid_by_port(c.port) {
                // netstat 快照可能过期（监听者刚退出/pid 被复用）：/T 树杀的误伤
                // 半径大，动手前复核一次监听者没变（2026-11-03 二审意见）。
                // 三种结局分开处理（三审）：监听者退出=stop 已生效，不该误报。
                // 同时保留这份复核快照的原始行供强杀前留痕，不再多跑一次 netstat。
                let mut netstat_line = String::new();
                match Self::find_pid_line_by_port(c.port) {
                    None if !self.port_open(c.port) => {
                        return Ok(format!("{} 已停止（监听者已退出）", c.name));
                    }
                    None => {
                        return Err(format!(
                            "{} 端口 {} 监听者复核失败（netstat 异常？），本轮不强杀",
                            c.name, c.port
                        ));
                    }
                    Some((cur, _)) if cur != pid => {
                        return Err(format!(
                            "{} 端口 {} 的监听者已变化（原 pid={pid}），本轮不强杀",
                            c.name, c.port
                        ));
                    }
                    Some((_, line)) => netstat_line = line,
                }
                // 动手前留痕：目标 PID、复核命中的 netstat 原始行（截断到 200 字符）、映像名尽力而为。
                // tasklist 仅尽力而为：2 秒超时 / JoinError 都记 unknown，确保本行 warn 不会因它挂住而丢失；
                // spawn_blocking 里的 tasklist 进程在超时后仍可能在后台活一会儿，可以接受。
                let image = tokio::time::timeout(
                    Duration::from_secs(2),
                    tokio::task::spawn_blocking(move || Self::tasklist_image_name(pid)),
                )
                .await
                .ok()
                .and_then(|r| r.ok())
                .flatten();
                tracing::warn!(
                    target: "agent.services",
                    "[kill] 按端口强杀准备: service={} pid={} port={} image={} netstat={}",
                    c.name,
                    pid,
                    c.port,
                    image.as_deref().unwrap_or("unknown"),
                    netstat_line.chars().take(200).collect::<String>()
                );
                // 复用 kill_pid（taskkill /T /F 树杀）：监听者可能带 worker 子进程，
                // 不带 /T 会把子进程留成孤儿。阻塞操作放 spawn_blocking（三审）。
                let _ = tokio::task::spawn_blocking(move || {
                    crate::mcp_client::kill_pid(pid);
                })
                .await;
                tracing::warn!(
                    target: "agent.services",
                    "服务 {} 无句柄，已按端口 {} 强杀 PID={}",
                    c.name, c.port, pid
                );
                let mut retries = 0usize;
                let mut closed = false;
                for i in 0..10 {
                    retries = i + 1;
                    if !self.port_open(c.port) {
                        closed = true;
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
                tracing::warn!(
                    target: "agent.services",
                    "[kill] 按端口强杀等待结果: service={} pid={} port={} retries={} port_closed={}",
                    c.name,
                    pid,
                    c.port,
                    retries,
                    closed
                );
                if closed {
                    return Ok(format!("{} 已停止（按端口强杀 PID={pid}）", c.name));
                }
            }
        }
        Err(format!(
            "{} 端口 {} 仍被占用（kill_by_port={}，未能终止监听者）",
            c.name, c.port, c.kill_by_port
        ))
    }

    /// 解析 `netstat -ano` 找监听指定端口的 PID，同时返回命中的原始行（供强杀前留痕）。
    ///
    /// 不用 `GetExtendedTcpTable`（要更多 FFI 与 unsafe），netstat 足够且可读性好。
    fn find_pid_line_by_port(port: u16) -> Option<(u32, String)> {
        let out = Command::new("netstat").args(["-ano"]).output().ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let needle = format!(":{port}");
        for line in text.lines() {
            if !line.contains("LISTENING") {
                continue;
            }
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 4 {
                continue;
            }
            // 本地地址列形如 0.0.0.0:8080 / [::]:8080 / 127.0.0.1:9753
            let local = cols[1];
            if !local.ends_with(&needle) {
                continue;
            }
            if let Ok(pid) = cols[cols.len() - 1].parse::<u32>() {
                return Some((pid, line.trim().to_string()));
            }
        }
        None
    }

    fn find_pid_by_port(port: u16) -> Option<u32> {
        Self::find_pid_line_by_port(port).map(|(pid, _)| pid)
    }

    /// 尽力而为取目标 PID 的映像名；拿不到就返回 None，不影响强杀流程。
    fn tasklist_image_name(pid: u32) -> Option<String> {
        let out = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let first = text.lines().next()?.trim();
        // CSV 命中行以引号包住映像名；"INFO: ..." / 本地化无匹配提示都不以引号开头。
        if !first.starts_with('"') {
            return None;
        }
        let name = first.split(',').next()?.trim_matches('"');
        if name.is_empty() {
            return None;
        }
        Some(name.to_string())
    }

    /// 重启。
    ///
    /// 注意：**stop 失败必须直接返回错误**。早期版本写成 `let _ = self.stop(...)`
    /// 忽略失败，导致「老实例无句柄、杀不掉 → 端口还在 → start 探测到就在跑 →
    /// 返回『已在运行』」的**假成功**（2026-10-22 实测：调 ox restart 返回 ok=true
    /// 但其实什么都没重启）。这种假成功比报错更糟，因为它会让人以为操作生效了。
    pub async fn restart(&self, key: &str) -> Result<String, String> {
        if let Err(e) = self.stop(key).await {
            return Err(format!("重启中止（停止阶段失败）: {e}"));
        }
        self.start(key).await
    }

    /// 全量状态快照。
    ///
    /// 注意：`probe` 是异步 IO，**不能**在持有状态锁时 await（会钉住整个表）。
    /// 故先持锁收集运行时字段、立即释放，再逐个做网络探测。
    pub async fn status(&self) -> Vec<ServiceStatus> {
        let mut rows = Vec::with_capacity(self.configs.len());
        {
            let mut rt = self.rt.lock().await;
            for c in &self.configs {
                let (pid, alive, uptime, fails, err) = match rt.get_mut(&c.key) {
                    Some(s) => {
                        // try_wait 需要 &mut Child；这里持有的是 &mut HashMap，正好可用。
                        // 比 OpenProcess 探活更准：能立刻回收僵尸句柄。
                        let alive = s
                            .child
                            .as_mut()
                            .map(|ch| matches!(ch.try_wait(), Ok(None)))
                            .unwrap_or(false);
                        (
                            s.child.as_ref().map(|ch| ch.id()),
                            alive,
                            s.started_at.map(|t| t.elapsed().as_secs()).unwrap_or(0),
                            s.fail_count,
                            s.last_error.clone(),
                        )
                    }
                    None => (None, false, 0, 0, String::new()),
                };
                rows.push((c.clone(), pid, alive, uptime, fails, err));
            }
        }
        let mut out = Vec::with_capacity(rows.len());
        for (c, pid, alive, uptime, fails, err) in rows {
            out.push(ServiceStatus {
                key: c.key.clone(),
                name: if c.name.is_empty() {
                    c.key.clone()
                } else {
                    c.name.clone()
                },
                port: c.port,
                running: self.probe(&c).await,
                pid,
                managed_alive: alive,
                uptime_sec: uptime,
                fail_count: fails,
                last_error: err,
                restart: c.restart.clone(),
            });
        }
        out
    }

    /// 保活一轮：对 `restart != "off"` 且探测失败的服务的按策略拉起。
    /// 返回本轮执行的动作（供日志/审计）。
    pub async fn tick(&self) -> Vec<String> {
        self.tick_with_log_cap(SVC_LOG_HARD_CAP_BYTES).await
    }

    /// 同 [`tick`](Self::tick)，但运行期日志硬上限由调用方给定（单测可调小，
    /// 不改变生产默认值）。
    async fn tick_with_log_cap(&self, log_hard_cap: u64) -> Vec<String> {
        // 运行期日志硬上限独立巡检：不区分重启策略与探活结果，先对所有
        // 挂着 log_path 的 slot 检查一遍。锁内只收集 (key, 服务名, log_path, 已告警)，
        // 锁外做文件系统操作，最后用一次短锁回写告警标志（按采集时的 log_path 核对，
        // 路径已被并发替换则不写）。
        let log_slots: Vec<(String, String, PathBuf, bool)> = {
            let rt = self.rt.lock().await;
            rt.iter()
                .filter_map(|(key, slot)| {
                    let path = slot.log_path.clone()?;
                    let name = self
                        .configs
                        .iter()
                        .find(|c| &c.key == key)
                        .map(|c| {
                            if c.name.is_empty() {
                                c.key.clone()
                            } else {
                                c.name.clone()
                            }
                        })
                        .unwrap_or_else(|| key.clone());
                    Some((key.clone(), name, path, slot.log_over_limit_warned))
                })
                .collect()
        };
        let mut flag_updates: Vec<(String, PathBuf, bool)> = Vec::new();
        for (key, name, path, warned) in log_slots {
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_file() || is_reparse_or_symlink(&meta) {
                continue;
            }
            if meta.len() >= log_hard_cap {
                // 运行期硬上限：达到即原地清空，并复位软上限告警标志，
                // 这样再次涨到软上限时还能重新告警。
                if enforce_svc_log_hard_cap(&path, log_hard_cap) {
                    flag_updates.push((key, path.clone(), false));
                    tracing::warn!(
                        target: "agent.services",
                        "服务 {} 日志 {} 达到运行期硬上限（{} 字节），已原地清空；再次达到软上限会重新告警",
                        name, path.display(), log_hard_cap
                    );
                } else {
                    tracing::warn!(
                        target: "agent.services",
                        "服务 {} 日志 {} 达到运行期硬上限（{} 字节），原地清空失败（打开或截断失败）",
                        name, path.display(), log_hard_cap
                    );
                }
            } else if !warned && meta.len() >= SVC_LOG_MAX_BYTES {
                // 软上限只告警一次（不截断）：运行期到硬上限才清空，
                // 下次拉起会换用 `.n.log` 新分卷。
                flag_updates.push((key, path.clone(), true));
                tracing::warn!(
                    target: "agent.services",
                    "服务 {} 日志 {} 已达单文件软上限（{} 字节）；运行期达到硬上限（{} 字节）将由保活 tick 原地清空，下次拉起换用新文件",
                    name, path.display(), SVC_LOG_MAX_BYTES, log_hard_cap
                );
            }
        }
        if !flag_updates.is_empty() {
            let mut rt = self.rt.lock().await;
            for (key, path, warned) in flag_updates {
                if let Some(slot) = rt.get_mut(&key) {
                    // 采集与回写之间若并发 start/stop 重建了 slot（log_path 已被替换），
                    // 旧路径的结果不得写到新 slot 上，避免新日志漏一次软上限告警。
                    if slot.log_path.as_ref() == Some(&path) {
                        slot.log_over_limit_warned = warned;
                    }
                }
            }
        }
        let mut actions = Vec::new();
        for c in &self.configs {
            if c.restart == "off" {
                continue;
            }
            let outcome = self.probe_outcome(c).await;
            if outcome.healthy() {
                let mut rt = self.rt.lock().await;
                if let Some(slot) = rt.get_mut(&c.key) {
                    slot.fail_count = 0;
                }
                continue;
            }
            let probe_reason = outcome.reason();
            // 累计失败次数；on-failure 达到 keepalive_fails 轮才动手（默认 4 轮）
            let fails = {
                let mut rt = self.rt.lock().await;
                let slot = rt.entry(c.key.clone()).or_default();
                slot.fail_count = slot.fail_count.saturating_add(1);
                slot.fail_count
            };
            if c.restart == "on-failure" && fails < c.keepalive_fails {
                // 被防抖挡住：留一条可检索日志，事后能区分「在防抖」与「漏保活」
                tracing::info!(
                    target: "agent.services",
                    "服务 {} 保活防抖中：探测失败（原因: {}），连续失败 {} 轮 < 阈值 {}，本轮不动手",
                    c.name, probe_reason, fails, c.keepalive_fails
                );
                continue;
            }
            tracing::info!(
                target: "agent.services",
                "服务 {} 保活探测失败（原因: {}），连续失败 {} 轮，触发重启流程",
                c.name, probe_reason, fails
            );
            match self.start(&c.key).await {
                Ok(m) => actions.push(format!("[保活] {m}")),
                Err(e) => actions.push(format!("[保活失败] {e}")),
            }
        }
        actions
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(key: &str, port: u16) -> ServiceConfig {
        ServiceConfig {
            key: key.into(),
            name: key.into(),
            port,
            health: String::new(),
            expect: 200,
            fallback_port: false,
            exe: "noop".into(),
            task_name: String::new(),
            args: vec![],
            cwd: String::new(),
            require_path: String::new(),
            stop_timeout_sec: 1,
            restart: "off".into(),
            stop_path: String::new(),
            kill_by_port: true,
            env: HashMap::new(),
            probe_timeout_sec: 3,
            keepalive_fails: 4,
            slow_confirm_sec: 10,
            startup_grace_sec: 120,
        }
    }

    /// 最小假 HTTP 服务：读到请求后等 `delay` 再回 200。
    /// `port`=0 表示由系统分配。返回 (实际端口, 接受循环句柄)。
    async fn spawn_fake_http(port: u16, delay: Duration) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .unwrap_or_else(|e| panic!("绑假服务端口 {port} 失败: {e}"));
        let actual = listener.local_addr().expect("读本地地址").port();
        let handle = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                // 每连接一个任务：慢应答不能堵住接受循环（真实服务也是这样）
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(delay).await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });
        (actual, handle)
    }

    /// 预留一个「此刻无人监听」的端口：绑上拿到端口号后立刻放开。
    fn closed_port() -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("绑临时端口");
        let port = l.local_addr().expect("读本地地址").port();
        drop(l);
        port
    }

    #[tokio::test]
    async fn empty_manager_is_inert() {
        let m = ServiceManager::new(vec![]);
        assert!(m.is_empty());
        assert!(m.tick().await.is_empty());
        assert!(m.status().await.is_empty());
    }

    #[tokio::test]
    async fn unknown_key_errors() {
        let m = ServiceManager::new(vec![cfg("a", 1)]);
        assert!(m.start("nope").await.is_err());
        assert!(m.stop("nope").await.is_err());
        assert!(m.restart("nope").await.is_err());
    }

    #[tokio::test]
    async fn missing_require_path_refuses_start() {
        let mut c = cfg("x", 59999);
        c.exe = "definitely-not-exists-xyz".into();
        c.require_path = "C:/definitely/not/here/xyz.exe".into();
        let m = ServiceManager::new(vec![c]);
        let e = m.start("x").await.unwrap_err();
        assert!(e.contains("前置文件不存在"), "unexpected: {e}");
    }

    #[tokio::test]
    async fn status_reports_down_for_closed_port() {
        let m = ServiceManager::new(vec![cfg("dead", 59998)]);
        let s = m.status().await;
        assert_eq!(s.len(), 1);
        assert!(!s[0].running);
        assert_eq!(s[0].pid, None);
    }

    #[tokio::test]
    async fn tick_skips_off_policy() {
        let m = ServiceManager::new(vec![cfg("off", 59997)]); // restart="off"
        assert!(m.tick().await.is_empty());
    }

    /// 阈值防抖：on-failure 连续失败未达 keepalive_fails 时不动手。
    /// 端口无人监听 + exe 不存在 → 第 4 轮动手必然失败，动作带「保活失败」。
    #[tokio::test]
    async fn tick_debounces_until_keepalive_fails_threshold() {
        let _ = test_svc_log_dir();
        let mut c = cfg("deb", closed_port());
        c.restart = "on-failure".into();
        c.keepalive_fails = 4;
        c.exe = "definitely-not-exists-xyz".into();
        let m = ServiceManager::new(vec![c]);

        for i in 1..=3 {
            let actions = m.tick().await;
            assert!(
                actions.is_empty(),
                "第 {i} 轮应被防抖挡住，实际动作: {actions:?}"
            );
            let st = m.status().await;
            assert_eq!(
                st[0].fail_count, i,
                "第 {i} 轮后 fail_count 应累计到 {i}"
            );
        }

        let actions = m.tick().await;
        assert_eq!(actions.len(), 1, "第 4 轮应动手，实际: {actions:?}");
        assert!(
            actions[0].contains("[保活失败]"),
            "第 4 轮动作应为保活失败，实际: {}",
            actions[0]
        );
    }

    /// 慢确认成功：应答延迟 1.5s 超过 1s 探测超时，但落在 5s 慢确认内。
    #[tokio::test]
    async fn slow_confirm_succeeds_when_probe_times_out() {
        let (port, _server) = spawn_fake_http(0, Duration::from_millis(1500)).await;
        let mut c = cfg("slow", port);
        c.health = "/health".into();
        c.probe_timeout_sec = 1;
        c.slow_confirm_sec = 5;
        let probe_cfg = c.clone();
        let m = ServiceManager::new(vec![c]);

        assert!(!m.probe(&probe_cfg).await, "1s 探测应超时判失败");
        assert!(m.slow_confirm(&probe_cfg).await, "5s 慢确认应成功");
    }

    /// 慢确认失败：应答延迟 1.5s 超过 1s 慢确认超时，且不得等满应答时间。
    #[tokio::test]
    async fn slow_confirm_fails_when_response_exceeds_timeout() {
        let (port, _server) = spawn_fake_http(0, Duration::from_millis(1500)).await;
        let mut c = cfg("slowfail", port);
        c.health = "/health".into();
        c.probe_timeout_sec = 1;
        c.slow_confirm_sec = 1;
        let probe_cfg = c.clone();
        let m = ServiceManager::new(vec![c]);

        let t0 = Instant::now();
        assert!(
            !m.slow_confirm(&probe_cfg).await,
            "1.5s 应答超过 1s 慢确认，应判失败"
        );
        let elapsed = t0.elapsed();
        // 余量放宽到 1.9s（应答 1.5s）：若实现等满了应答，上面那条断言会先失败，
        // 这里只拦「明显超时后才返回」的回归，避免高负载机器上因调度抖动误报。
        assert!(
            elapsed < Duration::from_millis(1900),
            "应在约 1s 超时返回，不得等满 1.5s 应答，实际耗时 {elapsed:?}"
        );
    }

    /// 外部实例（本模块手里没有句柄，如旧看护脚本拉起的 memoria）慢但在运行：
    /// start() 不得再拉一个重复进程，应慢确认成功后直接返回。
    #[tokio::test]
    async fn start_does_not_spawn_duplicate_for_slow_external_instance() {
        let (port, _server) = spawn_fake_http(0, Duration::from_millis(1500)).await;
        let mut c = cfg("ext", port);
        c.health = "/health".into();
        c.probe_timeout_sec = 1;
        c.slow_confirm_sec = 5;
        // exe 指向不存在的路径：若没被慢确认拦住，下面会走到启动失败分支返回 Err
        c.exe = "definitely-not-exists-xyz".into();
        let m = ServiceManager::new(vec![c]);

        let msg = m
            .start("ext")
            .await
            .expect("慢确认成功应返回 Ok，不得尝试启动");
        assert!(msg.contains("慢确认"), "unexpected: {msg}");
        let st = m.status().await;
        assert!(st[0].pid.is_none(), "不应拉起新进程");
        assert_eq!(st[0].fail_count, 0, "慢确认成功应清零失败计数");
    }

    /// 平台无关的长存活假子进程（只睡觉、不监听端口）：用于验证宽限期是否树杀。
    fn sleeper_cmd() -> (String, Vec<String>) {
        #[cfg(windows)]
        {
            (
                "ping".to_string(),
                vec!["-n".to_string(), "120".to_string(), "127.0.0.1".to_string()],
            )
        }
        #[cfg(not(windows))]
        {
            ("sleep".to_string(), vec!["120".to_string()])
        }
    }

    /// 拉起后立即正常退出的真实哑进程（用于验证宽限期不能保护已退出的子进程）。
    fn immediate_exit_cmd() -> (String, Vec<String>) {
        #[cfg(windows)]
        {
            (
                "cmd".to_string(),
                vec!["/C".to_string(), "exit".to_string(), "0".to_string()],
            )
        }
        #[cfg(not(windows))]
        {
            ("sh".to_string(), vec!["-c".to_string(), "exit 0".to_string()])
        }
    }

    /// 通过 TOML 构造 ServiceConfig（不依赖 `startup_grace_sec` 字段，字段未实现前也能编译并跑成红灯）。
    fn cfg_sleeper_toml(key: &str, port: u16, grace: u64) -> ServiceConfig {
        let (exe, args) = sleeper_cmd();
        let args_toml = args
            .iter()
            .map(|a| format!("{a:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        let text = format!(
            "key = {key:?}\nname = {key:?}\nport = {port}\nhealth = \"\"\n\
             exe = {exe:?}\nargs = [{args_toml}]\nstop_timeout_sec = 1\n\
             restart = \"off\"\nprobe_timeout_sec = 1\nslow_confirm_sec = 1\n\
             startup_grace_sec = {grace}\n"
        );
        toml::from_str(&text).expect("ServiceConfig toml")
    }

    /// `delay` 后在指定端口起一个假监听，让 `start()` 的 20s 就绪轮询提前成功返回；
    /// 初始探测/慢确认发生在 delay 之前，仍看到端口关闭。
    fn bind_port_after(
        port: u16,
        delay: Duration,
    ) -> tokio::task::JoinHandle<tokio::net::TcpListener> {
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            loop {
                if let Ok(l) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
                    return l;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
    }

    /// 把服务日志目录指向临时目录，避免测试拉起的子进程日志落进仓库工作目录。
    fn test_svc_log_dir() -> PathBuf {
        static DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        DIR.get_or_init(|| {
            let d = std::env::temp_dir()
                .join(format!("agent_core_svc_logs_{}", std::process::id()));
            let _ = std::fs::create_dir_all(&d);
            std::env::set_var("AGENT_CORE_LOG_FILE", &d);
            d
        })
        .clone()
    }

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "agent_core_svc_log_{}_{}_{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).expect("create tmp dir");
        d
    }

    /// 真实 Dummy 进程命令：向 stdout/stderr 交错输出三行。
    fn stdout_stderr_dummy_cmd() -> (String, Vec<String>) {
        #[cfg(windows)]
        {
            (
                "cmd".to_string(),
                vec![
                    "/C".to_string(),
                    "echo svc-out-1 & echo svc-err-1 1>&2 & echo svc-out-2".to_string(),
                ],
            )
        }
        #[cfg(not(windows))]
        {
            (
                "sh".to_string(),
                vec![
                    "-c".to_string(),
                    "echo svc-out-1; echo svc-err-1 >&2; echo svc-out-2".to_string(),
                ],
            )
        }
    }

    fn echo_dummy_cmd() -> (String, Vec<String>) {
        #[cfg(windows)]
        {
            (
                "cmd".to_string(),
                vec!["/C".to_string(), "echo svc-log-line".to_string()],
            )
        }
        #[cfg(not(windows))]
        {
            (
                "sh".to_string(),
                vec!["-c".to_string(), "echo svc-log-line".to_string()],
            )
        }
    }

    /// 拉起真实 Dummy 进程：输出写进日志文件、stdout/stderr 交错追加不互相覆盖、
    /// 子进程句柄没有管道读端、拉起时清理早于 7 天的旧日志。
    #[tokio::test]
    async fn service_start_connects_child_stdio_to_log_file() {
        let dir = test_svc_log_dir();
        let key = format!("ilog{}", std::process::id());
        let today = chrono::Local::now().format("%Y-%m-%d").to_string();
        let old = dir.join(format!("svc_{key}_2000-01-01.log"));
        std::fs::write(&old, b"old").expect("write old log");
        let old_file = std::fs::OpenOptions::new()
            .write(true)
            .open(&old)
            .expect("open old log");
        old_file
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(8 * 24 * 60 * 60))
            .expect("set old mtime");
        drop(old_file);

        let port = closed_port();
        let mut c = cfg(&key, port);
        let (exe, args) = stdout_stderr_dummy_cmd();
        c.exe = exe;
        c.args = args;
        let m = ServiceManager::new(vec![c]);

        let binder = bind_port_after(port, Duration::from_millis(300));
        let msg = m.start(&key).await.expect("dummy service should start");
        assert!(msg.contains("已启动"), "unexpected: {msg}");
        let listener = binder.await.expect("binder task");
        drop(listener);

        {
            let rt = m.rt.lock().await;
            let child = rt
                .get(&key)
                .and_then(|s| s.child.as_ref())
                .expect("child handle registered");
            assert!(child.stdout.is_none(), "child.stdout must be None (no pipe)");
            assert!(child.stderr.is_none(), "child.stderr must be None (no pipe)");
        }

        let path = dir.join(format!("svc_{key}_{today}.log"));
        let mut content = String::new();
        for _ in 0..60 {
            if let Ok(bytes) = std::fs::read(&path) {
                content = String::from_utf8_lossy(&bytes).to_string();
                if content.contains("svc-out-2") {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = m.stop(&key).await;
        assert!(!old.exists(), "拉起时应清理超过 7 天的同服务旧日志");
        let o1 = content.find("svc-out-1").expect("stdout first line");
        let e1 = content.find("svc-err-1").expect("stderr line");
        let o2 = content.find("svc-out-2").expect("stdout second line");
        assert!(
            o1 < e1 && e1 < o2,
            "stdout/stderr should append interleaved without overwrite, got: {content:?}"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// 当天文件已达单文件上限时，本次拉起换用 `.1.log`，输出写进新文件。
    #[tokio::test]
    async fn service_start_rotates_to_dot_one_log_when_today_file_at_limit() {
        let dir = test_svc_log_dir();
        let key = format!("rlog{}", std::process::id());
        let today = chrono::Local::now().format("%Y-%m-%d").to_string();
        let base = dir.join(format!("svc_{key}_{today}.log"));
        let f = std::fs::File::create(&base).expect("create base log");
        f.set_len(SVC_LOG_MAX_BYTES).expect("size base log to limit");
        drop(f);

        let port = closed_port();
        let mut c = cfg(&key, port);
        let (exe, args) = echo_dummy_cmd();
        c.exe = exe;
        c.args = args;
        let m = ServiceManager::new(vec![c]);

        let binder = bind_port_after(port, Duration::from_millis(300));
        let msg = m.start(&key).await.expect("service should start");
        assert!(msg.contains("已启动"), "unexpected: {msg}");
        let listener = binder.await.expect("binder task");
        drop(listener);

        let rotated = dir.join(format!("svc_{key}_{today}.1.log"));
        let mut content = String::new();
        for _ in 0..60 {
            if let Ok(bytes) = std::fs::read(&rotated) {
                content = String::from_utf8_lossy(&bytes).to_string();
                if content.contains("svc-log-line") {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = m.stop(&key).await;
        let _ = std::fs::remove_file(&rotated);
        let _ = std::fs::remove_file(&base);
        assert!(
            content.contains("svc-log-line"),
            "rotated .1.log should capture output, got: {content:?}"
        );
    }

    #[test]
    fn pick_svc_log_path_rotates_to_first_under_limit_suffix() {
        let dir = unique_tmp_dir("rotate");
        let today = "2026-12-16";
        let base = dir.join(format!("svc_k_{today}.log"));
        std::fs::write(&base, b"12345").expect("write base");
        assert_eq!(
            pick_svc_log_path(&dir, "k", today, 5),
            dir.join(format!("svc_k_{today}.1.log")),
            "base 已满应换 .1.log"
        );
        std::fs::write(dir.join(format!("svc_k_{today}.1.log")), b"12345").expect("write .1");
        assert_eq!(
            pick_svc_log_path(&dir, "k", today, 5),
            dir.join(format!("svc_k_{today}.2.log")),
            ".1 也已满应换 .2.log"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_old_svc_logs_deletes_by_mtime_and_keeps_fresh() {
        let dir = unique_tmp_dir("prune");
        let old = dir.join("svc_k_2020-01-01.log");
        let old_rot = dir.join("svc_k_2026-12-16.1.log");
        let fresh = dir.join("svc_k_2026-12-16.log");
        let other = dir.join("svc_other_2020-01-01.log");
        for p in [&old, &old_rot, &fresh, &other] {
            std::fs::write(p, b"x").expect("write log");
        }
        let old_time = std::time::SystemTime::now() - Duration::from_secs(8 * 24 * 60 * 60);
        for p in [&old, &old_rot, &other] {
            let f = std::fs::OpenOptions::new()
                .write(true)
                .open(p)
                .expect("open log");
            f.set_modified(old_time).expect("set old mtime");
        }
        prune_old_svc_logs(&dir, "k");
        assert!(!old.exists(), "超过 7 天的同服务旧日志应被清理");
        assert!(!old_rot.exists(), "超过 7 天的同服务分卷日志应被清理");
        assert!(fresh.exists(), "未过期的新日志应保留");
        assert!(other.exists(), "其他服务的旧日志不得被清理");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// tick 对运行中的服务查一次日志大小：达到软上限（16 MiB）标记告警（每进程
    /// 生命周期一次）；未达运行期硬上限（64 MiB）时不截断日志文件。
    #[tokio::test]
    async fn tick_warns_once_when_running_service_log_reaches_limit() {
        let dir = unique_tmp_dir("tickwarn");
        let log = dir.join("svc_warn_2026-12-16.log");
        let f = std::fs::File::create(&log).expect("create log");
        f.set_len(SVC_LOG_MAX_BYTES).expect("size log to limit");
        drop(f);

        let (port, _server) = spawn_fake_http(0, Duration::ZERO).await;
        let mut c = cfg("warn", port);
        c.restart = "on-failure".into();
        let m = ServiceManager::new(vec![c]);
        {
            let mut rt = m.rt.lock().await;
            let mut slot = Runtime::default();
            slot.log_path = Some(log.clone());
            rt.insert("warn".into(), slot);
        }

        let actions = m.tick().await;
        assert!(actions.is_empty(), "running service should not restart: {actions:?}");
        {
            let rt = m.rt.lock().await;
            assert!(
                rt.get("warn").map(|s| s.log_over_limit_warned).unwrap_or(false),
                "达到上限的日志应标记已告警"
            );
        }
        assert_eq!(
            std::fs::metadata(&log).map(|m| m.len()).unwrap_or(0),
            SVC_LOG_MAX_BYTES,
            "未达运行期硬上限（64 MiB）不得截断日志文件"
        );

        let _ = m.tick().await;
        assert!(
            m.rt.lock().await.get("warn").unwrap().log_over_limit_warned,
            "同一进程生命周期内告警标志保持，不重复告警"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 候选目录不可写时回退 Stdio::null() 并打 WARN，服务命令照常拉起。
    #[test]
    fn attach_service_log_file_falls_back_to_null_and_command_still_spawns() {
        let dir = unique_tmp_dir("badlog");
        let blocker = dir.join("not_a_dir");
        std::fs::write(&blocker, b"x").expect("write blocker file");
        // blocker/child 无法 create_dir_all，候选目录全部不可用
        let bad_dirs = vec![blocker.join("child")];

        let (exe, args) = echo_dummy_cmd();
        let mut cmd = Command::new(exe);
        cmd.args(&args);
        let path = attach_service_log_file(&mut cmd, "bad", &bad_dirs, "2026-12-16", 1024);
        assert!(path.is_none(), "不可写候选目录应回退 None/null");
        let mut child = cmd.spawn().expect("fallback must not block spawn");
        assert!(
            child.stdout.is_none() && child.stderr.is_none(),
            "回退应使用 Stdio::null()"
        );
        let status = child.wait().expect("wait dummy child");
        assert!(status.success(), "dummy child should exit 0");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn probe_outcome_reports_distinct_reasons() {
        let closed = closed_port();
        let m = ServiceManager::new(vec![]);
        let mut c = cfg("p", closed);
        assert_eq!(m.probe_outcome(&c).await, ProbeOutcome::PortClosed);

        let (port, _srv) = spawn_fake_http(0, Duration::from_millis(1500)).await;
        c = cfg("p2", port);
        c.health = "/health".into();
        c.probe_timeout_sec = 1;
        assert_eq!(m.probe_outcome(&c).await, ProbeOutcome::HttpTimeout);

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind status server");
        let port2 = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 500 X\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });
        let mut c3 = cfg("p3", port2);
        c3.health = "/health".into();
        c3.probe_timeout_sec = 2;
        assert_eq!(
            m.probe_outcome(&c3).await,
            ProbeOutcome::HttpStatus {
                got: 500,
                expect: 200
            }
        );
    }

    /// 测试失败提前 panic 时兜底树杀已拉起的假子进程（避免残留 ping/sleep）。
    struct KillOnDrop(Option<u32>);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            if let Some(pid) = self.0.take() {
                crate::mcp_client::kill_pid(pid);
            }
        }
    }

    /// 配置形状：startup_grace_sec 默认 120（其他服务行为不变），可按服务覆盖。
    #[test]
    fn startup_grace_sec_defaults_to_120_and_is_configurable() {
        let c: ServiceConfig =
            toml::from_str("key = \"m\"\nport = 1\n").expect("minimal ServiceConfig toml");
        let v = serde_json::to_value(&c).expect("serialize ServiceConfig");
        assert_eq!(
            v.get("startup_grace_sec").and_then(|x| x.as_u64()),
            Some(120),
            "startup_grace_sec must default to 120"
        );

        let c2: ServiceConfig = toml::from_str(
            "key = \"m\"\nport = 1\nstartup_grace_sec = 300\n",
        )
        .expect("ServiceConfig toml with grace");
        let v2 = serde_json::to_value(&c2).expect("serialize ServiceConfig");
        assert_eq!(
            v2.get("startup_grace_sec").and_then(|x| x.as_u64()),
            Some(300),
            "startup_grace_sec must honor explicit config"
        );
    }

    /// 自定义宽限期内不得树杀：grace=30 时，刚拉起 1s 的未就绪子进程再次 start 应命中宽限期，
    /// 返回消息带配置值（<30s）且句柄保留、进程仍存活。
    #[tokio::test]
    async fn startup_grace_keeps_slow_starting_child_within_configured_window() {
        let _ = test_svc_log_dir();
        let port = closed_port();
        let c = cfg_sleeper_toml("gracehold", port, 30);
        let m = ServiceManager::new(vec![c]);

        let binder = bind_port_after(port, Duration::from_millis(600));
        let first = m.start("gracehold").await.expect("首次启动应成功");
        assert!(first.contains("已启动"), "unexpected first start: {first}");
        let mut guard = KillOnDrop(m.status().await[0].pid);
        let listener = binder.await.expect("binder task");
        drop(listener);

        let second = m
            .start("gracehold")
            .await
            .expect("宽限期内再次 start 应返回 Ok（不树杀）");
        assert!(
            second.contains("宽限期") && second.contains("<30s"),
            "应命中自定义 30s 宽限期并带出配置值，实际: {second}"
        );
        let st = m.status().await;
        assert!(st[0].managed_alive, "宽限期内子进程句柄应保留且存活");
        let _ = m.stop("gracehold").await;
        guard.0 = None;
    }

    /// 超过自定义宽限期（grace=1，默认 120 仍在宽限期内）才树杀旧进程并重启。
    #[tokio::test]
    async fn startup_grace_expiry_tree_kills_old_child_and_restarts() {
        let _ = test_svc_log_dir();
        let port = closed_port();
        let c = cfg_sleeper_toml("graceexp", port, 1);
        let m = ServiceManager::new(vec![c]);

        let binder = bind_port_after(port, Duration::from_millis(600));
        let first = m.start("graceexp").await.expect("首次启动应成功");
        assert!(first.contains("已启动"), "unexpected first start: {first}");
        let listener = binder.await.expect("binder task");
        drop(listener);
        let old_pid = m.status().await[0].pid.expect("首次启动应登记 pid");
        let mut guard = KillOnDrop(Some(old_pid));

        tokio::time::sleep(Duration::from_millis(1200)).await;
        let binder2 = bind_port_after(port, Duration::from_millis(500));
        let second = m
            .start("graceexp")
            .await
            .expect("超过 1s 宽限期后应树杀旧进程并重启（默认 120 不会）");
        assert!(
            second.contains("已启动"),
            "超过自定义宽限期应走到重启流程，实际: {second}"
        );
        let st = m.status().await;
        let new_pid = st[0].pid.expect("重启后应登记新 pid");
        guard.0 = Some(new_pid);
        assert_ne!(new_pid, old_pid, "旧进程应被树杀，pid 应变化");
        let listener2 = binder2.await.expect("binder2 task");
        drop(listener2);
        let _ = m.stop("graceexp").await;
        guard.0 = None;
    }

    // ── 缺口补齐：grace=0、ProbeOutcome 各分支、日志命名与清理边界 ──

    /// startup_grace_sec = 0：拉起后未就绪的子进程也立即失去宽限期保护
    /// （elapsed < 0 恒假），再次 start 直接树杀旧进程并重启。
    #[tokio::test]
    async fn startup_grace_zero_does_not_hold_slow_child() {
        let _ = test_svc_log_dir();
        let port = closed_port();
        let c = cfg_sleeper_toml("gracezero", port, 0);
        let m = ServiceManager::new(vec![c]);

        let binder = bind_port_after(port, Duration::from_millis(600));
        let first = m.start("gracezero").await.expect("首次启动应成功");
        assert!(first.contains("已启动"), "unexpected first start: {first}");
        let old_pid = m.status().await[0].pid.expect("首次启动应登记 pid");
        let mut guard = KillOnDrop(Some(old_pid));
        let listener = binder.await.expect("binder task");
        drop(listener);

        let binder2 = bind_port_after(port, Duration::from_millis(500));
        let second = m
            .start("gracezero")
            .await
            .expect("grace=0 不保留宽限期，应树杀旧进程并重启");
        assert!(
            second.contains("已启动") && !second.contains("宽限期"),
            "grace=0 时再次 start 应走重启而非宽限期，实际: {second}"
        );
        let st = m.status().await;
        let new_pid = st[0].pid.expect("重启后应登记新 pid");
        guard.0 = Some(new_pid);
        assert_ne!(new_pid, old_pid, "grace=0 旧进程应被树杀，pid 应变化");
        let listener2 = binder2.await.expect("binder2 task");
        drop(listener2);
        let _ = m.stop("gracezero").await;
        guard.0 = None;
    }

    /// 拉起后立即退出的子进程不算「慢启动」：宽限期很长也必须重新拉起，
    /// 不得返回「启动宽限期内…暂不重启」。
    #[tokio::test]
    async fn startup_grace_does_not_hold_already_exited_child() {
        let _ = test_svc_log_dir();
        let (exe, args) = immediate_exit_cmd();
        let port = closed_port();
        let mut c = cfg("graceexited", port);
        c.exe = exe;
        c.args = args;
        c.probe_timeout_sec = 1;
        c.slow_confirm_sec = 1;
        c.startup_grace_sec = 300;
        let m = ServiceManager::new(vec![c]);

        let binder = bind_port_after(port, Duration::from_millis(300));
        let first = m.start("graceexited").await.expect("首次启动应成功");
        assert!(first.contains("已启动"), "unexpected first start: {first}");
        let listener = binder.await.expect("binder task");
        drop(listener);
        let old_pid = m.status().await[0].pid.expect("首次启动应登记 pid");

        // 等哑进程退出（它立即 exit 0）
        tokio::time::sleep(Duration::from_millis(500)).await;
        // started_at 设为现在：仍在 300s 宽限期内
        {
            let mut rt = m.rt.lock().await;
            let slot = rt.get_mut("graceexited").expect("slot");
            slot.started_at = Some(Instant::now());
        }

        let binder2 = bind_port_after(port, Duration::from_millis(500));
        let second = tokio::time::timeout(Duration::from_secs(10), m.start("graceexited"))
            .await
            .expect("已退出的子进程应直接重新拉起，不得卡在宽限期判断")
            .expect("已退出子进程应重新拉起成功");
        assert!(
            second.contains("已启动") && !second.contains("宽限期"),
            "已退出子进程不算慢启动，应重新拉起而非命中宽限期，实际: {second}"
        );
        let listener2 = binder2.await.expect("binder2 task");
        drop(listener2);
        let new_pid = m.status().await[0].pid.expect("重新拉起后应登记新 pid");
        assert!(new_pid != 0, "新 pid 应有效");
        let _ = old_pid;
        let _ = m.stop("graceexited").await;
    }

    /// 同 spawn_fake_http，但可指定状态码并带 Connection: close（避免连接复用干扰）。
    async fn spawn_fake_http_status(
        status: u16,
        delay: Duration,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind fake status http");
        let actual = listener.local_addr().expect("读本地地址").port();
        let handle = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(delay).await;
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        (actual, handle)
    }

    #[tokio::test]
    async fn probe_outcome_matches_status_and_reports_status_mismatch() {
        let m = ServiceManager::new(vec![]);

        // health 为空 + 端口在听 → Healthy
        let (port, _srv) = spawn_fake_http_status(200, Duration::ZERO).await;
        let c_empty = cfg("phealthy", port);
        assert_eq!(m.probe_outcome(&c_empty).await, ProbeOutcome::Healthy);

        // 期望 200 实际 200 → Healthy
        let mut c_ok = cfg("pok200", port);
        c_ok.health = "/health".into();
        assert_eq!(m.probe_outcome(&c_ok).await, ProbeOutcome::Healthy);

        // 期望 204 实际 200 → HttpStatus { got: 200, expect: 204 }
        let mut c_mismatch = cfg("pmismatch", port);
        c_mismatch.health = "/health".into();
        c_mismatch.expect = 204;
        assert_eq!(
            m.probe_outcome(&c_mismatch).await,
            ProbeOutcome::HttpStatus {
                got: 200,
                expect: 204
            }
        );

        // fallback_port=true 时非 404 状态码仍是 HttpStatus（只有 404 触发回退）
        let (port500, _srv500) = spawn_fake_http_status(500, Duration::ZERO).await;
        let mut c_fb500 = cfg("pfb500", port500);
        c_fb500.health = "/health".into();
        c_fb500.fallback_port = true;
        assert_eq!(
            m.probe_outcome(&c_fb500).await,
            ProbeOutcome::HttpStatus {
                got: 500,
                expect: 200
            }
        );
    }

    #[tokio::test]
    async fn probe_outcome_fallback_port_404_is_healthy_fallback() {
        let m = ServiceManager::new(vec![]);
        let (port, _srv) = spawn_fake_http_status(404, Duration::ZERO).await;

        let mut c = cfg("pfb404", port);
        c.health = "/health".into();
        c.fallback_port = true;
        assert_eq!(m.probe_outcome(&c).await, ProbeOutcome::HealthyFallback);
        assert!(m.probe(&c).await, "fallback 404 counts as healthy");

        // fallback_port=false 时 404 是状态码不符，不算健康
        let mut c_off = cfg("pno404", port);
        c_off.health = "/health".into();
        c_off.fallback_port = false;
        assert_eq!(
            m.probe_outcome(&c_off).await,
            ProbeOutcome::HttpStatus {
                got: 404,
                expect: 200
            }
        );
    }

    #[tokio::test]
    async fn probe_outcome_fallback_port_timeout_is_healthy_fallback() {
        let m = ServiceManager::new(vec![]);
        let (port, _srv) = spawn_fake_http_status(200, Duration::from_millis(1500)).await;
        let mut c = cfg("pfbtimeout", port);
        c.health = "/health".into();
        c.probe_timeout_sec = 1;
        c.fallback_port = true;
        assert_eq!(m.probe_outcome(&c).await, ProbeOutcome::HealthyFallback);

        // fallback_port=false 的同一超时是 HttpTimeout
        let mut c_off = cfg("pnotimeout", port);
        c_off.health = "/health".into();
        c_off.probe_timeout_sec = 1;
        c_off.fallback_port = false;
        assert_eq!(m.probe_outcome(&c_off).await, ProbeOutcome::HttpTimeout);
    }

    /// 端口在听但对方只 accept 不应答（非 HTTP 服务）：探测超时判 HttpTimeout。
    #[tokio::test]
    async fn probe_outcome_non_http_listener_is_http_timeout() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind raw tcp");
        let port = listener.local_addr().expect("addr").port();
        let _hold = tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                held.push(sock); // 保持连接打开，不写任何响应
            }
        });
        let m = ServiceManager::new(vec![]);
        let mut c = cfg("prawtcp", port);
        c.health = "/health".into();
        c.probe_timeout_sec = 1;
        let t0 = Instant::now();
        assert_eq!(m.probe_outcome(&c).await, ProbeOutcome::HttpTimeout);
        assert!(
            t0.elapsed() < Duration::from_millis(2500),
            "probe should time out at ~1s, got {:?}",
            t0.elapsed()
        );
    }

    /// 端口在听但对方读完请求直接断开：HTTP 传输错误判 HttpTransport。
    #[tokio::test]
    async fn probe_outcome_connection_closed_without_response_is_http_transport() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind raw tcp");
        let port = listener.local_addr().expect("addr").port();
        let _server = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    drop(sock); // 不写响应直接关闭
                });
            }
        });
        let m = ServiceManager::new(vec![]);
        let mut c = cfg("pclose", port);
        c.health = "/health".into();
        c.probe_timeout_sec = 2;
        let out = m.probe_outcome(&c).await;
        assert!(
            matches!(out, ProbeOutcome::HttpTransport(_)),
            "closed-without-response must be HttpTransport, got {out:?}"
        );
    }

    #[test]
    fn sanitize_log_key_replaces_unsafe_chars() {
        assert_eq!(sanitize_log_key("mem"), "mem");
        assert_eq!(sanitize_log_key("Mem-v2_ok9"), "Mem-v2_ok9");
        assert_eq!(sanitize_log_key("a/b\\c"), "a_b_c");
        assert_eq!(sanitize_log_key("../evil"), "___evil");
        assert_eq!(sanitize_log_key("mem.v2"), "mem_v2");
        assert_eq!(sanitize_log_key("a b"), "a_b");
        assert_eq!(sanitize_log_key("服务"), "__");
        assert_eq!(sanitize_log_key(""), "service");
        // 路径分隔符与点号不得残留在日志文件名 key 中
        assert!(!sanitize_log_key("../evil").contains('/'));
        assert!(!sanitize_log_key("..\\evil").contains('\\'));
        assert!(!sanitize_log_key("a.b").contains('.'));
    }

    fn set_old_mtime(p: &std::path::Path) {
        let old_time = std::time::SystemTime::now() - Duration::from_secs(8 * 24 * 60 * 60);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let f = if p.is_dir() {
                std::fs::OpenOptions::new()
                    .access_mode(0x0100) // FILE_WRITE_ATTRIBUTES
                    .custom_flags(0x0200_0000) // FILE_FLAG_BACKUP_SEMANTICS
                    .open(p)
                    .expect("open dir for mtime")
            } else {
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(p)
                    .expect("open file for mtime")
            };
            f.set_modified(old_time).expect("set old mtime");
        }
        #[cfg(not(windows))]
        {
            let f = std::fs::File::open(p).expect("open for mtime");
            f.set_modified(old_time).expect("set old mtime");
        }
    }

    /// prune_old_svc_logs 只删 `svc_<key>_*.log` 普通文件：其他前缀、agentcore 日志、
    /// 同名目录、扩展名不符、新鲜文件都不碰。
    #[test]
    fn prune_old_svc_logs_ignores_unrelated_entries() {
        let dir = unique_tmp_dir("prunefilter");
        let old_match = dir.join("svc_k_2020-01-01.log");
        let old_similar_prefix = dir.join("svc_kx_2020-01-01.log");
        let old_agentcore = dir.join("agentcore_2020-01-01.log");
        let old_other = dir.join("other_2020-01-01.log");
        let old_wrong_ext = dir.join("svc_k_2020-01-01.txt");
        let same_name_dir = dir.join("svc_k_2021-01-01.log");
        let fresh = dir.join("svc_k_2026-12-16.1.log");
        for p in [
            &old_match,
            &old_similar_prefix,
            &old_agentcore,
            &old_other,
            &old_wrong_ext,
            &fresh,
        ] {
            std::fs::write(p, b"x").expect("write entry");
        }
        std::fs::create_dir_all(&same_name_dir).expect("create same-name dir");
        for p in [
            &old_match,
            &old_similar_prefix,
            &old_agentcore,
            &old_other,
            &old_wrong_ext,
            &same_name_dir,
        ] {
            set_old_mtime(p);
        }

        prune_old_svc_logs(&dir, "k");

        assert!(!old_match.exists(), "匹配前缀且过期应被清理");
        for keep in [
            &old_similar_prefix,
            &old_agentcore,
            &old_other,
            &old_wrong_ext,
            &same_name_dir,
            &fresh,
        ] {
            assert!(keep.exists(), "不得清理不匹配/目录/新鲜项: {}", keep.display());
        }
        assert!(same_name_dir.is_dir(), "同名目录必须仍是目录");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 日志清理必须严格匹配 `YYYY-MM-DD[.n].log`：key=mem 时
    /// `svc_mem_old_2026-01-01.log` 不是本服务命名的日志，过期也不得删。
    #[test]
    fn prune_old_svc_logs_requires_exact_date_suffix() {
        let dir = unique_tmp_dir("prunestrict");
        let keep_unrelated = dir.join("svc_mem_old_2026-01-01.log");
        let keep_bad_date = dir.join("svc_mem_2026-13-01.log");
        let keep_bare_suffix = dir.join("svc_mem_2026-01-01.foo.log");
        let del_base = dir.join("svc_mem_2026-01-01.log");
        let del_rot = dir.join("svc_mem_2026-01-01.3.log");
        for p in [
            &keep_unrelated,
            &keep_bad_date,
            &keep_bare_suffix,
            &del_base,
            &del_rot,
        ] {
            std::fs::write(p, b"x").expect("write entry");
            set_old_mtime(p);
        }
        prune_old_svc_logs(&dir, "mem");
        assert!(
            keep_unrelated.exists(),
            "非日期后缀的过期日志不得被删：{}",
            keep_unrelated.display()
        );
        assert!(keep_bad_date.exists(), "非法日期的过期日志不得被删");
        assert!(keep_bare_suffix.exists(), "非数字分卷后缀不得被删");
        assert!(!del_base.exists(), "YYYY-MM-DD.log 过期应被删");
        assert!(!del_rot.exists(), "YYYY-MM-DD.<n>.log 过期应被删");
        let _ = std::fs::remove_dir_all(&dir);
    }


    /// K（P3）：日期段必须恰好 10 字节 `DDDD-DD-DD`（纯 ASCII 数字），
    /// 分卷序号必须非空、纯 ASCII 数字且不超过 9 位；chrono 宽容格式不得放行。
    #[test]
    fn prune_old_svc_logs_rejects_noncanonical_dates_and_long_sequences() {
        let dir = unique_tmp_dir("prunestrict2");
        let keep = [
            dir.join("svc_mem_2026-1-1.log"),
            dir.join("svc_mem_2026-01-1.log"),
            dir.join("svc_mem_2026-1-01.log"),
            dir.join("svc_mem_ 2026-01-01.log"),
            dir.join("svc_mem_+2026-01-01.log"),
            dir.join("svc_mem_2026-01-01.1234567890.log"),
        ];
        let del = dir.join("svc_mem_2026-01-01.123456789.log");
        for p in keep.iter().chain(std::iter::once(&del)) {
            std::fs::write(p, b"x").expect("write log");
            set_old_mtime(p);
        }
        prune_old_svc_logs(&dir, "mem");
        for p in &keep {
            assert!(
                p.exists(),
                "非规范日期段或超长分卷序号不得被删: {}",
                p.display()
            );
        }
        assert!(!del.exists(), "规范日期段 + 9 位分卷序号过期应被删");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn try_create_file_symlink(target: &Path, link: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).is_ok()
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(target, link).is_ok()
        }
    }

    /// K（P3）：prune 与硬上限截断都跳过符号链接（Windows 含重解析点）。
    #[test]
    fn old_log_prune_and_hard_cap_skip_symlinks() {
        let dir = unique_tmp_dir("symlinklog");
        let target = dir.join("target.log");
        std::fs::write(&target, vec![b'x'; 64]).expect("write target");
        let old_link = dir.join("svc_k_2020-01-01.log");
        if !try_create_file_symlink(&target, &old_link) {
            eprintln!("skip: current environment cannot create file symlinks");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        set_old_mtime(&target);
        prune_old_svc_logs(&dir, "k");
        assert!(old_link.exists(), "符号链接日志不得被过期清理删除");

        let cap_link = dir.join("cap-link.log");
        assert!(
            try_create_file_symlink(&target, &cap_link),
            "second symlink creation should succeed"
        );
        assert!(
            !enforce_svc_log_hard_cap(&cap_link, 16),
            "硬上限截断不得跟随符号链接"
        );
        assert_eq!(
            std::fs::metadata(&target).map(|m| m.len()).unwrap_or(0),
            64,
            "符号链接指向的目标不得被截断"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 第一个候选目录不可用（无法创建 / 目标日志路径打不开）时改用第二个可写目录，
    /// 子进程输出落到第二个目录的日志文件。
    #[test]
    fn attach_service_log_file_uses_second_dir_when_first_unusable() {
        let dir = unique_tmp_dir("seconddir");

        // 场景 A：第一个候选目录无法创建（父路径是文件）
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"x").expect("write blocker");
        let bad = blocker.join("child");
        let good = dir.join("good");
        let (exe, args) = echo_dummy_cmd();
        let mut cmd = Command::new(exe);
        cmd.args(&args);
        let path = attach_service_log_file(
            &mut cmd,
            "svc",
            &[bad.clone(), good.clone()],
            "2026-12-16",
            1024,
        )
        .expect("second dir must be used when first dir cannot be created");
        assert!(
            path.starts_with(&good),
            "expected path under second dir, got: {}",
            path.display()
        );
        assert!(!bad.exists(), "first candidate must remain unusable");
        let mut child = cmd.spawn().expect("spawn echo dummy");
        assert!(child.wait().expect("wait echo dummy").success());
        let content = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            content.contains("svc-log-line"),
            "subprocess output must land in second dir log, got: {content:?}"
        );

        // 场景 B：第一个目录存在但目标日志路径打不开（同名目录占位）
        let bad2 = dir.join("bad2");
        std::fs::create_dir_all(&bad2).expect("create bad2");
        std::fs::create_dir_all(bad2.join("svc_k2_2026-12-16.log"))
            .expect("create blocking dir");
        let good2 = dir.join("good2");
        let (exe2, args2) = echo_dummy_cmd();
        let mut cmd2 = Command::new(exe2);
        cmd2.args(&args2);
        let path2 = attach_service_log_file(
            &mut cmd2,
            "k2",
            &[bad2.clone(), good2.clone()],
            "2026-12-16",
            1024,
        )
        .expect("second dir must be used when first log path cannot open");
        assert!(
            path2.starts_with(&good2),
            "expected path under good2, got: {}",
            path2.display()
        );
        let mut child2 = cmd2.spawn().expect("spawn echo dummy 2");
        assert!(child2.wait().expect("wait echo dummy 2").success());
        let content2 = std::fs::read_to_string(&path2).unwrap_or_default();
        assert!(
            content2.contains("svc-log-line"),
            "subprocess output must land in good2 log, got: {content2:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 运行期硬上限：达到上限的日志文件被原地清空为 0，且子进程持有的追加
    /// 句柄在清空后写入仍落在文件末尾（文件只含新写入的这一行）。
    #[test]
    fn enforce_svc_log_hard_cap_truncates_and_append_handle_keeps_writing() {
        use std::io::Write;
        let dir = unique_tmp_dir("hardcap");
        let path = dir.join("svc_cap_2026-12-16.log");
        // 模拟子进程 stdout/stderr：以追加模式打开并保持句柄
        let mut writer = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .expect("open append handle");
        let cap = 1024u64;
        writer
            .write_all(&vec![b'x'; cap as usize])
            .expect("write to cap");
        writer.flush().expect("flush to cap");
        assert_eq!(std::fs::metadata(&path).unwrap().len(), cap);

        assert!(
            enforce_svc_log_hard_cap(&path, cap),
            "文件大小达到上限应被清空并返回 true"
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            0,
            "原地清空后文件长度应为 0"
        );

        // 用之前已打开的追加句柄继续写：必须只含这一行
        writer
            .write_all(b"after-truncate\n")
            .expect("write after truncate");
        writer.flush().expect("flush after truncate");
        let content = std::fs::read_to_string(&path).expect("read log");
        assert_eq!(
            content, "after-truncate\n",
            "清空后经原追加句柄写入应只含新内容，实际: {content:?}"
        );
        assert!(
            !enforce_svc_log_hard_cap(&path, cap),
            "未达上限不得清空，应返回 false"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// tick 对探测健康的服务执行运行期硬上限：达到上限清空日志并复位
    /// log_over_limit_warned（随后再次涨到软上限可重新告警）。
    #[tokio::test]
    async fn tick_enforces_log_hard_cap_and_resets_over_limit_flag() {
        let dir = unique_tmp_dir("tickcap");
        let log = dir.join("svc_cap_2026-12-16.log");
        std::fs::write(&log, vec![b'x'; 64]).expect("write log");

        let (port, _server) = spawn_fake_http_status(200, Duration::ZERO).await;
        let mut c = cfg("tickcap", port);
        c.restart = "on-failure".into();
        let m = ServiceManager::new(vec![c]);
        {
            let mut rt = m.rt.lock().await;
            let mut slot = Runtime::default();
            slot.log_path = Some(log.clone());
            slot.log_over_limit_warned = true; // 模拟已在软上限告警过
            rt.insert("tickcap".into(), slot);
        }

        let actions = m.tick_with_log_cap(16).await;
        assert!(
            actions.is_empty(),
            "healthy service should not be restarted: {actions:?}"
        );
        assert_eq!(
            std::fs::metadata(&log).map(|m| m.len()).unwrap_or(u64::MAX),
            0,
            "达到运行期硬上限的日志应被原地清空"
        );
        {
            let rt = m.rt.lock().await;
            assert!(
                !rt.get("tickcap").unwrap().log_over_limit_warned,
                "清空成功后应复位告警标志，以便再次到软上限时重新告警"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// J（P2）：restart="off" 的服务不经过保活循环，但运行期日志硬上限检查
    /// 必须独立巡检所有 slot：超限日志仍被原地清空。
    #[tokio::test]
    async fn tick_hard_cap_applies_to_restart_off_service() {
        let dir = unique_tmp_dir("tickoffcap");
        let log = dir.join("svc_offcap_2026-12-16.log");
        std::fs::write(&log, vec![b'x'; 64]).expect("write log");

        let mut c = cfg("offcap", 0);
        c.restart = "off".into();
        let m = ServiceManager::new(vec![c]);
        {
            let mut rt = m.rt.lock().await;
            let mut slot = Runtime::default();
            slot.log_path = Some(log.clone());
            slot.log_over_limit_warned = true;
            rt.insert("offcap".into(), slot);
        }

        let actions = m.tick_with_log_cap(16).await;
        assert!(actions.is_empty(), "restart=off 不触发保活动作: {actions:?}");
        assert_eq!(
            std::fs::metadata(&log).map(|m| m.len()).unwrap_or(u64::MAX),
            0,
            "restart=off 服务超硬上限日志也应被清空"
        );
        assert!(
            !m.rt.lock().await.get("offcap").unwrap().log_over_limit_warned,
            "清空成功后应复位告警标志"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// J（P2）：探测不健康的服务同样要执行运行期日志硬上限检查。
    #[tokio::test]
    async fn tick_hard_cap_applies_to_unhealthy_service() {
        let dir = unique_tmp_dir("tickunhealthcap");
        let log = dir.join("svc_sickcap_2026-12-16.log");
        std::fs::write(&log, vec![b'x'; 64]).expect("write log");

        let mut c = cfg("sickcap", closed_port());
        c.restart = "on-failure".into();
        c.keepalive_fails = 4;
        let m = ServiceManager::new(vec![c]);
        {
            let mut rt = m.rt.lock().await;
            let mut slot = Runtime::default();
            slot.log_path = Some(log.clone());
            rt.insert("sickcap".into(), slot);
        }

        let actions = m.tick_with_log_cap(16).await;
        assert!(actions.is_empty(), "防抖期内不触发重启: {actions:?}");
        assert_eq!(
            std::fs::metadata(&log).map(|m| m.len()).unwrap_or(u64::MAX),
            0,
            "探测不健康服务超硬上限日志也应被清空"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// tick 超限检查遇到日志文件已被删除：不 panic、不误标记告警。
    #[tokio::test]
    async fn tick_missing_log_file_is_silently_skipped() {
        let dir = unique_tmp_dir("tickmissing");
        let missing = dir.join("svc_missing_2026-12-16.log");
        std::fs::write(&missing, b"x").expect("create then delete log");
        std::fs::remove_file(&missing).expect("delete log before tick");

        let (port, _server) = spawn_fake_http_status(200, Duration::ZERO).await;
        let mut c = cfg("tickmiss", port);
        c.restart = "on-failure".into();
        let m = ServiceManager::new(vec![c]);
        {
            let mut rt = m.rt.lock().await;
            let mut slot = Runtime::default();
            slot.log_path = Some(missing.clone());
            rt.insert("tickmiss".into(), slot);
        }
        let actions = m.tick().await;
        assert!(
            actions.is_empty(),
            "healthy service should not be restarted: {actions:?}"
        );
        let rt = m.rt.lock().await;
        let slot = rt.get("tickmiss").expect("slot");
        assert!(!slot.log_over_limit_warned, "缺日志文件不得误标记告警");
        assert_eq!(slot.fail_count, 0);
        assert!(!missing.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 采集与回写之间并发换掉 slot.log_path（如 start/stop 重建 slot）：
    /// 旧路径的告警结果不得写到新 slot 的日志标志上（否则新日志漏一次软上限告警）。
    #[tokio::test]
    async fn tick_log_flag_update_skips_slot_whose_log_path_changed() {
        let dir = unique_tmp_dir("tickpathrace");
        let old_log = dir.join("svc_old_2026-12-16.log");
        let new_log = dir.join("svc_new_2026-12-16.log");
        let f = std::fs::File::create(&old_log).expect("create old log");
        f.set_len(SVC_LOG_MAX_BYTES)
            .expect("size old log to soft limit");
        drop(f);
        std::fs::write(&new_log, b"x").expect("write new log");

        let mut c = cfg("pathrace", 0);
        c.restart = "off".into();
        let m = std::sync::Arc::new(ServiceManager::new(vec![c]));
        {
            let mut rt = m.rt.lock().await;
            let mut slot = Runtime::default();
            slot.log_path = Some(old_log.clone());
            rt.insert("pathrace".into(), slot);
        }

        // 先持住 rt 锁：tick 在采集锁上排队；随后让「换路径」任务排在其后。
        // tokio Mutex 公平排队：tick 采集完释放锁后，换路径任务先拿到锁并停住，
        // tick 在回写锁上等待——确定性地制造「采集后、回写前换路径」窗口。
        let guard = m.rt.lock().await;
        let m_tick = m.clone();
        let tick_task = tokio::spawn(async move { m_tick.tick().await });
        tokio::task::yield_now().await;
        let m_swap = m.clone();
        let new_log_swap = new_log.clone();
        let swap_task = tokio::spawn(async move {
            let mut rt = m_swap.rt.lock().await;
            if let Some(slot) = rt.get_mut("pathrace") {
                slot.log_path = Some(new_log_swap);
            }
            // 保持锁一会儿，确保 tick 已完成采集并排在回写锁上。
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        tokio::task::yield_now().await;
        drop(guard);

        let actions = tick_task.await.expect("tick task");
        swap_task.await.expect("swap task");
        assert!(
            actions.is_empty(),
            "restart=off 不触发保活动作: {actions:?}"
        );
        let rt = m.rt.lock().await;
        let slot = rt.get("pathrace").expect("slot");
        assert_eq!(
            slot.log_path.as_deref(),
            Some(new_log.as_path()),
            "并发换路径应已生效"
        );
        assert!(
            !slot.log_over_limit_warned,
            "旧日志路径采集到的告警结果不得写到已换路径的新 slot 上"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
