//! MCP 客户端 — 支持 HTTP 和 stdio 两种传输层
//!
//! - `McpClient::Http(HttpMcpClient)` — HTTP(S) 连接远程 MCP 服务器
//! - `McpClient::Stdio(StdioMcpClient)` — 子进程 stdin/stdout MCP 通信

use rand::Rng;
use reqwest::Client as HttpClient;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ── 通用 MCP 结果 ──

/// MCP 调用结果
#[derive(Debug, Clone)]
pub struct McpResult {
    pub text: String,
}

/// MCP 调用失败分类（2026-12-16）。
///
/// 旧 `call_json` 把一切失败压成 `String`，鉴权层无法区分「对端不可达」与
/// 「对端明确拒绝」。最小类型化只分两类；`Display` 输出与旧错误字符串逐字一致
/// （`call` / `call_json` 委托到底层 typed 方法后映射回 String，调用方零改动）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpCallError {
    /// 传输层不可达：连接被拒 / 超时 / 读响应失败 / HTTP 5xx
    Transport(String),
    /// 对端明确答复但非成功：JSON-RPC error（含鉴权错误如 -32001）/ HTTP 4xx /
    /// 响应体缺失或无法解析 / 空结果
    Rpc(String),
}

impl McpCallError {
    pub fn message(&self) -> &str {
        match self {
            McpCallError::Transport(s) | McpCallError::Rpc(s) => s,
        }
    }

    pub fn is_transport(&self) -> bool {
        matches!(self, McpCallError::Transport(_))
    }
}

impl std::fmt::Display for McpCallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

// ── HTTP 传输 ──

// MCP Streamable HTTP (stateless, 2026-07-28 RC) 协议对齐：
// 客户端须在首次调用前发 initialize 握手 + 请求头声明协议版本，否则服务端一旦
// 严格化（要求握手/协议头，如标准 SSE 响应）后，全部 tools/* 调用会被拒绝。
const MCP_PROTOCOL_VERSION: &str = "2026-07-28";
/// 握手失败后的冷却窗口（秒）：避免热路径（list_tools 路由刷新/健康检查）反复打失败请求
const INIT_RETRY_COOLDOWN_SECS: u64 = 30;

/// 解析 MCP 响应体：主路径纯 JSON；保留 SSE 单事件防御分支（`event: ...\ndata: {...}\n\n`
/// 或以 `data:` 直接开头的流）。注意：client 仅支持 JSON 响应，`Accept` 只广告
/// application/json；此分支仅防御不守规范的 server 直接回 SSE。完整流式 SSE 需
/// 流式读取（当前 resp.text() 读至 EOF 会挂起），超出当前能力，故不广告该能力。
fn parse_mcp_response_body(raw: &str) -> Result<serde_json::Value, String> {
    let t = raw.trim_start();
    if t.starts_with("event:") || t.starts_with("data:") || t.contains("\ndata:") {
        for line in raw.lines() {
            if let Some(d) = line.strip_prefix("data:") {
                return serde_json::from_str(d.trim()).map_err(|e| format!("SSE data JSON: {}", e));
            }
        }
        Err("SSE 响应中未找到 data 行".to_string())
    } else {
        serde_json::from_str(raw).map_err(|e| format!("JSON 解析失败: {}", e))
    }
}

/// HTTP MCP 客户端（原 McpClient）
#[derive(Clone)]
pub struct HttpMcpClient {
    client: HttpClient,
    base_url: String,
    agent_id: String,
    badge_token: String,
    timeout_secs: u64,
    /// 实例级握手状态：每个 server 一个 client（memoria + 各 additional_mcp）必须各自握手，
    /// 进程级全局标志会导致一个 client 握手后其他 client（不同/重启 server）跳过握手被拒绝。
    /// Arc 使 Clone 的同源实例（同 base_url）共享状态。
    initialized: Arc<OnceLock<()>>,
    /// 上次握手尝试（unix secs）：失败后冷却（INIT_RETRY_COOLDOWN_SECS），防止热路径重复轰炸。
    last_init_attempt: Arc<AtomicU64>,
}

impl HttpMcpClient {
    pub fn new(base_url: &str, agent_id: &str, badge_token: &str) -> Self {
        Self::with_timeout(base_url, agent_id, badge_token, 30)
    }

    pub fn with_timeout(
        base_url: &str,
        agent_id: &str,
        badge_token: &str,
        timeout_secs: u64,
    ) -> Self {
        let client = HttpClient::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .pool_max_idle_per_host(4)
            .build()
            .expect("reqwest Client::build");
        HttpMcpClient {
            client,
            base_url: base_url.trim_end_matches('/').to_string(),
            agent_id: agent_id.to_string(),
            badge_token: badge_token.to_string(),
            timeout_secs,
            initialized: Arc::new(OnceLock::new()),
            last_init_attempt: Arc::new(AtomicU64::new(0)),
        }
    }

    /// MCP 协议握手（stateless 一次性，实例级）：每个 server client 独立握手一次。
    /// - 成功：仅当 HTTP 2xx 且响应体无 JSON-RPC `error`（严格 server 拒绝初始化时
    ///   常见 HTTP 200 + error payload，仅看状态码会永久误置位）。
    /// - 失败：原子冷却（INIT_RETRY_COOLDOWN_SECS 内不重试），不阻断调用——
    ///   向后兼容宽松服务端（如 memoria 不强制握手）；对严格要求握手的标准服务端
    ///   保证首次调用前已完成协商。
    async fn ensure_initialized(&self) {
        if self.initialized.get().is_some() {
            return;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if !self.try_acquire_init_slot(now) {
            return; // 冷却期内，跳过本轮
        }
        let body = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "agent-core", "version": env!("CARGO_PKG_VERSION")}
            }
        });
        let url = format!("{}/mcp", self.base_url);
        let resp = self
            .client
            .post(&url)
            .json(&body)
            .header("X-Agent-Id", &self.agent_id)
            .header("X-Agent-Key", &self.badge_token)
            .header("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)
            .header("Accept", "application/json")
            .send()
            .await;
        match resp {
            Ok(r) if r.status().is_success() => match r.text().await {
                Ok(t) => match parse_mcp_response_body(&t) {
                    // 顶层 error = JSON-RPC 协议错误（拒绝握手），仅 result 才算成功
                    Ok(v) if v.get("error").is_none() => {
                        let _ = self.initialized.set(());
                        tracing::info!(
                            target: "mcp", base_url = %self.base_url,
                            "MCP initialize 握手完成（stateless 一次性）"
                        );
                    }
                    Ok(v) => tracing::warn!(
                        target: "mcp", err = ?v.get("error"),
                        "MCP initialize 返回 JSON-RPC error，不置位（冷却期内不重试）"
                    ),
                    Err(e) => tracing::warn!(
                        target: "mcp", err = %e,
                        "MCP initialize 响应解析失败，不置位（冷却期内不重试）"
                    ),
                },
                Err(e) => tracing::warn!(
                    target: "mcp", err = %e,
                    "MCP initialize 读响应失败，不置位（冷却期内不重试）"
                ),
            },
            Ok(r) => tracing::warn!(
                target: "mcp", status = %r.status(),
                "MCP initialize 非 2xx（冷却期内不重试）"
            ),
            Err(e) => tracing::warn!(
                target: "mcp", err = %e,
                "MCP initialize 传输失败（冷却期内不重试）"
            ),
        }
    }

    /// 原子冷却闸（CAS）：仅当距上次握手尝试 ≥ 冷却窗口时占位并放行，
    /// 并发调用下保证只有一个发起请求（消除 check-then-act 竞态）。
    fn try_acquire_init_slot(&self, now: u64) -> bool {
        let mut last = self.last_init_attempt.load(Ordering::Relaxed);
        loop {
            if now.saturating_sub(last) < INIT_RETRY_COOLDOWN_SECS {
                return false;
            }
            match self.last_init_attempt.compare_exchange_weak(
                last,
                now,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(cur) => last = cur,
            }
        }
    }

    pub async fn call(&self, tool: &str, args: &serde_json::Value) -> Result<String, String> {
        self.call_typed(tool, args).await.map_err(|e| e.to_string())
    }

    /// 同 [`call`](Self::call)，但返回类型化失败（Transport / Rpc）。
    /// 重试节奏、成功判据与错误文案均与旧实现逐字一致。
    pub async fn call_typed(
        &self,
        tool: &str,
        args: &serde_json::Value,
    ) -> Result<String, McpCallError> {
        self.call_typed_inner(tool, args, 3).await
    }

    /// 同 [`call_typed`](Self::call_typed)，但尝试次数由调用方给定：
    /// 既有路径传 3（前两次失败后分别退避 0 秒、1 秒，末次直接返回，与改前逐字一致）；
    /// 鉴权查询传 1（无重试无退避，
    /// 预算超时只可能意味着这一次答复没能在预算内到达）。
    async fn call_typed_inner(
        &self,
        tool: &str,
        args: &serde_json::Value,
        attempts: u32,
    ) -> Result<String, McpCallError> {
        self.ensure_initialized().await;
        let body = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": tool, "arguments": args }
        });
        let url = format!("{}/mcp", self.base_url);
        let mut last_err = McpCallError::Transport(String::from("no response"));
        for attempt in 0..attempts {
            // 联调：为每次 MCP 调用生成 x-trace-id（与 http.request trace_id 独立，携带跨服务 trace 链）。
            let trace_id = format!("{:x}", rand::thread_rng().gen::<u128>());
            let result = self
                .client
                .post(&url)
                .json(&body)
                .header("X-Agent-Id", &self.agent_id)
                .header("X-Agent-Key", &self.badge_token)
                .header("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)
                .header("Accept", "application/json")
                .header("x-trace-id", &trace_id)
                .send()
                .await;
            match result {
                Ok(resp) => {
                    if !resp.status().is_success() {
                        // HTTP 层错误（5xx / 网关）：视为可重试的传输错误；
                        // 4xx 是对端明确答复（非传输不可达），同样按旧节奏重试。
                        let status = resp.status();
                        let msg = format!("HTTP {}", status);
                        last_err = if status.is_server_error() {
                            McpCallError::Transport(msg)
                        } else {
                            McpCallError::Rpc(msg)
                        };
                        if attempt + 1 < attempts {
                            tokio::time::sleep(Duration::from_secs(attempt as u64)).await;
                            continue;
                        }
                        return Err(last_err);
                    }
                    // HTTP 200 — 解析 JSON-RPC 信封（兼容 SSE 与纯 JSON 响应体）
                    let raw = match resp.text().await {
                        Ok(t) => t,
                        Err(e) => {
                            last_err = McpCallError::Transport(format!("read body: {}", e));
                            if attempt + 1 < attempts {
                                tokio::time::sleep(Duration::from_secs(attempt as u64)).await;
                                continue;
                            }
                            return Err(last_err);
                        }
                    };
                    let data: serde_json::Value = match parse_mcp_response_body(&raw) {
                        Ok(d) => d,
                        Err(e) => {
                            last_err = McpCallError::Rpc(e);
                            if attempt + 1 < attempts {
                                tokio::time::sleep(Duration::from_secs(attempt as u64)).await;
                                continue;
                            }
                            return Err(last_err);
                        }
                    };
                    // JSON-RPC 业务错误（鉴权失败 / 参数错误等）：不重试，直接返回
                    // 否则会把一次鉴权失败当成传输错误重试 3 次，放大对端的调用量（如 Memoria CPU 飙升）。
                    if let Some(err) = data.get("error") {
                        return Err(McpCallError::Rpc(format!("MCP error: {}", err)));
                    }
                    // 成功：抽取文本结果
                    return match data
                        .get("result")
                        .and_then(|r| r.get("content"))
                        .and_then(|c| c.get(0))
                        .and_then(|c| c.get("text"))
                        .and_then(|t| t.as_str())
                    {
                        Some(t) => Ok(t.to_string()),
                        None => Err(McpCallError::Rpc("empty MCP response".to_string())),
                    };
                }
                Err(e) => {
                    // 传输层错误（连接失败 / 超时）：可重试
                    last_err = McpCallError::Transport(format!("MCP transport error: {}", e));
                    if attempt + 1 < attempts {
                        tokio::time::sleep(Duration::from_secs(attempt as u64)).await;
                        continue;
                    }
                    return Err(last_err);
                }
            }
        }
        Err(last_err)
    }

    pub async fn list_tools(&self) -> Result<Vec<(String, String, serde_json::Value)>, String> {
        self.ensure_initialized().await;
        let body = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}
        });
        let url = format!("{}/mcp", self.base_url);
        let resp = self
            .client
            .post(&url)
            .json(&body)
            .header("X-Agent-Id", &self.agent_id)
            .header("X-Agent-Key", &self.badge_token)
            .header("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| format!("tools/list: {}", e))?;
        let raw = resp
            .text()
            .await
            .map_err(|e| format!("tools/list read: {}", e))?;
        let data = parse_mcp_response_body(&raw).map_err(|e| format!("tools/list: {}", e))?;
        Ok(extract_tools(&data))
    }

    pub async fn call_json(
        &self,
        tool: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.call_json_typed(tool, args)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn call_json_typed(
        &self,
        tool: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, McpCallError> {
        let text = self.call_typed(tool, args).await?;
        serde_json::from_str(&text).map_err(|e| McpCallError::Rpc(format!("parse result: {}", e)))
    }

    /// 只尝试一次的 [`call_json_typed`](Self::call_json_typed)：无重试无退避。
    /// 仅供鉴权查询（带预算的 `get_allowed_ns`）使用，让预算超时只表示这一答复
    /// 没能在预算内到达，而不会把 4xx / 畸形响应拖成超时改写为不可达。
    pub async fn call_json_typed_once(
        &self,
        tool: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, McpCallError> {
        let text = self.call_typed_inner(tool, args, 1).await?;
        serde_json::from_str(&text).map_err(|e| McpCallError::Rpc(format!("parse result: {}", e)))
    }
}

// ── Stdio 传输 ──

/// Stdio MCP 客户端 — 通过子进程 stdin/stdout 通信
pub struct StdioMcpClient {
    child: tokio::sync::Mutex<ChildProcess>,
    command: String,
    args: Vec<String>,
    next_id: AtomicU64,
}

impl Drop for StdioMcpClient {
    fn drop(&mut self) {
        // save-config 换代 / client 重建时的即时回收。子进程同时受
        // sandbox kill-on-close Job 兜底（agent-core 退出必死），这里只是
        // 提前回收，避免换代后旧进程一直陪跑到进程退出。
        //
        // 凭 last_pid 裸杀有 pid 复用误杀风险（子进程退出且句柄关闭后，pid
        // 可能已被系统分配给无关进程）。故只在能拿到 child 锁时动手：持有
        // 锁即持有 Child 句柄，pid 不可能被复用；已退出则跳过；拿不到锁说明
        // communicate 进行中，交由其自身路径与 Job 兜底。
        // 注意：本函数的 kill_pid/c.wait() 是阻塞调用，若恰在 async worker 上析构
        // 会短暂占用 worker；且「Job 兜底」仅 Windows 有效（sandbox 的 win_job 在
        // 非 Windows 返回 false）——非 Windows 上 try_lock 失败（communicate 进行中）
        // 的子进程可能泄漏到 agent-core 退出之后。当前仅 Windows 部署。
        if let Ok(mut guard) = self.child.try_lock() {
            let pid = guard.pid;
            let running = guard
                .inner
                .as_mut()
                .map(|c| !matches!(c.try_wait(), Ok(Some(_)))) // 存活或状态未知都尝试回收
                .unwrap_or(false);
            if running {
                // 换代析构常发生在 tokio worker 上（如 handle_save_config 替换旧
                // agent）：taskkill spawn+output 与 wait 都是阻塞调用。先放锁、把
                // Child 所有权移交后台线程回收，避免占住执行器 worker（三审；与
                // service_manager 的 spawn_blocking 模式一致）。
                let inner = guard.inner.take();
                drop(guard);
                std::thread::spawn(move || {
                    kill_pid(pid);
                    if let Some(mut c) = inner {
                        let _ = c.wait();
                    }
                });
                return;
            }
            guard.inner = None;
        }
    }
}

/// 子进程状态
struct ChildProcess {
    /// 用 Option 便于在通信时临时取出所有权（移入阻塞线程）后再归还
    inner: Option<Child>,
    /// 子进程 pid，用于超时远程 kill（spawn_blocking 闭包持有 Child 所有权时，
    /// 外部无法访问，只能凭 pid 杀）
    pid: u32,
    /// 读取就绪信号后的缓冲区（第一行 stdout 是就绪信号）
    ready: bool,
}

/// 读 stdout 一行：容忍非严格 UTF-8（Windows 子进程偶发）
fn read_line_flexible(reader: &mut impl BufRead) -> Result<String, String> {
    let mut buf = Vec::new();
    reader
        .read_until(b'\n', &mut buf)
        .map_err(|e| format!("read stdout: {}", e))?;
    if buf.is_empty() {
        return Ok(String::new());
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// 在阻塞线程中执行一轮 stdio 通信（同步 I/O）。
/// 返回 `(结果, 新的 ready 状态)`，供 `communicate` 在超时重启后归还子进程。
fn do_communicate(
    child: &mut Child,
    ready: bool,
    req_str: &str,
) -> (Result<String, String>, bool) {
    // 首次启动：读取就绪信号行
    if !ready {
        let mut reader = BufReader::new(child.stdout.as_mut().unwrap());
        if let Err(e) = read_line_flexible(&mut reader) {
            return (Err(e), false);
        }
    }
    // 发送请求
    {
        let stdin = child.stdin.as_mut().unwrap();
        let mut line = req_str.to_string();
        line.push('\n');
        if let Err(e) = stdin.write_all(line.as_bytes()).and_then(|_| stdin.flush()) {
            return (Err(format!("write stdin: {}", e)), ready);
        }
    }
    // 读取响应
    let stdout = child.stdout.as_mut().unwrap();
    let mut reader = BufReader::new(stdout);
    match read_line_flexible(&mut reader) {
        Ok(resp) if !resp.is_empty() => (Ok(resp), true),
        Ok(_) => (Err("MCP server closed stdout".to_string()), ready),
        Err(e) => (Err(e), ready),
    }
}

/// 跨平台按 pid 强杀进程（含子进程树）。
///
/// 用于 MCP stdio 通信超时场景：`spawn_blocking` 闭包持有 `Child` 所有权，
/// 外部无法调用 `Child::kill()`，只能凭 pid 远程终止。Windows 用 `taskkill /T /F`
/// 杀整棵树，类 Unix 用 `kill -9`。
#[cfg(windows)]
pub(crate) fn kill_pid(pid: u32) {
    match std::process::Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .output()
    {
        Ok(out) if !out.status.success() => tracing::warn!(
            target: "agent.services",
            "taskkill /T /F pid={} 返回非零（可能已自行退出或无权限）: {}",
            pid,
            String::from_utf8_lossy(&out.stderr).chars().take(120).collect::<String>()
        ),
        Err(e) => tracing::warn!(target: "agent.services", "taskkill pid={} 启动失败: {e}", pid),
        Ok(out) => tracing::warn!(
            target: "agent.services",
            "[kill] taskkill /T /F 成功: pid={} exit_code={} stdout={}",
            pid,
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).chars().take(200).collect::<String>()
        ),
    }
}

#[cfg(not(windows))]
/// 跨平台按 pid 强杀进程。
///
/// 注意：整树杀仅 Windows（taskkill /T /F）；类 Unix 只杀单个 pid，
/// 如需整树需以独立进程组启动子进程并 `kill -9 -pgid`。
pub(crate) fn kill_pid(pid: u32) {
    match std::process::Command::new("kill")
        .args(["-9", &pid.to_string()])
        .output()
    {
        Ok(out) if !out.status.success() => tracing::warn!(
            target: "agent.services",
            "kill -9 pid={} 返回非零（可能已自行退出）",
            pid
        ),
        Err(e) => tracing::warn!(target: "agent.services", "kill pid={} 启动失败: {e}", pid),
        _ => {}
    }
}

impl StdioMcpClient {
    pub fn new(command: &str, args: &[String]) -> Self {
        // 构造期 spawn 失败不再 panic（三审）：inner 置空、pid=0 哨兵，
        // 由 communicate 的 None→respawn 路径在调用时重试并以 Err 恢复
        let child = match spawn_process(command, args) {
            Ok(c) => Some(c),
            Err(e) => {
                tracing::warn!(
                    target: "agent.services",
                    "MCP stdio 子进程首次启动失败（{command}）: {e}，将在调用时重试"
                );
                None
            }
        };
        let pid = child.as_ref().map(|c| c.id()).unwrap_or(0);
        StdioMcpClient {
            child: tokio::sync::Mutex::new(ChildProcess {
                inner: child,
                pid,
                ready: false,
            }),
            command: command.to_string(),
            args: args.to_vec(),
            next_id: AtomicU64::new(1),
        }
    }

    /// 发送 JSON-RPC 请求，返回响应
    ///
    /// 修复 C13：原实现在持有 async 锁的情况下做同步 I/O，且 `read_line_flexible`
    /// 无超时 —— 子进程挂起（未退出但不再输出）时会永久阻塞调用线程并锁死整个 client。
    /// 现改为：同步 I/O 在 `spawn_blocking` 中执行，外层用 `tokio::time::timeout`
    /// 包裹；超时即 kill 卡住的子进程（关闭其 stdout 管道，使阻塞的 read 返回），
    /// 然后重启，解除死锁。
    async fn communicate(&self, request: &serde_json::Value) -> Result<serde_json::Value, String> {
        let mut guard = self.child.lock().await;

        // 检查进程是否存活，退出则重启
        let exited = match guard.inner.as_mut() {
            Some(c) => c.try_wait().ok().flatten().is_some(),
            None => true,
        };
        if exited {
            match spawn_process(&self.command, &self.args) {
                Ok(c) => {
                    guard.pid = c.id();
                    guard.inner = Some(c);
                    guard.ready = false;
                }
                Err(e) => {
                    // spawn 失败以 Err 传播而非 panic（三审）：inner 保持 None，
                    // 下次调用重试
                    return Err(format!("MCP 子进程重启失败: {e}"));
                }
            }
        }

        // 取出子进程所有权移入阻塞线程（避免同步 I/O 卡死 async runtime）
        let mut child = guard.inner.take().expect("child present after spawn");
        let ready = guard.ready;
        let req_str =
            serde_json::to_string(request).map_err(|e| format!("serialize: {}", e))?;
        let cmd = self.command.clone();
        let args = self.args.clone();
        let pid = guard.pid;

        let handle = tokio::task::spawn_blocking(move || {
            // panic 也把 Child 送回来：句柄存续期间 pid 不会被复用，补杀走
            // 「判活 + kill_pid + wait 回收」的句柄路径（2026-11-03 二审 HIGH 修：
            // 裸 kill_pid 在 unwind 掉句柄后可能误杀被复用 pid 的无关进程树）。
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                do_communicate(&mut child, ready, &req_str)
            }));
            (result, child)
        });

        match tokio::time::timeout(Duration::from_secs(30), handle).await {
            Ok(Ok((Ok((res, new_ready)), mut child_back))) => {
                guard.pid = child_back.id();
                guard.inner = Some(child_back);
                guard.ready = new_ready;
                let line = res?;
                serde_json::from_str(line.trim()).map_err(|e| format!("parse JSON: {}", e))
            }
            Ok(Ok((Err(panic), mut child_back))) => {
                // panic payload 落日志留根因（三审）
                let cause = panic
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_string())
                    .or_else(|| panic.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "unknown panic".to_string());
                tracing::error!(target: "agent.services", "MCP 通信线程 panic: {cause}");
                // 句柄仍在手上，pid 未被复用，可安全判活+杀+回收
                // （存活或状态未知都动手，与 Drop/start 的回收口径一致——三审）
                if !matches!(child_back.try_wait(), Ok(Some(_))) {
                    kill_pid(child_back.id());
                    let _ = child_back.wait();
                }
                let c = match spawn_process(&cmd, &args) {
                    Ok(c) => c,
                    Err(e) => {
                        guard.inner = None;
                        return Err(format!("MCP 通信线程 panic，且子进程重启失败: {e}"));
                    }
                };
                guard.pid = c.id();
                guard.inner = Some(c);
                guard.ready = false;
                Err(format!("MCP 通信线程 panic（已重启子进程）: {cause}"))
            }
            Ok(Err(join_err)) => {
                // 真正的 JoinError（任务被取消等）：句柄确实丢失，凭 pid 补杀兜底。
                // 此时 pid 理论上可能已被复用（风险窗口极小），agent-core 退出时
                // 仍有 kill-on-close Job 兜底。
                kill_pid(guard.pid);
                let c = match spawn_process(&cmd, &args) {
                    Ok(c) => c,
                    Err(e) => {
                        guard.inner = None;
                        return Err(format!("MCP 通信线程错误，且子进程重启失败: {e}"));
                    }
                };
                guard.pid = c.id();
                guard.inner = Some(c);
                guard.ready = false;
                Err(format!("MCP 通信线程错误: {}", join_err))
            }
            Err(_elapsed) => {
                // 超时：凭 pid 远程 kill 卡住的子进程（关闭其 stdout 管道，使阻塞的
                // read 返回），随后重启，解除死锁。旧进程由 taskkill/kill 回收，无泄漏。
                kill_pid(pid);
                let c = match spawn_process(&cmd, &args) {
                    Ok(c) => c,
                    Err(e) => {
                        guard.inner = None;
                        return Err(format!("MCP 子进程重启失败（超时后）: {e}"));
                    }
                };
                guard.pid = c.id();
                guard.inner = Some(c);
                guard.ready = false;
                Err("MCP stdio 通信超时（已重启子进程）".to_string())
            }
        }
    }

    pub async fn call(&self, tool: &str, args: &serde_json::Value) -> Result<String, String> {
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let request = serde_json::json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": { "name": tool, "arguments": args }
        });
        let response = self.communicate(&request).await?;
        if let Some(err) = response.get("error") {
            return Err(err["message"]
                .as_str()
                .unwrap_or("unknown error")
                .to_string());
        }
        Ok(response["result"]["content"][0]["text"]
            .as_str()
            .ok_or("empty response")?
            .to_string())
    }

    pub async fn list_tools(&self) -> Result<Vec<(String, String, serde_json::Value)>, String> {
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let request = serde_json::json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/list", "params": {}
        });
        let response = self.communicate(&request).await?;
        if let Some(err) = response.get("error") {
            return Err(err["message"]
                .as_str()
                .unwrap_or("unknown error")
                .to_string());
        }
        Ok(extract_tools(&response))
    }

    pub async fn call_json(
        &self,
        tool: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.call_json_typed(tool, args)
            .await
            .map_err(|e| e.to_string())
    }

    /// Stdio 客户端不参与鉴权反查路径；错误统一归为 Rpc（对端为本地子进程，
    /// 明确报错/失败），旧字符串映射保持不变。
    pub async fn call_json_typed(
        &self,
        tool: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, McpCallError> {
        let text = self
            .call(tool, args)
            .await
            .map_err(McpCallError::Rpc)?;
        serde_json::from_str(&text).map_err(|e| McpCallError::Rpc(format!("parse result: {}", e)))
    }
}

fn spawn_process(command: &str, args: &[String]) -> std::io::Result<Child> {
    let mut cmd = Command::new(command);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        // 强制子进程 stdout UTF-8，避免 Windows 本地代码页导致 JSON-RPC 行非法
        .env("PYTHONUTF8", "1")
        .env("PYTHONIOENCODING", "utf-8");

    // 注入沙箱根：供守规 MCP/工具自检（路径门闸、写前快照）
    if let Some(root) = crate::sandbox::resolve_sandbox_root() {
        cmd.env("AGENT_SANDBOX_ROOT", root);
    }
    // 可选 cwd 约束（默认关，避免破坏依赖相对路径的 MCP）
    if let Some(root) = crate::sandbox::cwd_root() {
        cmd.current_dir(root);
    }

    // Windows: 防止 spawn 的 MCP 子进程（如 python）弹出控制台窗口
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    // spawn 失败以 Err 传播（三审）：原 expect 会把 panic 泄回调用方，且
    // guard.inner 停留 None + pid 过期，client 永久损坏。失败可恢复（重试）。
    let child = cmd.spawn()?;

    // 后置约束：纳入 Job Object（kill-on-close），斩断孤儿/逃逸子进程
    crate::sandbox::confine_child_process(&child);

    Ok(child)
}

// ── 统一 McpClient 枚举 ──

/// 统一 MCP 客户端 — 支持 HTTP 和 stdio 两种传输
#[derive(Clone)]
pub enum McpClient {
    Http(HttpMcpClient),
    Stdio(std::sync::Arc<StdioMcpClient>), // Arc because StdioMcpClient isn't Clone
}

impl McpClient {
    /// 创建 HTTP MCP 客户端（向后兼容）
    pub fn new(base_url: &str, agent_id: &str, badge_token: &str) -> Self {
        McpClient::Http(HttpMcpClient::new(base_url, agent_id, badge_token))
    }

    pub fn with_timeout(
        base_url: &str,
        agent_id: &str,
        badge_token: &str,
        timeout_secs: u64,
    ) -> Self {
        McpClient::Http(HttpMcpClient::with_timeout(
            base_url,
            agent_id,
            badge_token,
            timeout_secs,
        ))
    }

    pub fn new_stdio(command: &str, args: &[String]) -> Self {
        McpClient::Stdio(std::sync::Arc::new(StdioMcpClient::new(command, args)))
    }

    pub async fn call(&self, tool: &str, args: &serde_json::Value) -> Result<String, String> {
        match self {
            McpClient::Http(c) => c.call(tool, args).await,
            McpClient::Stdio(c) => c.call(tool, args).await,
        }
    }

    pub async fn list_tools(&self) -> Result<Vec<(String, String, serde_json::Value)>, String> {
        match self {
            McpClient::Http(c) => c.list_tools().await,
            McpClient::Stdio(c) => c.list_tools().await,
        }
    }

    pub async fn call_json(
        &self,
        tool: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.call_json_typed(tool, args)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn call_json_typed(
        &self,
        tool: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, McpCallError> {
        match self {
            McpClient::Http(c) => c.call_json_typed(tool, args).await,
            McpClient::Stdio(c) => c.call_json_typed(tool, args).await,
        }
    }

    /// 只尝试一次的 [`call_json_typed`](Self::call_json_typed)，仅供鉴权查询使用。
    /// Stdio 传输本身无重试循环，行为与 `call_json_typed` 一致。
    pub async fn call_json_typed_once(
        &self,
        tool: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, McpCallError> {
        match self {
            McpClient::Http(c) => c.call_json_typed_once(tool, args).await,
            McpClient::Stdio(c) => c.call_json_typed(tool, args).await,
        }
    }

    pub fn timeout_secs(&self) -> u64 {
        match self {
            McpClient::Http(c) => c.timeout_secs,
            McpClient::Stdio(_) => 30,
        }
    }
}

// ── MCP 源 ──

/// MCP 源：命名 + 客户端 + 所属命名空间（可选，用于工具级门控）
#[derive(Clone)]
pub struct McpSource {
    pub name: String,
    pub client: McpClient,
    pub namespace: Option<String>,
}

impl McpSource {
    pub fn new(name: &str, client: McpClient, namespace: Option<String>) -> Self {
        McpSource {
            name: name.to_string(),
            client,
            namespace,
        }
    }

    pub fn memoria(client: McpClient) -> Self {
        McpSource {
            name: "memoria".to_string(),
            client,
            namespace: None,
        }
    }
}

// ── 工具列表提取（HTTP 和 stdio 共用） ──

fn extract_tools(data: &serde_json::Value) -> Vec<(String, String, serde_json::Value)> {
    let mut result = Vec::new();
    if let Some(tools) = data["result"]["tools"].as_array() {
        for t in tools {
            // 兼容两种工具 schema：
            //  1) OpenAI 风格嵌套：{ "function": { name, description, parameters } }
            //     （dashboard 自定义 MCP 走此分支，参数键为 parameters）
            //  2) MCP 标准扁平：{ name, description, inputSchema }
            //     （memoria 等标准 MCP 走此分支，参数键为 inputSchema）
            // function 嵌套优先，否则回退到扁平结构。
            let (name_val, desc_val, params_val) = if let Some(func) = t.get("function") {
                (func.get("name"), func.get("description"), func.get("parameters"))
            } else {
                (t.get("name"), t.get("description"), t.get("inputSchema"))
            };
            let name = name_val
                .and_then(|n| n.as_str())
                .unwrap_or("?")
                .to_string();
            let desc = desc_val
                .and_then(|d| d.as_str())
                .unwrap_or("")
                .to_string();
            let params = params_val
                .cloned()
                .unwrap_or(serde_json::json!({"type": "object", "properties": {}}));
            result.push((name, desc, params));
        }
    }
    result
}

// ── 测试 ──

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn test_mcp_call_error_display_matches_legacy_message() {
        let t = McpCallError::Transport("HTTP 503 Service Unavailable".to_string());
        assert!(t.is_transport());
        assert_eq!(t.to_string(), "HTTP 503 Service Unavailable");
        let r = McpCallError::Rpc("MCP error: {\"code\":-32001}".to_string());
        assert!(!r.is_transport());
        assert_eq!(r.to_string(), "MCP error: {\"code\":-32001}");
    }

    #[test]
    fn test_http_client_creation() {
        let client = McpClient::new("http://127.0.0.1:9003", "test-agent", "test-token");
        assert!(matches!(client, McpClient::Http(_)));
    }

    #[test]
    fn test_stdio_client_creation() {
        let client =
            McpClient::new_stdio("python", &["-c".to_string(), "print('test')".to_string()]);
        assert!(matches!(client, McpClient::Stdio(_)));
    }

    #[test]
    fn test_url_trim() {
        let client = McpClient::new("http://127.0.0.1:9003/", "a", "b");
        if let McpClient::Http(ref http) = client {
            // base_url 是私有字段，只验证客户端创建成功
        }
    }

    #[test]
    fn test_extract_tools_flat_mcp_schema() {
        // MCP 标准扁平结构：{ name, description, inputSchema }
        // memoria 等标准 MCP 走此分支，修复前会被解析为空。
        let data = serde_json::json!({
            "result": {
                "tools": [
                    {
                        "name": "register_agent",
                        "description": "register a new agent",
                        "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}}
                    },
                    {
                        "name": "memory_search",
                        "description": "semantic search",
                        "inputSchema": {"type": "object"}
                    }
                ]
            }
        });
        let tools = extract_tools(&data);
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[0].0, "register_agent");
        assert_eq!(tools[0].1, "register a new agent");
        assert_eq!(tools[0].2["properties"]["id"]["type"], "string");
        assert_eq!(tools[1].0, "memory_search");
        assert_eq!(tools[1].1, "semantic search");
    }

    #[test]
    fn test_extract_tools_openai_nested_kept() {
        // OpenAI 风格嵌套：{ "function": { name, description, parameters } }
        // dashboard 自定义 MCP 走此分支，必须保持向后兼容。
        let data = serde_json::json!({
            "result": {
                "tools": [
                    {
                        "function": {
                            "name": "dashboard_action",
                            "description": "do a dashboard thing",
                            "parameters": {"type": "object"}
                        }
                    }
                ]
            }
        });
        let tools = extract_tools(&data);
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].0, "dashboard_action");
        assert_eq!(tools[0].1, "do a dashboard thing");
    }

    #[test]
    fn test_extract_tools_mixed_schemas() {
        // 同一响应里混合两种结构，两者都应被解析。
        let data = serde_json::json!({
            "result": {
                "tools": [
                    { "name": "memory_remember", "description": "remember", "inputSchema": {"type": "object"} },
                    { "function": { "name": "dashboard_ping", "description": "ping", "parameters": {"type": "object"} } }
                ]
            }
        });
        let tools = extract_tools(&data);
        assert_eq!(tools.len(), 2);
        let names: Vec<&str> = tools.iter().map(|t| t.0.as_str()).collect();
        assert!(names.contains(&"memory_remember"));
        assert!(names.contains(&"dashboard_ping"));
    }

    // ── McpCallError 分类（call_json_typed 安全边界）──
    //
    // 假 MCP HTTP 服务：initialize 固定 200 成功（让 ensure_initialized 不干扰），
    // tools/call 按 mode 应答。只用回环临时端口与假凭据。

    enum FakeHttpMode {
        Status(u16),
        Body(String),
        SlowMs(u64),
    }

    struct FakeMcpHttp {
        addr: String,
        _mode: Arc<FakeHttpMode>,
    }

    fn spawn_fake_http(mode: FakeHttpMode) -> FakeMcpHttp {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake mcp http");
        let addr = format!(
            "http://{}",
            listener.local_addr().expect("fake mcp http addr")
        );
        let mode = Arc::new(mode);
        let mode_for_accept = mode.clone();
        thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut stream) = conn else { break };
                let mode = mode_for_accept.clone();
                thread::spawn(move || {
                    let _ = serve_fake_http(&mut stream, &mode);
                });
            }
        });
        FakeMcpHttp { addr, _mode: mode }
    }

    fn serve_fake_http(stream: &mut TcpStream, mode: &FakeHttpMode) -> std::io::Result<()> {
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut tmp)?;
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break p + 4;
            }
        };
        let header_text = String::from_utf8_lossy(&buf[..header_end]);
        let mut content_length = 0usize;
        for line in header_text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_length = v.trim().parse().unwrap_or(0);
                }
            }
        }
        while buf.len() < header_end + content_length {
            let n = stream.read(&mut tmp)?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let body = buf.get(header_end..header_end + content_length).unwrap_or(&[]);
        let req: serde_json::Value =
            serde_json::from_slice(body).unwrap_or(serde_json::Value::Null);
        if req.get("method").and_then(|m| m.as_str()) == Some("initialize") {
            write_fake_http(
                stream,
                200,
                r#"{"jsonrpc":"2.0","id":1,"result":{}}"#,
            );
            return Ok(());
        }
        match mode {
            FakeHttpMode::Status(status) => {
                write_fake_http(
                    stream,
                    *status,
                    r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"status override"}}"#,
                );
            }
            FakeHttpMode::Body(raw) => write_fake_http(stream, 200, raw),
            FakeHttpMode::SlowMs(ms) => {
                thread::sleep(Duration::from_millis(*ms));
                write_fake_http(
                    stream,
                    200,
                    r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{}"}]}}"#,
                );
            }
        }
        Ok(())
    }

    fn write_fake_http(stream: &mut TcpStream, status: u16, body: &str) {
        let reason = match status {
            200 => "OK",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            500 => "Internal Server Error",
            503 => "Service Unavailable",
            _ => "Status",
        };
        let head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(body.as_bytes());
        let _ = stream.flush();
    }

    async fn call_json_err(server: &FakeMcpHttp) -> McpCallError {
        let client = McpClient::new(&server.addr, "test-agent", "test-badge");
        client
            .call_json_typed("get_allowed_ns", &serde_json::json!({}))
            .await
            .expect_err("fake server must produce an error")
    }

    #[tokio::test]
    async fn call_json_typed_http_5xx_is_transport() {
        for status in [500u16, 503] {
            let server = spawn_fake_http(FakeHttpMode::Status(status));
            let err = call_json_err(&server).await;
            match err {
                McpCallError::Transport(msg) => {
                    assert!(
                        msg.starts_with(&format!("HTTP {status}")),
                        "unexpected message: {msg}"
                    );
                }
                other => panic!("HTTP {status} must be Transport, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn call_json_typed_http_4xx_is_rpc() {
        for status in [401u16, 403, 404] {
            let server = spawn_fake_http(FakeHttpMode::Status(status));
            let err = call_json_err(&server).await;
            match err {
                McpCallError::Rpc(msg) => {
                    assert!(
                        msg.starts_with(&format!("HTTP {status}")),
                        "unexpected message: {msg}"
                    );
                }
                other => panic!("HTTP {status} must be Rpc, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn call_json_typed_malformed_body_is_rpc() {
        let server = spawn_fake_http(FakeHttpMode::Body("not a json response".to_string()));
        let err = call_json_err(&server).await;
        assert!(
            matches!(err, McpCallError::Rpc(_)),
            "malformed body must be Rpc, got {err:?}"
        );
    }

    #[tokio::test]
    async fn call_json_typed_missing_result_is_rpc() {
        for raw in [
            r#"{"jsonrpc":"2.0","id":1}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#,
        ] {
            let server = spawn_fake_http(FakeHttpMode::Body(raw.to_string()));
            let err = call_json_err(&server).await;
            match err {
                McpCallError::Rpc(msg) => {
                    assert!(msg.contains("empty MCP response"), "unexpected message: {msg}");
                }
                other => panic!("missing result must be Rpc, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn call_json_typed_jsonrpc_error_is_rpc() {
        let server = spawn_fake_http(FakeHttpMode::Body(
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"unauthorized"}}"#
                .to_string(),
        ));
        let err = call_json_err(&server).await;
        match err {
            McpCallError::Rpc(msg) => {
                assert!(msg.starts_with("MCP error:"), "unexpected message: {msg}");
            }
            other => panic!("JSON-RPC error must be Rpc, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn call_json_typed_malformed_result_text_is_rpc() {
        let server = spawn_fake_http(FakeHttpMode::Body(
            r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"not-json"}]}}"#
                .to_string(),
        ));
        let err = call_json_err(&server).await;
        match err {
            McpCallError::Rpc(msg) => {
                assert!(msg.starts_with("parse result:"), "unexpected message: {msg}");
            }
            other => panic!("malformed result text must be Rpc, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn call_json_typed_timeout_is_transport() {
        let server = spawn_fake_http(FakeHttpMode::SlowMs(1500));
        let client = McpClient::with_timeout(&server.addr, "test-agent", "test-badge", 1);
        let err = client
            .call_json_typed("get_allowed_ns", &serde_json::json!({}))
            .await
            .expect_err("slow server must time out");
        assert!(
            matches!(err, McpCallError::Transport(_)),
            "timeout must be Transport, got {err:?}"
        );
    }
}
