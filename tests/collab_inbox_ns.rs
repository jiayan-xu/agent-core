//! 协作私信收件箱命名空间回归（2026-12-13，覆盖门钥匙、别名合并、删除与失败态缓存）
//!
//! 真实模型（memoria 部署侧源码 `C:\services\memoria` 亲验）：
//!
//! - `a2a_recv` / `a2a_delete` 的 `namespace` 参数**只是过 NS 门的钥匙**：
//!   memoria `mcp_server.rs` 1062-1108 用 `auth::check_ns_access`（`auth.rs`
//!   370-380）校验该参数，不通过返回 JSON-RPC `-32002 Namespace ... not
//!   authorized`；参数缺省时回退到调用方首个非 `*` 授权段（admin 全 `*` 则
//!   `-32002 Namespace argument required`）。
//! - 门通过后读取/删除范围**固定** `agent/{认证 agent_id}`，与传入 namespace
//!   无关：`a2a_recv` SQL 绑定 `format!("agent/{}", _auth.agent_id)`
//!   （`mcp_server.rs` 2667-2682）；`a2a_delete` 的 `DELETE ... namespace = ?`
//!   同样绑定该值（2696-2733）。成功返回 `{"status":"ok",...}`，DB 错误返回
//!   `{"status":"error","message":...}`（HTTP 200 + JSON-RPC 成功）。
//! - 认证身份来自 `X-Agent-Id` / `X-Agent-Key` 头：`auth::authenticate`
//!   （`auth.rs` 301-343）按 agent_id 查 `agent_registry` 并比对 badge，
//!   `namespace` 列（逗号分隔）即该身份的 `allowed_ns`；admin 角色为 `["*"]`。
//!
//! 拼音名注册身份（如李四，registry `namespace` 私人段 `agent/lisi`）的私人段与
//! `agent_id` 不一致：固定拼 `agent/{agent_id}` 当钥匙过不了门 → handler 502。
//!
//! 本测试用本地假 MCP（std TCP，零新依赖）按上述模型回放
//! `get_allowed_ns` / `a2a_recv` / `a2a_delete` / `agent_list` / `register_agent`：
//! 不联网、不读凭据、不碰生产端点。`X-Agent-Key` 只在内存中参与比较，绝不记录
//! 或打印（admin 行的 key 可能来自环境真实密钥，假服务不读取该值）。
//!
//! 日志断言：测试进程只装一次全局订阅器（`OnceLock` + `set_global_default`），
//! 写出器按线程把日志路由到 `thread_local!` 缓冲区；`capture_logs()` 挂上当前
//! 线程的缓冲区并返回带 `Drop` 的守卫。调用点兴趣缓存因此全进程一致，多个用例
//! 可并行互不干扰。日志断言用例仍须把异步工作跑在设了缓冲区的线程上，故保持
//! 默认 current-thread tokio 运行时（勿加 `flavor = "multi_thread"`）。

use agent_core::agent::{AgentConfig, AgentCore, AgentIdentity, FeatureFlags};
use agent_core::boundary::PermissionLevel;
use agent_core::checkpoint::CheckpointStore;
use agent_core::harness::HarnessStore;
use agent_core::llm::LlmConfig;
use agent_core::meta_evolve::{MetaEvolutionConfig, SafetyConfig};
use agent_core::resources::LocalResourceSnapshot;
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// 假 MCP 的一条注册表行（对应 memoria `agent_registry`）。
/// `ns_column` 即该行 `namespace` 列——同时是 `get_allowed_ns` 的返回来源与
/// NS 门的判定依据（真实 memoria 里两者同源于 `auth.allowed_ns`）。
struct FakeId {
    agent_id: &'static str,
    display_name: &'static str,
    badge: &'static str,
    /// registry `namespace` 列（逗号分隔多段，如 `agent/lisi,org/...`）
    ns_column: &'static str,
    admin: bool,
    /// `get_allowed_ns` 瞬时失败注入：模拟注册表/连接池抖动——鉴权在该次调用
    /// 失败（memoria `authenticate` 的 pool 错误同样映射为 -32001），后续调用恢复。
    allowed_ns_error: bool,
    /// `a2a_recv` 门通过后固定回 `{"status":"error","message":...}`：模拟
    /// memoria DB 故障（HTTP 200 + JSON-RPC 成功，业务层 status=error）。
    recv_status_error: bool,
    /// 归档标记。真实 memoria `agent_list` 用 `WHERE COALESCE(status, 'active') != 'archived'` 过滤归档行（`C:\services\memoria-open\src\mcp_server.rs` 2948-2951）。存量行一律 false，即默认未归档。
    archived: bool,
}

/// 注册表行的运行态（String 化，`register_agent` 可追加新行）
#[derive(Clone)]
struct RegistryRow {
    agent_id: String,
    display_name: String,
    badge: String,
    ns_column: String,
    admin: bool,
    allowed_ns_error: bool,
    recv_status_error: bool,
    /// 归档标记。`agent_list` 下发前过滤，对应真实 memoria `C:\services\memoria-open\src\mcp_server.rs` 2948-2951。
    archived: bool,
}

/// 假服务进程内共享状态
struct FakeShared {
    registry: Mutex<Vec<RegistryRow>>,
    /// 收件箱：`agent/{认证 id}` → 消息；未配置的身份首次读取时自动生成一封
    mailboxes: Mutex<HashMap<String, Vec<Value>>>,
    get_allowed_ns_calls: AtomicU64,
    /// (认证 agent_id, 传入 namespace)；门禁裁定前留痕，供断言实际传了哪把钥匙
    a2a_recv_seen: Mutex<Vec<(String, Option<String>)>>,
    a2a_delete_seen: Mutex<Vec<(String, Option<String>)>>,
    /// P2-A 一次性注入：该身份下一次 `get_allowed_ns` 返回 JSON-RPC error，
    /// 用后即恢复（memoria 连接池 / 注册表瞬时抖动）
    allowed_ns_flaky_once: Mutex<Vec<String>>,
    /// P2-B 注入：admin `register_agent` 取这些身份的 badge 恒失败
    /// （JSON-RPC error → `collab_fetch_badge` 返回 None）
    badge_fail_ids: Mutex<Vec<String>>,
    /// P3-E 注入：这些身份的 `a2a_delete` 门通过后返回
    /// `{"status":"error","message":"simulated db error"}`
    delete_status_error_ids: Mutex<Vec<String>>,
    /// 单元二注入：这些身份的 `a2a_delete` 门通过后返回 JSON-RPC error
    /// （`call()` → Err → `call_json` → Err），命中别名删除的 Err 分支。
    delete_call_fail_ids: Mutex<Vec<String>>,
    /// P2-1 注入：这些身份的 `get_allowed_ns` 请求挂起不响应（对端 hang）
    hang_get_allowed_ns_ids: Mutex<Vec<String>>,
    /// P3-3 注入：下一次 admin `agent_list` 返回 JSON-RPC error，用后恢复
    agent_list_flaky_once: Mutex<bool>,
    /// P3-3 断言：admin `agent_list` 调用次数
    agent_list_calls: AtomicU64,
    /// 丁 P3-1 断言：`get_allowed_ns` 挂起注入的实际命中次数（防 0 秒假绿）
    hang_hits: AtomicU64,
    /// 甲注入：下一次 admin `agent_list` 返回业务 `{"status":"error",...}`
    /// （HTTP 200 + JSON-RPC 成功、无 agents 字段），用后恢复
    agent_list_status_error_once: Mutex<bool>,
    /// 乙注入：admin `agent_list` 挂起不响应（对端 hang）
    hang_agent_list: AtomicBool,
    hang_agent_list_hits: AtomicU64,
    /// 丙注入：admin `register_agent` 挂起不响应（写路径 hang）
    hang_register_agent: AtomicBool,
    hang_register_agent_hits: AtomicU64,
    /// 丁 P2-1 注入：(认证身份, 工具名, 延迟秒数) 下一次匹配调用延迟后
    /// 正常应答，用后即移除。挂起会让客户端 30 秒超时判红，慢响应才能
    /// 覆盖「主读写成功但已耗尽别名预算」这条路径。
    delay_once: Mutex<Vec<(String, String, u64)>>,
    /// 丁 P3-1 注入：下一次 admin `agent_list` 返回 `{"status":"ok"}`
    /// 但缺 `agents` 字段，用后恢复——畸形成功态。
    agent_list_missing_agents_once: Mutex<bool>,
}

/// 本地假 MCP 服务。进程退出即回收；测试间各用独立端口，互不干扰。
struct FakeMcp {
    addr: String,
    shared: Arc<FakeShared>,
}

/// agent-core `self.mcp` 固定使用的身份
const ADMIN_ID: &str = "admin";
/// agent_list 派生行用的固定注册时间（本测试不关心该字段）
const FAKE_REGISTERED_AT: &str = "2026-12-01 00:00:00";

impl FakeMcp {
    fn spawn(ids: Vec<FakeId>, mailboxes: Vec<(&'static str, Value)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 假 MCP 端口");
        let addr = format!("http://{}", listener.local_addr().unwrap());
        // admin 行恒在：agent-core 的 self.mcp 以 admin 身份调 agent_list /
        // register_agent（真实 memoria 中该行亦存在，authenticate 才能通过）。
        let mut registry = vec![RegistryRow {
            agent_id: ADMIN_ID.to_string(),
            display_name: "agent-core".to_string(),
            badge: String::new(),
            ns_column: "agent/admin".to_string(),
            admin: true,
            allowed_ns_error: false,
            recv_status_error: false,
            archived: false,
        }];
        registry.extend(ids.into_iter().map(|r| RegistryRow {
            agent_id: r.agent_id.to_string(),
            display_name: r.display_name.to_string(),
            badge: r.badge.to_string(),
            ns_column: r.ns_column.to_string(),
            admin: r.admin,
            allowed_ns_error: r.allowed_ns_error,
            recv_status_error: r.recv_status_error,
            archived: r.archived,
        }));
        let mb: HashMap<String, Vec<Value>> = mailboxes
            .into_iter()
            .map(|(id, msg)| (id.to_string(), vec![msg]))
            .collect();
        let shared = Arc::new(FakeShared {
            registry: Mutex::new(registry),
            mailboxes: Mutex::new(mb),
            get_allowed_ns_calls: AtomicU64::new(0),
            a2a_recv_seen: Mutex::new(Vec::new()),
            a2a_delete_seen: Mutex::new(Vec::new()),
            allowed_ns_flaky_once: Mutex::new(Vec::new()),
            badge_fail_ids: Mutex::new(Vec::new()),
            delete_status_error_ids: Mutex::new(Vec::new()),
            delete_call_fail_ids: Mutex::new(Vec::new()),
            hang_get_allowed_ns_ids: Mutex::new(Vec::new()),
            agent_list_flaky_once: Mutex::new(false),
            agent_list_calls: AtomicU64::new(0),
            hang_hits: AtomicU64::new(0),
            agent_list_status_error_once: Mutex::new(false),
            hang_agent_list: AtomicBool::new(false),
            hang_agent_list_hits: AtomicU64::new(0),
            hang_register_agent: AtomicBool::new(false),
            hang_register_agent_hits: AtomicU64::new(0),
            delay_once: Mutex::new(Vec::new()),
            agent_list_missing_agents_once: Mutex::new(false),
        });
        let srv = shared.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut stream) = conn else { break };
                // 每连接独立线程：`get_allowed_ns` 挂起注入不能阻塞 accept 循环，
                // 否则同一用例内的 a2a_recv 会排在挂起连接之后一起超时。
                let srv = srv.clone();
                std::thread::spawn(move || {
                    let _ = handle_conn(&mut stream, &srv);
                });
            }
        });
        FakeMcp { addr, shared }
    }
}

/// 假服务的认证结果（memoria `auth::AuthResult` 的本测试所需子集 + 注入标志）
struct FakeAuth {
    agent_id: String,
    allowed_ns: Vec<String>,
    admin: bool,
    allowed_ns_error: bool,
    recv_status_error: bool,
}

fn auth_error() -> Value {
    json!({"jsonrpc":"2.0","id":1,
           "error":{"code":-32001,
                    "message":"Authentication failed. Send X-Agent-Id and X-Agent-Key headers."}})
}

/// 按 `auth::authenticate` 模型认证；失败返回 memoria 同款 -32001。
/// `X-Agent-Key` 只在内存中参与比较，绝不记录或打印。
fn authenticate(shared: &FakeShared, x_agent_id: &str, x_agent_key: &str) -> Result<FakeAuth, Value> {
    let registry = shared.registry.lock().unwrap();
    let Some(row) = registry.iter().find(|r| r.agent_id == x_agent_id) else {
        return Err(auth_error());
    };
    if row.admin {
        // agent-core 的 self.mcp 固定 admin 身份，其 key 来自环境（可能是真实
        // 密钥）：假服务不读取、不比对该值，admin 行即视为 admin 角色
        // （allowed_ns=["*"]，与 memoria 对 admin 的处理一致）。测试端口仅本进程
        // 可达，不构成鉴权面。
        return Ok(FakeAuth {
            agent_id: x_agent_id.to_string(),
            allowed_ns: vec!["*".to_string()],
            admin: true,
            allowed_ns_error: false,
            recv_status_error: false,
        });
    }
    if row.badge != x_agent_key {
        return Err(auth_error());
    }
    let allowed_ns = row
        .ns_column
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    Ok(FakeAuth {
        agent_id: x_agent_id.to_string(),
        allowed_ns,
        admin: false,
        allowed_ns_error: row.allowed_ns_error,
        recv_status_error: row.recv_status_error,
    })
}

fn ns_arg_error(code: i64, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":1,"error":{"code":code,"message":message}})
}

/// 按 memoria NS 门模型（`mcp_server.rs` 1062-1108 + `auth.rs` 370-380）解析并
/// 校验 namespace 参数。显式非空参数优先；缺省回退调用方首个非 `*` 授权段；
/// 无可回退段 → `Namespace argument required`。校验不通过 → `Namespace ... not
/// authorized`。返回值仅供「门通过」判定，不参与读取/删除范围。
fn resolve_and_check_ns(auth: &FakeAuth, ns_arg: Option<&str>) -> Result<String, Value> {
    let ns = match ns_arg.filter(|s| !s.is_empty()) {
        Some(n) => n.to_string(),
        None => auth
            .allowed_ns
            .iter()
            .map(String::as_str)
            .find(|s| !s.is_empty() && *s != "*")
            .map(str::to_string)
            .ok_or_else(|| ns_arg_error(-32002, "Namespace argument required for this tool."))?,
    };
    // check_ns_access：role=admin → true；含 `*` → true；否则 == 或前缀匹配
    let authorized = auth.admin
        || auth.allowed_ns.iter().any(|a| a == "*")
        || auth
            .allowed_ns
            .iter()
            .any(|a| a == &ns || ns.starts_with(&format!("{}/", a)));
    if !authorized {
        return Err(ns_arg_error(-32002, &format!("Namespace '{}' not authorized.", ns)));
    }
    Ok(ns)
}

/// 未显式配置收件箱的身份：按认证 id 自动生成一封最小 a2a 消息。
/// 不同认证 id → 不同信，使「读取固定 agent/{认证 id}」在断言里可观测。
fn auto_message(auth_id: &str) -> Value {
    json!({
        "id": format!("msg-{}", auth_id),
        "from": "agent:sender",
        "time": "2026-12-13T08:00:00",
        "content": json!({"type":"message","subject":"自动回放",
                           "body":format!("body-{}", auth_id)}).to_string(),
    })
}

fn mcp_ok(text: String) -> Value {
    json!({"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":text}]}})
}

fn find_subsequence(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// 处理一个 HTTP 连接（单请求后 Connection: close）
fn handle_conn(stream: &mut TcpStream, shared: &FakeShared) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    // 读到请求头结束
    let header_end = loop {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(p) = find_subsequence(&buf, b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > 64 * 1024 {
            return Ok(());
        }
    };
    let header_text = String::from_utf8_lossy(&buf[..header_end]);
    // 头字段大小写不敏感（reqwest 按标准发送 Title-Case）
    let mut content_length = 0usize;
    let mut x_agent_id = String::new();
    let mut x_agent_key = String::new();
    for line in header_text.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let k = k.trim();
        let v = v.trim();
        if k.eq_ignore_ascii_case("content-length") {
            content_length = v.parse().unwrap_or(0);
        } else if k.eq_ignore_ascii_case("x-agent-id") {
            x_agent_id = v.to_string();
        } else if k.eq_ignore_ascii_case("x-agent-key") {
            x_agent_key = v.to_string();
        }
    }
    while buf.len() < header_end + content_length {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let req: Value = serde_json::from_slice(&buf[header_end..header_end + content_length])?;

    let resp = match req["method"].as_str().unwrap_or("") {
        "initialize" => json!({"jsonrpc":"2.0","id":1,"result":{}}),
        "tools/call" => {
            let tool = req["params"]["name"].as_str().unwrap_or("");
            let args = &req["params"]["arguments"];
            dispatch_tool(shared, tool, args, &x_agent_id, &x_agent_key)
        }
        other => json!({"jsonrpc":"2.0","id":1,
                        "error":{"code":-32601,"message":format!("unknown method: {}", other)}}),
    };

    let payload = resp.to_string();
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(payload.as_bytes())?;
    stream.flush()
}

/// 工具分发：auth → ns 门 → 工具体（memoria `handle_tool_call` 同序）
fn dispatch_tool(
    shared: &FakeShared,
    tool: &str,
    args: &Value,
    x_agent_id: &str,
    x_agent_key: &str,
) -> Value {
    // 丁 P2-1：一次性慢响应注入——指定身份的指定工具下一次调用延迟若干
    // 秒后正常应答（按 (x_agent_id, tool) 匹配并移除一条）。挂起会让客户端
    // 超时判红，测不到「主读写成功但耗时超过预算」这条路径。
    let delay_secs = {
        let mut d = shared.delay_once.lock().unwrap();
        d.iter()
            .position(|(id, t, _)| id.as_str() == x_agent_id && t.as_str() == tool)
            .map(|p| d.remove(p).2)
    };
    if let Some(secs) = delay_secs {
        std::thread::sleep(Duration::from_secs(secs));
    }
    match tool {
        "get_allowed_ns" => {
            shared.get_allowed_ns_calls.fetch_add(1, Ordering::SeqCst);
            // P2-1：对端挂起形态——TCP 可连、收到请求后不回包。
            // 独立连接线程使该挂起不会阻塞其它请求。
            if shared
                .hang_get_allowed_ns_ids
                .lock()
                .unwrap()
                .iter()
                .any(|x| x.as_str() == x_agent_id)
            {
                // 丁 P3-1：留痕「挂起确实命中」，否则用例会 0 秒假绿
                shared.hang_hits.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_secs(120));
            }
            // P2-A：一次性瞬时失败注入（JSON-RPC error → McpClient 不重试）
            let flaky = {
                let mut f = shared.allowed_ns_flaky_once.lock().unwrap();
                f.iter()
                    .position(|x| x.as_str() == x_agent_id)
                    .map(|p| f.remove(p))
            };
            if flaky.is_some() {
                return auth_error();
            }
            match authenticate(shared, x_agent_id, x_agent_key) {
                Err(e) => e,
                Ok(auth) => {
                    if auth.allowed_ns_error {
                        // 瞬时故障：该次鉴权失败（memoria pool 错误 → 同映射 -32001）
                        auth_error()
                    } else {
                        mcp_ok(json!({"agent_id": auth.agent_id,
                                      "allowed_ns": auth.allowed_ns}).to_string())
                    }
                }
            }
        }
        "a2a_recv" => {
            let ns_arg = args.get("namespace").and_then(|v| v.as_str()).map(str::to_string);
            // 门禁裁定前留痕：测试要断言 agent-core 到底传了哪把钥匙
            shared
                .a2a_recv_seen
                .lock()
                .unwrap()
                .push((x_agent_id.to_string(), ns_arg.clone()));
            match authenticate(shared, x_agent_id, x_agent_key) {
                Err(e) => e,
                Ok(auth) => match resolve_and_check_ns(&auth, ns_arg.as_deref()) {
                    Err(e) => e,
                    Ok(_ns) => {
                        if auth.recv_status_error {
                            // 业务层 DB 故障（mcp_server.rs 2688-2694）
                            mcp_ok(json!({"status":"error",
                                          "message":"simulated db error"}).to_string())
                        } else {
                            // 读取范围固定 agent/{认证 id}（mcp_server.rs 2674-2681）；
                            // 传入 namespace 不参与选择
                            let msgs = {
                                let mut mb = shared.mailboxes.lock().unwrap();
                                let entry = mb
                                    .entry(auth.agent_id.clone())
                                    .or_insert_with(|| vec![auto_message(&auth.agent_id)]);
                                entry.clone()
                            };
                            mcp_ok(json!({"status":"ok","messages":msgs}).to_string())
                        }
                    }
                },
            }
        }
        "a2a_delete" => {
            let msg_id = args.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let ns_arg = args.get("namespace").and_then(|v| v.as_str()).map(str::to_string);
            shared
                .a2a_delete_seen
                .lock()
                .unwrap()
                .push((x_agent_id.to_string(), ns_arg.clone()));
            match authenticate(shared, x_agent_id, x_agent_key) {
                Err(e) => e,
                Ok(auth) => match resolve_and_check_ns(&auth, ns_arg.as_deref()) {
                    Err(e) => e,
                    Ok(_ns) => {
                        if shared
                            .delete_call_fail_ids
                            .lock()
                            .unwrap()
                            .iter()
                            .any(|x| x.as_str() == auth.agent_id)
                        {
                            // 单元二：调用层失败（JSON-RPC error）→ call() 返回 Err
                            return json!({"jsonrpc":"2.0","id":1,
                                          "error":{"code":-32000,
                                                   "message":"simulated a2a_delete failure"}});
                        }
                        if shared
                            .delete_status_error_ids
                            .lock()
                            .unwrap()
                            .iter()
                            .any(|x| x.as_str() == auth.agent_id)
                        {
                            // P3-E：DB 故障 = status:error（mcp_server.rs 2707-2714）
                            mcp_ok(
                                json!({"status":"error","message":"simulated db error"})
                                    .to_string(),
                            )
                        } else {
                            // 删除范围固定 agent/{认证 id}（mcp_server.rs 2704-2709）
                            let deleted = {
                                let mut mb = shared.mailboxes.lock().unwrap();
                                let before =
                                    mb.get(&auth.agent_id).map(|v| v.len()).unwrap_or(0);
                                if let Some(v) = mb.get_mut(&auth.agent_id) {
                                    v.retain(|m| m["id"].as_str() != Some(msg_id));
                                }
                                before.saturating_sub(
                                    mb.get(&auth.agent_id).map(|v| v.len()).unwrap_or(0),
                                )
                            };
                            mcp_ok(json!({"status":"ok","deleted":deleted}).to_string())
                        }
                    }
                },
            }
        }
        "agent_list" => {
            shared.agent_list_calls.fetch_add(1, Ordering::SeqCst);
            // 乙注入：admin agent_list 挂起——TCP 可连、收到请求后不回包。
            if shared.hang_agent_list.load(Ordering::SeqCst) {
                shared.hang_agent_list_hits.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_secs(120));
            }
            // P3-3：第一次 admin agent_list 瞬时失败（JSON-RPC error → 不重试）。
            let fail_once = {
                let mut f = shared.agent_list_flaky_once.lock().unwrap();
                if *f {
                    *f = false;
                    true
                } else {
                    false
                }
            };
            if fail_once {
                return json!({"jsonrpc":"2.0","id":1,
                              "error":{"code":-32000,
                                       "message":"simulated agent_list failure"}});
            }
            // 甲注入：第一次 admin agent_list 返回业务 status:error（无 agents
            // 字段）——memoria agent_list 的 DB/鉴权故障形态，用后恢复。
            let status_err_once = {
                let mut f = shared.agent_list_status_error_once.lock().unwrap();
                if *f {
                    *f = false;
                    true
                } else {
                    false
                }
            };
            // 丁 P3-1 注入：第一次 admin agent_list 返回业务 status:ok 但
            // 无 agents 字段（畸形成功态），用后恢复。
            let missing_agents_once = {
                let mut f = shared.agent_list_missing_agents_once.lock().unwrap();
                if *f {
                    *f = false;
                    true
                } else {
                    false
                }
            };
            match authenticate(shared, x_agent_id, x_agent_key) {
                Err(e) => e,
                Ok(auth) if auth.admin => {
                    if status_err_once {
                        return mcp_ok(
                            json!({"status":"error",
                                   "message":"simulated agent_list db error"})
                                .to_string(),
                        );
                    }
                    if missing_agents_once {
                        return mcp_ok(json!({"status":"ok"}).to_string());
                    }
                    // require_admin：admin 角色放行。body `admin_key` 不读取——该字段
                    // 可能携带真实密钥；本测试仅 admin 身份调用该工具。
                    let rows: Vec<Value> = shared
                        .registry
                        .lock()
                        .unwrap()
                        .iter()
                        // 真实 memoria agent_list 不下发归档行
                        // （mcp_server.rs 2948-2951，COALESCE(status,...) != 'archived'）。
                        .filter(|r| !r.archived)
                        .map(|r| {
                            json!({
                                "agent_id": r.agent_id,
                                "display_name": r.display_name,
                                // 即 registry `namespace` 列（agent_list 原样返回）
                                "namespace": r.ns_column,
                                "permission": if r.admin { "admin" } else { "user" },
                                "registered_at": FAKE_REGISTERED_AT,
                            })
                        })
                        .collect();
                    mcp_ok(json!({"status":"ok","agents":rows}).to_string())
                }
                Ok(_) => mcp_ok(json!({"status":"error","message":"admin required"}).to_string()),
            }
        }
        "register_agent" => {
            // 丙注入：admin register_agent 挂起——写路径 hang 形态
            if shared.hang_register_agent.load(Ordering::SeqCst) {
                shared.hang_register_agent_hits.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_secs(120));
            }
            match authenticate(shared, x_agent_id, x_agent_key) {
                Err(e) => e,
                Ok(auth) if auth.admin => {
                    let new_id = args.get("agent_id").and_then(|v| v.as_str()).unwrap_or("");
                    // P2-B 注入：admin register_agent 取该行 badge 失败
                    if shared
                        .badge_fail_ids
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|x| x.as_str() == new_id)
                    {
                        return json!({"jsonrpc":"2.0","id":1,
                                      "error":{"code":-32000,
                                               "message":"simulated register_agent failure"}});
                    }
                    let display_name = args
                        .get("display_name")
                        .and_then(|v| v.as_str())
                        .unwrap_or(new_id);
                    let default_ns = format!("agent/{}", new_id);
                    let ns = args
                        .get("namespace")
                        .and_then(|v| v.as_str())
                        .unwrap_or(&default_ns);
                    let badge = {
                        let mut registry = shared.registry.lock().unwrap();
                        if let Some(existing) = registry.iter().find(|r| r.agent_id == new_id) {
                            // INSERT OR IGNORE：存量行回传原 badge（auth.rs 98-124），
                            // 忽略传入的 namespace——这正是别名门钥匙必须来自
                            // agent_list 行字段而非 register_agent 参数的原因
                            existing.badge.clone()
                        } else {
                            // 新行：权限固定 user（mcp_server.rs 2271）
                            let badge = format!("fake-badge-{}", new_id);
                            registry.push(RegistryRow {
                                agent_id: new_id.to_string(),
                                display_name: display_name.to_string(),
                                badge: badge.clone(),
                                ns_column: ns.to_string(),
                                admin: false,
                                allowed_ns_error: false,
                                recv_status_error: false,
                                archived: false,
                            });
                            badge
                        }
                    };
                    mcp_ok(json!({"status":"registered","badge":badge}).to_string())
                }
                Ok(_) => mcp_ok(json!({"status":"error","message":"admin required"}).to_string()),
            }
        }
        other => json!({"jsonrpc":"2.0","id":1,
                        "error":{"code":-32601,"message":format!("unknown tool: {}", other)}}),
    }
}

/// 构造最小 AgentCore（内存 harness + 内存 checkpoint，memoria_url 指向假服务）
/// —— 与 tests/eval.rs 同构。
fn test_agent(memoria_url: &str) -> AgentCore {
    let config = AgentConfig {
        namespace: agent_core::namespace::NamespaceConfig::default(),
        identity: AgentIdentity {
            agent_id: "inbox-ns-test-server".into(),
            namespace: "agent/inbox-ns-test-server".into(),
            badge_token: String::new(),
            ns_full_path: None,
            persona_id: None,
            owner_user_id: None,
            workspace_dir: None,
            tool_allowlist: Vec::new(),
            memory_namespace: None,
        },
        llm: LlmConfig::default(),
        memoria_url: memoria_url.to_string(),
        additional_mcp: Vec::new(),
        skill_whitelist: None,
        max_tool_rounds: 3,
        parent_permission: PermissionLevel::Write,
        enable_compositional_routing: true,
        compositional_preview: true,
        strict_schema: false,
        system_prompt_template: None,
        approver_id: None,
        human_approval: false,
        meta_evolution: MetaEvolutionConfig::default(),
        safety: SafetyConfig::default(),
        features: FeatureFlags::default(),
        lats: agent_core::lats::LatsConfig::default(),
        multiagent: agent_core::multiagent::MultiAgentConfig::default(),
        ttc: agent_core::ttc::TtcConfig::default(),
        intake_filter: agent_core::intake_filter::IntakeFilterConfig::default(),
        orchestration: agent_core::orchestration::OrchestrationConfig::default(),
        tool_overrides: vec![],
        gateway_approval: Default::default(),
        direct_fast_tool: Default::default(),
    };
    let harness = HarnessStore::open_memory().unwrap();
    let cp = CheckpointStore::open_memory().unwrap();
    let local_resources = Arc::new(Mutex::new(LocalResourceSnapshot::default()));
    AgentCore::new(
        config,
        harness,
        cp,
        local_resources,
        Arc::new(agent_core::metrics::MetricsRegistry::default()),
        Arc::new(agent_core::audit::AuditLogger::new()),
    )
}

/// 拼音名身份（李四）：registry 私人段 `agent/lisi` ≠ `agent/{agent_id}`。
/// `a2a_recv` 的 namespace 参数只是门钥匙；读取固定 `agent/{认证 id}`。
#[tokio::test]
async fn pinyin_identity_reads_registry_private_ns() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_dzpzslb4a40a";
    let fake = FakeMcp::spawn(
        vec![FakeId {
            agent_id: CALLER,
            display_name: CALLER,
            badge: "test-badge",
            ns_column: "agent/lisi,org/cs-pufa-2nd-thermal",
            admin: false,
            allowed_ns_error: false,
            recv_status_error: false,
            archived: false,
        }],
        vec![],
    );
    let agent = test_agent(&fake.addr);
    let res = agent.collab_inbox_raw(CALLER, "test-badge", 50).await;
    assert!(
        res.is_ok(),
        "拼音名身份收件箱不应 502（实测 Err，即 HTTP BAD_GATEWAY）: {:?}",
        res
    );
    let msgs = res.unwrap();
    // 钥匙放行后假服务按认证 id 读 agent/{CALLER}；映射字段必须完整——
    // 「200 但空收件箱」也会通过仅断言 is_ok 的旧用例
    assert_eq!(
        msgs.len(),
        1,
        "认证收件箱应恰有一封（空收件箱会漏检）: {:?}",
        msgs
    );
    let expect_id = format!("msg-{}", CALLER);
    assert_eq!(msgs[0]["id"].as_str(), Some(expect_id.as_str()));
    assert_eq!(msgs[0]["type"].as_str(), Some("message"));
    assert_eq!(msgs[0]["subject"].as_str(), Some("自动回放"));
    let expect_body = format!("body-{}", CALLER);
    assert_eq!(msgs[0]["body"].as_str(), Some(expect_body.as_str()));
    assert_eq!(msgs[0]["from_agent"].as_str(), Some("sender"));
    assert_eq!(
        msgs[0]["created_at"].as_str(),
        Some("2026-12-13T08:00:00")
    );

    let seen = fake.shared.a2a_recv_seen.lock().unwrap();
    let (auth_id, ns) = seen.last().expect("应记录 a2a_recv 调用");
    assert_eq!(auth_id.as_str(), CALLER);
    assert_eq!(
        ns.as_deref(),
        Some("agent/lisi"),
        "钥匙应为注册表私人段 agent/lisi，实传 {:?}",
        *seen
    );
    assert_eq!(
        fake.shared.get_allowed_ns_calls.load(Ordering::SeqCst),
        1,
        "钥匙应来自注册表 get_allowed_ns 解析"
    );
}

/// `get_allowed_ns` 瞬时失败（注册表/连接池抖动）：回退 `agent/{id}`——
/// 仅对该 ns 自洽的身份有效；无论何种回退都不得尝试读他人 ns。
#[tokio::test]
async fn registry_miss_falls_back_without_reading_others() {
    const CALLER: &str = "identity-without-registry-row";
    const CALLER_NS: &str = "agent/identity-without-registry-row";
    let fake = FakeMcp::spawn(
        vec![FakeId {
            agent_id: CALLER,
            display_name: CALLER,
            badge: "test-badge",
            // ns 自洽：回退钥匙恰好能过该身份自己的门
            ns_column: CALLER_NS,
            admin: false,
            allowed_ns_error: true,
            recv_status_error: false,
            archived: false,
        }],
        vec![],
    );
    let agent = test_agent(&fake.addr);
    let res = agent.collab_inbox_raw(CALLER, "test-badge", 50).await;
    assert!(
        res.is_ok(),
        "钥匙解析失败且回退 ns 自洽时应回退成功: {:?}",
        res
    );
    let msgs = res.unwrap();
    assert_eq!(msgs.len(), 1, "回退后仍应读到自己的信: {:?}", msgs);
    let expect_id = format!("msg-{}", CALLER);
    assert_eq!(msgs[0]["id"].as_str(), Some(expect_id.as_str()));

    let seen = fake.shared.a2a_recv_seen.lock().unwrap();
    assert_eq!(
        seen.len(),
        1,
        "回退路径只应尝试一把钥匙（不得试读他人 ns）: {:?}",
        *seen
    );
    let (auth_id, ns) = seen.last().unwrap();
    assert_eq!(auth_id.as_str(), CALLER);
    assert_eq!(ns.as_deref(), Some(CALLER_NS));
}

/// 早期注册批次：私人段本就等于 agent_id，行为不得回归。
#[tokio::test]
async fn early_batch_identity_keeps_agent_id_namespace() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u313235";
    let own = format!("agent/{}", CALLER);
    let fake = FakeMcp::spawn(
        vec![FakeId {
            agent_id: CALLER,
            display_name: CALLER,
            badge: "test-badge",
            ns_column: "agent/cs-pufa-2nd-thermal_engineering_u313235,org/cs-pufa-2nd-thermal",
            admin: false,
            allowed_ns_error: false,
            recv_status_error: false,
            archived: false,
        }],
        vec![],
    );
    let agent = test_agent(&fake.addr);
    let res = agent.collab_inbox_raw(CALLER, "test-badge", 50).await;
    assert!(res.is_ok(), "早期批次身份收件箱不应失败: {:?}", res);
    let msgs = res.unwrap();
    assert_eq!(msgs.len(), 1, "早期批次收件箱应有信: {:?}", msgs);
    let seen = fake.shared.a2a_recv_seen.lock().unwrap();
    let (_, ns) = seen.last().expect("应记录 a2a_recv 调用");
    assert_eq!(
        ns.as_deref(),
        Some(own.as_str()),
        "早期批次钥匙应保持 agent/{{id}}，实传 {:?}",
        *seen
    );
}

/// 私人段有多个 `agent/...` 段：按既有约定取第一个。
/// 同时证明读取用认证 id 而非钥匙的 ns。
#[tokio::test]
async fn multiple_agent_segments_take_first() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_multi_seg_test";
    let fake = FakeMcp::spawn(
        vec![FakeId {
            agent_id: CALLER,
            display_name: CALLER,
            badge: "test-badge",
            ns_column: "agent/lisi,agent/u_dzpzslb4a40a,org/cs-pufa-2nd-thermal",
            admin: false,
            allowed_ns_error: false,
            recv_status_error: false,
            archived: false,
        }],
        vec![],
    );
    let agent = test_agent(&fake.addr);
    let res = agent.collab_inbox_raw(CALLER, "test-badge", 50).await;
    assert!(res.is_ok(), "多 agent 段身份收件箱不应 502: {:?}", res);
    let msgs = res.unwrap();
    assert_eq!(msgs.len(), 1, "多 agent 段收件箱应有信: {:?}", msgs);
    // 钥匙是 agent/lisi，但读取固定 agent/{CALLER}——信 id 不含 lisi
    let expect_id = format!("msg-{}", CALLER);
    assert_eq!(
        msgs[0]["id"].as_str(),
        Some(expect_id.as_str()),
        "读取应按认证 id，而非钥匙 ns"
    );
    let seen = fake.shared.a2a_recv_seen.lock().unwrap();
    let (_, ns) = seen.last().expect("应记录 a2a_recv 调用");
    assert_eq!(
        ns.as_deref(),
        Some("agent/lisi"),
        "多 agent 段钥匙应取第一个，实传 {:?}",
        *seen
    );
}

/// P1-1 删除侧门钥匙：拼音名身份删除消息用与收件箱同一把钥匙。
/// 真实 memoria 的 `a2a_delete` 删除范围固定 `agent/{认证 id}`
/// （`mcp_server.rs` 2696-2733），namespace 参数只过门；不能省略参数——
/// 管理员 allowed 为 `*`，缺省会被以 `Namespace argument required` 拒绝。
#[tokio::test]
async fn delete_message_uses_same_door_key() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_delete_door_test";
    const DOOR: &str = "agent/lisi-del";
    let wrong = format!("agent/{}", CALLER);
    let raw = json!({
        "id": "msg-del-1",
        "from": "agent:alice",
        "time": "2026-12-13T10:00:00",
        "content": json!({"type":"message","subject":"待删除","body":"删除我"}).to_string(),
    });
    let fake = FakeMcp::spawn(
        vec![FakeId {
            agent_id: CALLER,
            display_name: CALLER,
            badge: "test-badge",
            ns_column: "agent/lisi-del,org/cs-pufa-2nd-thermal",
            admin: false,
            allowed_ns_error: false,
            recv_status_error: false,
            archived: false,
        }],
        vec![(CALLER, raw)],
    );
    let agent = test_agent(&fake.addr);

    let n = agent.collab_delete_message(CALLER, "test-badge", "msg-del-1").await.map(|o| o.deleted);
    assert_eq!(
        n,
        Ok(1),
        "拼音名身份删除应成功（实测 Err 即 NS 门拒 → 502）: {:?}",
        n
    );
    {
        let seen = fake.shared.a2a_delete_seen.lock().unwrap();
        let (auth_id, ns) = seen.last().expect("应记录 a2a_delete 调用");
        assert_eq!(auth_id.as_str(), CALLER);
        assert_eq!(
            ns.as_deref(),
            Some(DOOR),
            "删除钥匙应与收件箱同源，实传 {:?}",
            *seen
        );
        assert_ne!(
            ns.as_deref(),
            Some(wrong.as_str()),
            "不得回退到 agent/{{认证 id}}——拼音名身份会 502"
        );
    }
    // 删除范围是 agent/{认证 id}：再读自己的收件箱应为空
    let inbox = agent.collab_inbox_raw(CALLER, "test-badge", 50).await;
    assert_eq!(
        inbox,
        Ok(vec![]),
        "删除后 agent/{{认证 id}} 收件箱应为空: {:?}",
        inbox
    );
}

/// P1-2 别名合并读：兄弟注册行的真实私人段 ≠ 它的 agent_id 时，钥匙取该行
/// agent_list `namespace` 字段的首个 `agent/` 段，而非 `agent/{兄弟 id}`。
/// 读取范围固定 `agent/{兄弟认证 id}`，故兄弟行的信只能靠它自己的 badge 读到。
#[tokio::test]
async fn merged_inbox_reads_alias_row_with_peer_door_key() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_alias_merge_test";
    const BROTHER: &str = "cs-pufa-2nd-thermal_yunxing_u_alias_merge_test";
    let caller_raw = json!({
        "id": "msg-main-1",
        "from": "agent:alice",
        "time": "2026-12-13T10:00:00",
        "content": json!({"type":"message","subject":"主身份信",
                           "body":"来自登录态行"}).to_string(),
    });
    let brother_raw = json!({
        "id": "msg-brother-1",
        "from": "agent:bob",
        "time": "2026-12-13T09:00:00",
        "content": json!({"type":"message","subject":"兄弟行信",
                           "body":"来自 yunxing 行"}).to_string(),
    });
    let fake = FakeMcp::spawn(
        vec![
            FakeId {
                agent_id: CALLER,
                display_name: "李四",
                badge: "test-badge",
                ns_column: "agent/lisi,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: BROTHER,
                display_name: "李四",
                // 预置存量行：register_agent 回传此 badge；其 namespace 列与
                // CALLER 同为私人段 agent/lisi（同一人的多条注册行）
                badge: "badge-brother-1",
                ns_column: "agent/lisi,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
        ],
        vec![(CALLER, caller_raw), (BROTHER, brother_raw)],
    );
    let agent = test_agent(&fake.addr);

    let res = agent.collab_inbox_merged(CALLER, "test-badge", 50).await;
    assert!(res.is_ok(), "合并收件箱不应失败: {:?}", res);
    let msgs = res.unwrap();
    assert_eq!(
        msgs.len(),
        2,
        "应合并兄弟行（当前代码兄弟行钥匙被门拒、静默跳过）: {:?}",
        msgs
    );
    assert_eq!(msgs[0]["id"].as_str(), Some("msg-main-1"), "新在前排序");
    assert_eq!(msgs[0]["subject"].as_str(), Some("主身份信"));
    assert_eq!(msgs[1]["id"].as_str(), Some("msg-brother-1"));
    assert_eq!(msgs[1]["subject"].as_str(), Some("兄弟行信"));

    let seen = fake.shared.a2a_recv_seen.lock().unwrap();
    let main_call = seen
        .iter()
        .find(|(a, _)| a == CALLER)
        .expect("应读过主身份收件箱");
    assert_eq!(
        main_call.1.as_deref(),
        Some("agent/lisi"),
        "主身份钥匙来自 get_allowed_ns，实传 {:?}",
        main_call.1
    );
    let brother_call = seen
        .iter()
        .find(|(a, _)| a == BROTHER)
        .expect("应读过兄弟行收件箱");
    assert_eq!(
        brother_call.1.as_deref(),
        Some("agent/lisi"),
        "兄弟行钥匙应取该行 namespace 首个 agent/ 段，实传 {:?}",
        brother_call.1
    );
}

/// P3-2：memoria DB 错误以 HTTP 200 + `{"status":"error",...}` 返回，
/// 不能当成空收件箱（否则用户看到「没有消息」而非错误）。
#[tokio::test]
async fn recv_status_error_is_not_an_empty_inbox() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_status_err_test";
    let fake = FakeMcp::spawn(
        vec![FakeId {
            agent_id: CALLER,
            display_name: CALLER,
            badge: "test-badge",
            ns_column: "agent/status-err-identity",
            admin: false,
            allowed_ns_error: false,
            recv_status_error: true,
            archived: false,
        }],
        vec![],
    );
    let agent = test_agent(&fake.addr);
    let res = agent.collab_inbox_raw(CALLER, "test-badge", 50).await;
    assert!(
        res.is_err(),
        "status=error 必须报错而非当成空收件箱: {:?}",
        res
    );
    let err = res.unwrap_err();
    assert!(
        err.contains("a2a_recv 业务失败"),
        "错误应可区分（按 collab_send_raw 口径）: {}",
        err
    );
    assert!(
        err.contains("simulated db error"),
        "错误应携带 memoria 返回的 message: {}",
        err
    );
}

/// 全局订阅器只装一次的闩锁。`set_global_default` 已装过时返回 `Err`，忽略。
static GLOBAL_SUBSCRIBER: OnceLock<()> = OnceLock::new();

thread_local! {
    /// 当前线程的日志缓冲区；`None` 表示本线程不捕获日志。
    static LOG_BUFFER: RefCell<Option<Arc<Mutex<Vec<u8>>>>> = RefCell::new(None);
}

/// `capture_logs` 返回的守卫。析构时摘掉当前线程的缓冲区。
struct LogGuard;

impl Drop for LogGuard {
    fn drop(&mut self) {
        // try_with：线程退出过程中 TLS 可能已不可用，此时无需再清理。
        let _ = LOG_BUFFER.try_with(|cell| {
            *cell.borrow_mut() = None;
        });
    }
}

/// 按线程路由的写出器：全局订阅器唯一，写出时查当前线程的 `LOG_BUFFER`，
/// 设了就追加，没设就丢弃。`try_with`/`try_borrow` 保证写出器永不 panic。
#[derive(Clone, Copy, Debug, Default)]
struct ThreadRoutedWriter;

impl std::io::Write for ThreadRoutedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let _ = LOG_BUFFER.try_with(|slot| {
            let Ok(cell) = slot.try_borrow() else {
                return;
            };
            if let Some(target) = cell.as_ref() {
                target.lock().unwrap().extend_from_slice(buf);
            }
        });
        // 无论是否路由成功都按已写入上报，避免 fmt 写出器重试。
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::writer::MakeWriter<'a> for ThreadRoutedWriter {
    type Writer = ThreadRoutedWriter;

    fn make_writer(&'a self) -> Self::Writer {
        ThreadRoutedWriter
    }
}

/// 整个测试进程只装一次全局订阅器。
fn ensure_global_subscriber() {
    GLOBAL_SUBSCRIBER.get_or_init(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_writer(ThreadRoutedWriter)
            .with_ansi(false)
            .with_max_level(tracing_subscriber::filter::LevelFilter::WARN)
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
        // 全局落地后再全量重算一次兴趣：`set_global_default` 内部先重算、
        // 后置位全局，期间另一线程首次注册的调用点可能被算成 never。
        tracing::callsite::rebuild_interest_cache();
    });
}

/// 挂上当前线程的日志缓冲区，返回缓冲区句柄与守卫。守卫析构时摘掉缓冲区。
fn capture_logs() -> (Arc<Mutex<Vec<u8>>>, LogGuard) {
    ensure_global_subscriber();
    let buf = Arc::new(Mutex::new(Vec::new()));
    LOG_BUFFER.with(|cell| {
        *cell.borrow_mut() = Some(buf.clone());
    });
    (buf, LogGuard)
}

/// P2-A：`get_allowed_ns` 瞬时失败（JSON-RPC error，McpClient 不重试）
/// 不得被缓存 60s——恢复后下一次调用必须立刻拿到钥匙，而非继续回退
/// `agent/{id}` 被门拒。用全新 agent_id，避开全局缓存串味。
#[tokio::test]
async fn transient_get_allowed_ns_failure_is_not_cached() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_flaky_ns_retry_20261213";
    const DOOR: &str = "agent/wangwu-retry";
    let own = format!("agent/{}", CALLER);
    let fake = FakeMcp::spawn(
        vec![FakeId {
            agent_id: CALLER,
            display_name: CALLER,
            badge: "test-badge",
            ns_column: "agent/wangwu-retry,org/cs-pufa-2nd-thermal",
            admin: false,
            allowed_ns_error: false,
            recv_status_error: false,
            archived: false,
        }],
        vec![],
    );
    // 第一次 get_allowed_ns 返回 JSON-RPC error，第二次恢复
    fake.shared
        .allowed_ns_flaky_once
        .lock()
        .unwrap()
        .push(CALLER.to_string());
    let agent = test_agent(&fake.addr);

    let first = agent.collab_inbox_raw(CALLER, "test-badge", 50).await;
    assert!(
        first.is_err(),
        "首次查询失败时回退 agent/{{id}} 应被门拒（新旧行为一致）: {:?}",
        first
    );
    let second = agent.collab_inbox_raw(CALLER, "test-badge", 50).await;
    assert!(
        second.is_ok(),
        "失败态不缓存：恢复后第二次调用必须成功（旧实现仍回退被拒）: {:?}",
        second
    );
    let msgs = second.unwrap();
    assert_eq!(msgs.len(), 1, "恢复后应读到自己的信: {:?}", msgs);
    assert_eq!(
        fake.shared.get_allowed_ns_calls.load(Ordering::SeqCst),
        2,
        "应重打 get_allowed_ns（第一次失败、第二次成功），而非命中失败缓存"
    );
    let seen = fake.shared.a2a_recv_seen.lock().unwrap();
    let (auth_id, ns) = seen.last().expect("应记录 a2a_recv 调用");
    assert_eq!(auth_id.as_str(), CALLER);
    assert_eq!(
        ns.as_deref(),
        Some(DOOR),
        "恢复后钥匙应来自第二次 get_allowed_ns，实传 {:?}（回退钥匙 {:?} 会被门拒）",
        *seen,
        own
    );
    assert_ne!(ns.as_deref(), Some(own.as_str()), "不得停留在回退钥匙");
}

/// P2-B：别名 badge 获取失败必须留痕——读侧消息不可见、删侧副本可能复活，
/// 两者此前都静默跳过。断言行为（兄弟副本未删）+ 捕获的 warn 文案。
#[tokio::test]
async fn alias_badge_fetch_failure_is_logged_and_skipped() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_badge_fail_20261213";
    const BROTHER: &str = "cs-pufa-2nd-thermal_yunxing_u_badge_fail_20261213";
    let caller_raw = json!({
        "id": "msg-main-1",
        "from": "agent:alice",
        "time": "2026-12-13T10:00:00",
        "content": json!({"type":"message","subject":"主身份信","body":"主行"}).to_string(),
    });
    let brother_raw = json!({
        "id": "msg-main-1",
        "from": "agent:alice",
        "time": "2026-12-13T10:00:00",
        "content": json!({"type":"message","subject":"主身份信","body":"兄弟副本"}).to_string(),
    });
    let fake = FakeMcp::spawn(
        vec![
            FakeId {
                agent_id: CALLER,
                display_name: "李四",
                badge: "test-badge",
                ns_column: "agent/lisi-badge-fail,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: BROTHER,
                display_name: "李四",
                badge: "badge-brother-1",
                ns_column: "agent/lisi-badge-fail,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
        ],
        vec![(CALLER, caller_raw), (BROTHER, brother_raw)],
    );
    // admin register_agent 取兄弟行 badge 恒失败（冷启动/缓存过期后的抖动）
    fake.shared
        .badge_fail_ids
        .lock()
        .unwrap()
        .push(BROTHER.to_string());
    let agent = test_agent(&fake.addr);

    let (buf, _guard) = capture_logs();
    let merged = agent.collab_inbox_merged(CALLER, "test-badge", 50).await;
    let deleted = agent.collab_delete_message(CALLER, "test-badge", "msg-main-1").await.map(|o| o.deleted);
    drop(_guard);
    let logs = String::from_utf8_lossy(&buf.lock().unwrap()).to_string();

    assert!(merged.is_ok(), "badge 失败只跳过该别名，不应失败: {:?}", merged);
    let msgs = merged.unwrap();
    assert_eq!(msgs.len(), 1, "兄弟行本轮不可见，只应剩主身份那封: {:?}", msgs);
    assert_eq!(msgs[0]["id"].as_str(), Some("msg-main-1"));
    assert_eq!(
        deleted,
        Ok(1),
        "主身份删除应成功，别名副本本轮跳过: {:?}",
        deleted
    );
    // 副本未删是预期降级，但必须可见：无兄弟行 a2a_delete 调用 + warn 留痕
    let seen = fake.shared.a2a_delete_seen.lock().unwrap();
    assert_eq!(
        seen.iter().filter(|(a, _)| a == BROTHER).count(),
        0,
        "badge 失败时不得调用兄弟行 a2a_delete: {:?}",
        *seen
    );
    drop(seen);
    let mb = fake.shared.mailboxes.lock().unwrap();
    let brother_box = mb.get(BROTHER).cloned().unwrap_or_default();
    assert_eq!(
        brother_box.len(),
        1,
        "别名副本本轮保留（下轮合并可见即「复活」信号）: {:?}",
        brother_box
    );
    drop(mb);
    assert!(
        logs.contains("collab_inbox_merged: 别名 badge 获取失败，跳过该别名，其消息本轮不可见"),
        "读侧 else 分支必须打 warn（此前静默）。捕获日志:\n{}",
        logs
    );
    assert!(
        logs.contains("collab_delete_message: 别名 badge 获取失败，跳过该别名副本删除，消息可能复活"),
        "删侧 else 分支必须打 warn（此前静默）。捕获日志:\n{}",
        logs
    );
}

/// P3-B：别名删除分支——兄弟行门钥匙是它自己的私人段（≠ agent/{兄弟 id}），
/// 两个信箱有同一条消息 id 时必须都清干净，否则下轮合并轮询「复活」。
#[tokio::test]
async fn delete_message_removes_alias_copy_with_peer_door_key() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_alias_del_20261213";
    const BROTHER: &str = "cs-pufa-2nd-thermal_yunxing_u_alias_del_20261213";
    const DOOR: &str = "agent/lisi-alias-del";
    let raw = json!({
        "id": "msg-shared-del",
        "from": "agent:alice",
        "time": "2026-12-13T10:00:00",
        "content": json!({"type":"message","subject":"共享副本","body":"两处都有"}).to_string(),
    });
    let fake = FakeMcp::spawn(
        vec![
            FakeId {
                agent_id: CALLER,
                display_name: "李四",
                badge: "test-badge",
                ns_column: "agent/lisi-alias-del,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: BROTHER,
                display_name: "李四",
                badge: "badge-brother-1",
                // 门钥匙 agent/lisi-alias-del ≠ agent/{BROTHER}
                ns_column: "agent/lisi-alias-del,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
        ],
        vec![(CALLER, raw.clone()), (BROTHER, raw)],
    );
    let agent = test_agent(&fake.addr);

    let n = agent.collab_delete_message(CALLER, "test-badge", "msg-shared-del").await.map(|o| o.deleted);
    assert_eq!(
        n,
        Ok(2),
        "主身份与兄弟副本都应删除: {:?}",
        n
    );
    {
        let seen = fake.shared.a2a_delete_seen.lock().unwrap();
        let (auth_id, ns) = seen
            .iter()
            .find(|(a, _)| a == BROTHER)
            .expect("应以兄弟行身份调用 a2a_delete");
        assert_eq!(auth_id.as_str(), BROTHER);
        assert_eq!(
            ns.as_deref(),
            Some(DOOR),
            "兄弟行应传它自己的门钥匙，实传 {:?}（agent/{{兄弟 id}} 会被门拒）",
            *seen
        );
        let wrong = format!("agent/{}", BROTHER);
        assert_ne!(
            ns.as_deref(),
            Some(wrong.as_str()),
            "不得回退 agent/{{兄弟 id}}"
        );
    }
    let mb = fake.shared.mailboxes.lock().unwrap();
    assert!(
        mb.get(CALLER).map(|v| v.is_empty()).unwrap_or(true),
        "主身份信箱应清空: {:?}",
        mb.get(CALLER)
    );
    assert!(
        mb.get(BROTHER).map(|v| v.is_empty()).unwrap_or(true),
        "兄弟行信箱应清空: {:?}",
        mb.get(BROTHER)
    );
}

/// P3-C：别名行 `a2a_recv` 业务失败（status=error）只跳过该别名、
/// 不影响主身份，也不把整体结果变成 Err。
#[tokio::test]
async fn merged_inbox_skips_alias_with_recv_status_error() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_alias_stat_20261213";
    const BROTHER: &str = "cs-pufa-2nd-thermal_yunxing_u_alias_stat_20261213";
    let caller_raw = json!({
        "id": "msg-main-stat",
        "from": "agent:alice",
        "time": "2026-12-13T10:00:00",
        "content": json!({"type":"message","subject":"主身份信","body":"主行"}).to_string(),
    });
    let fake = FakeMcp::spawn(
        vec![
            FakeId {
                agent_id: CALLER,
                display_name: "李四",
                badge: "test-badge",
                ns_column: "agent/lisi-alias-stat,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: BROTHER,
                display_name: "李四",
                badge: "badge-brother-1",
                ns_column: "agent/lisi-alias-stat,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: true,
                archived: false,
            },
        ],
        vec![(CALLER, caller_raw)],
    );
    let agent = test_agent(&fake.addr);

    let (buf, _guard) = capture_logs();
    let res = agent.collab_inbox_merged(CALLER, "test-badge", 50).await;
    drop(_guard);
    let logs = String::from_utf8_lossy(&buf.lock().unwrap()).to_string();

    assert!(res.is_ok(), "别名业务失败不应使整体失败: {:?}", res);
    let msgs = res.unwrap();
    assert_eq!(
        msgs.len(),
        1,
        "只应含主身份那一封（兄弟行 status=error 被 warn 跳过）: {:?}",
        msgs
    );
    assert_eq!(msgs[0]["id"].as_str(), Some("msg-main-stat"));
    // 兄弟行信箱未配置：若被误当正常读取会自动生成 msg-{BROTHER}
    let brother_auto = format!("msg-{}", BROTHER);
    assert!(
        !msgs.iter().any(|m| m["id"].as_str() == Some(brother_auto.as_str())),
        "兄弟行 DB 故障不得产生任何消息: {:?}",
        msgs
    );
    assert!(
        logs.contains("collab_inbox_merged: 别名收件箱业务失败，跳过该别名"),
        "别名 status=error 必须打 warn（否则 status 分支可被静默删除）。捕获日志:\n{}",
        logs
    );
}

/// P3-E：`a2a_delete` 的 DB 故障（status=error、无 deleted 字段）不得被
/// 报成「消息不存在」（handler 404），必须按 recv 口径返回业务失败 Err。
/// 兄弟行同 display_name：主删除失败即返回，不再遍历别名。
#[tokio::test]
async fn delete_status_error_is_business_failure_not_not_found() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_del_stat_20261213";
    const BROTHER: &str = "cs-pufa-2nd-thermal_yunxing_u_del_stat_20261213";
    let fake = FakeMcp::spawn(
        vec![
            FakeId {
                agent_id: CALLER,
                display_name: "李四",
                badge: "test-badge",
                ns_column: "agent/lisi-del-stat,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: BROTHER,
                display_name: "李四",
                badge: "badge-brother-1",
                ns_column: "agent/lisi-del-stat,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
        ],
        vec![],
    );
    fake.shared
        .delete_status_error_ids
        .lock()
        .unwrap()
        .push(CALLER.to_string());
    let agent = test_agent(&fake.addr);

    let res = agent.collab_delete_message(CALLER, "test-badge", "msg-del-stat-1").await.map(|o| o.deleted);
    assert!(
        res.is_err(),
        "status=error 必须报错而非 Ok(0)→404: {:?}",
        res
    );
    let err = res.unwrap_err();
    assert!(
        err.contains("a2a_delete 业务失败"),
        "错误应可区分（按 collab_inbox_raw recv 口径）: {}",
        err
    );
    assert!(
        err.contains("simulated db error"),
        "错误应携带 memoria 返回的 message: {}",
        err
    );
    let seen = fake.shared.a2a_delete_seen.lock().unwrap();
    assert_eq!(
        seen.len(),
        1,
        "主删除失败即返回，不再遍历别名（旧实现会打第二次并返回 Ok(0)）: {:?}",
        *seen
    );
}


/// P2-1：自省查询对端挂起时，短超时客户端必须让整条收件箱在 30 秒内返回。
/// 旧实现用 30s 客户端 + 3 次重试、退避 0 秒加 1 秒，单次 `get_allowed_ns`
/// 最坏约 91 秒（握手正常）或 121 秒（握手也挂起）；新实现约 16 秒（握手
/// 正常）或 21 秒（握手也挂起）。30 秒断言既能在旧实现上稳定红灯，又给
/// 新实现留出余量。
#[tokio::test]
async fn introspection_hang_returns_within_30s() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_hang_ns_20261213";
    const OWN_NS: &str = "agent/cs-pufa-2nd-thermal_engineering_u_hang_ns_20261213";
    let fake = FakeMcp::spawn(
        vec![FakeId {
            agent_id: CALLER,
            display_name: CALLER,
            badge: "test-badge",
            // 回退钥匙必须自洽，才能证明挂起后仍能完成收件箱读取
            ns_column: OWN_NS,
            admin: false,
            allowed_ns_error: false,
            recv_status_error: false,
            archived: false,
        }],
        vec![],
    );
    fake.shared
        .hang_get_allowed_ns_ids
        .lock()
        .unwrap()
        .push(CALLER.to_string());
    let agent = test_agent(&fake.addr);

    let started = std::time::Instant::now();
    let res = tokio::time::timeout(
        Duration::from_secs(30),
        agent.collab_inbox_raw(CALLER, "test-badge", 50),
    )
    .await;
    let elapsed = started.elapsed();
    assert!(
        res.is_ok(),
        "旧实现自省查询最坏约 91 秒（握手正常）或 121 秒（握手也挂起），必须在 30 秒内返回: {:?}",
        res
    );
    let inner = res.unwrap();
    assert!(
        inner.is_ok(),
        "回退 agent/{{id}} 且 ns 自洽时应收件箱成功: {:?}",
        inner
    );
    assert!(
        elapsed < Duration::from_secs(30),
        "耗时应小于 30 秒，实测 {:?}",
        elapsed
    );
    let msgs = inner.unwrap();
    assert_eq!(
        msgs.len(),
        1,
        "回退后仍应读到自己的信: {:?}",
        msgs
    );
    let expect_id = format!("msg-{}", CALLER);
    assert_eq!(msgs[0]["id"].as_str(), Some(expect_id.as_str()));
    let seen = fake.shared.a2a_recv_seen.lock().unwrap();
    let (auth_id, ns) = seen.last().expect("应记录 a2a_recv 调用");
    assert_eq!(auth_id.as_str(), CALLER);
    assert_eq!(
        ns.as_deref(),
        Some(OWN_NS),
        "挂起后应回退到自洽钥匙 agent/{{id}}，实传 {:?}",
        *seen
    );
    // 丁 P3-1：断言挂起注入确实命中——否则用例会在接近 0 秒时假绿，
    // 短超时路径完全没被覆盖。
    assert!(
        fake.shared.hang_hits.load(Ordering::SeqCst) >= 1,
        "挂起注入必须命中（hang_hits 应 >= 1，实测 {}）",
        fake.shared.hang_hits.load(Ordering::SeqCst)
    );
}

/// P3-2：消息只存在于别名信箱，别名删除业务失败时不能报 404「消息不存在」。
/// 主收件箱删除得 0 且状态正常，别名侧失败必须把故障与「不存在」区分开。
#[tokio::test]
async fn alias_only_delete_business_failure_is_not_not_found() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_alias_only_del_20261213";
    const BROTHER: &str = "cs-pufa-2nd-thermal_yunxing_u_alias_only_del_20261213";
    let raw = json!({
        "id": "msg-alias-only",
        "from": "agent:bob",
        "time": "2026-12-13T10:00:00",
        "content": json!({"type":"message","subject":"别名独占信","body":"只在兄弟信箱"}).to_string(),
    });
    let fake = FakeMcp::spawn(
        vec![
            FakeId {
                agent_id: CALLER,
                display_name: "李四",
                badge: "test-badge",
                ns_column: "agent/lisi-alias-only,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: BROTHER,
                display_name: "李四",
                badge: "badge-brother-1",
                ns_column: "agent/lisi-alias-only,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
        ],
        vec![(BROTHER, raw)],
    );
    // 兄弟行 a2a_delete 门通过后返回 status=error（memoria DB 故障）
    fake.shared
        .delete_status_error_ids
        .lock()
        .unwrap()
        .push(BROTHER.to_string());
    let agent = test_agent(&fake.addr);

    let res = agent
        .collab_delete_message(CALLER, "test-badge", "msg-alias-only")
        .await.map(|o| o.deleted);
    assert!(
        res.is_err(),
        "别名侧故障不得报 Ok(0)→handler 404「消息不存在」: {:?}",
        res
    );
    let err = res.unwrap_err();
    assert!(
        err.contains("主收件箱无此消息，别名副本删除未成功，请重试"),
        "错误应区分「不存在」与「别名删除失败」: {}",
        err
    );
    let seen = fake.shared.a2a_delete_seen.lock().unwrap();
    assert_eq!(
        seen.iter().filter(|(a, _)| a == CALLER).count(),
        1,
        "主收件箱应尝试一次删除并得 0: {:?}",
        *seen
    );
    assert_eq!(
        seen.iter().filter(|(a, _)| a == BROTHER).count(),
        1,
        "别名副本应尝试一次删除并失败: {:?}",
        *seen
    );
    let mb = fake.shared.mailboxes.lock().unwrap();
    assert_eq!(
        mb.get(BROTHER).map(|v| v.len()).unwrap_or(0),
        1,
        "别名副本本轮未删成功，必须保留以便重试: {:?}",
        mb.get(BROTHER)
    );
}

/// P3-3：`agent_list` 第一次失败时不得缓存空别名列表；第二次必须回源并合并兄弟消息。
#[tokio::test]
async fn transient_agent_list_failure_is_not_cached() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_alias_list_retry_20261213";
    const BROTHER: &str = "cs-pufa-2nd-thermal_yunxing_u_alias_list_retry_20261213";
    let caller_raw = json!({
        "id": "msg-main-list",
        "from": "agent:alice",
        "time": "2026-12-13T10:00:00",
        "content": json!({"type":"message","subject":"主身份信","body":"主行"}).to_string(),
    });
    let brother_raw = json!({
        "id": "msg-brother-list",
        "from": "agent:bob",
        "time": "2026-12-13T09:00:00",
        "content": json!({"type":"message","subject":"兄弟行信","body":"兄弟行"}).to_string(),
    });
    let fake = FakeMcp::spawn(
        vec![
            FakeId {
                agent_id: CALLER,
                display_name: "李四",
                badge: "test-badge",
                ns_column: "agent/lisi-alias-list,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: BROTHER,
                display_name: "李四",
                badge: "badge-brother-1",
                ns_column: "agent/lisi-alias-list,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
        ],
        vec![(CALLER, caller_raw), (BROTHER, brother_raw)],
    );
    *fake.shared.agent_list_flaky_once.lock().unwrap() = true;
    let agent = test_agent(&fake.addr);

    let first = agent.collab_inbox_merged(CALLER, "test-badge", 50).await;
    assert!(
        first.is_ok(),
        "第一次 agent_list 失败时主身份收件箱仍应可用: {:?}",
        first
    );
    let first_msgs = first.unwrap();
    assert_eq!(
        first_msgs.len(),
        1,
        "第一次 agent_list 失败时只应看到主身份消息: {:?}",
        first_msgs
    );

    let second = agent.collab_inbox_merged(CALLER, "test-badge", 50).await;
    assert!(
        second.is_ok(),
        "第二次 agent_list 应成功并合并兄弟消息: {:?}",
        second
    );
    let second_msgs = second.unwrap();
    assert_eq!(
        second_msgs.len(),
        2,
        "第二次必须回源 agent_list 并合并兄弟消息（旧实现缓存空列表）: {:?}",
        second_msgs
    );
    assert!(
        second_msgs
            .iter()
            .any(|m| m["id"].as_str() == Some("msg-brother-list")),
        "第二次结果必须含兄弟行消息: {:?}",
        second_msgs
    );
    assert_eq!(
        fake.shared.agent_list_calls.load(Ordering::SeqCst),
        2,
        "agent_list 必须被调用两次（失败不缓存）"
    );
}

/// 甲 P2-1：memoria `agent_list` 的业务级 `{"status":"error"}`（HTTP 200 +
/// JSON-RPC 成功、无 agents 字段）不得被当成「已解析的空」缓存 60 秒。
/// 必须返回 Err、打 warn、下一次回源。
#[tokio::test]
async fn agent_list_status_error_is_not_cached() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_alias_list_status_20261213";
    const BROTHER: &str = "cs-pufa-2nd-thermal_yunxing_u_alias_list_status_20261213";
    let caller_raw = json!({
        "id": "msg-main-status-list",
        "from": "agent:alice",
        "time": "2026-12-13T10:00:00",
        "content": json!({"type":"message","subject":"主身份信","body":"主行"}).to_string(),
    });
    let brother_raw = json!({
        "id": "msg-brother-status-list",
        "from": "agent:bob",
        "time": "2026-12-13T09:00:00",
        "content": json!({"type":"message","subject":"兄弟行信","body":"兄弟行"}).to_string(),
    });
    let fake = FakeMcp::spawn(
        vec![
            FakeId {
                agent_id: CALLER,
                display_name: "李四",
                badge: "test-badge",
                ns_column: "agent/lisi-alias-list-status,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: BROTHER,
                display_name: "李四",
                badge: "badge-brother-status",
                ns_column: "agent/lisi-alias-list-status,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
        ],
        vec![(CALLER, caller_raw), (BROTHER, brother_raw)],
    );
    *fake.shared.agent_list_status_error_once.lock().unwrap() = true;
    let agent = test_agent(&fake.addr);

    let (buf, _guard) = capture_logs();
    let first = agent.collab_inbox_merged(CALLER, "test-badge", 50).await;
    drop(_guard);
    let logs = String::from_utf8_lossy(&buf.lock().unwrap()).to_string();

    assert!(
        first.is_ok(),
        "第一次 agent_list 业务失败时主身份收件箱仍应可用: {:?}",
        first
    );
    let first_msgs = first.unwrap();
    assert_eq!(
        first_msgs.len(),
        1,
        "第一次 agent_list 业务失败时只应看到主身份消息（旧实现把业务错误当空缓存）: {:?}",
        first_msgs
    );
    let second = agent.collab_inbox_merged(CALLER, "test-badge", 50).await;
    assert!(
        second.is_ok(),
        "第二次 agent_list 应成功并合并兄弟消息: {:?}",
        second
    );
    let second_msgs = second.unwrap();
    assert_eq!(
        second_msgs.len(),
        2,
        "第二次必须回源 agent_list 并合并兄弟消息（旧实现把业务错误缓存成空列表 60 秒）: {:?}",
        second_msgs
    );
    assert!(
        second_msgs
            .iter()
            .any(|m| m["id"].as_str() == Some("msg-brother-status-list")),
        "第二次结果必须含兄弟行消息: {:?}",
        second_msgs
    );
    assert_eq!(
        fake.shared.agent_list_calls.load(Ordering::SeqCst),
        2,
        "agent_list 必须被调用两次（业务错误不缓存）"
    );
    // warn 断言置后：先让「现状缓存空列表」的红灯（第二次仍 1 封）直接命中，
    // 再校验降级留痕。
    assert!(
        logs.contains("collab_alias_ns_pairs: agent_list 查询失败，别名合并本轮降级"),
        "业务级 status:error 必须打 warn（此前早退是静默的）。捕获日志:\n{}",
        logs
    );
}

/// 甲 P2-1：消息只存在于别名信箱，`agent_list` 业务失败时无法确认别名副本，
/// 删除必须返回可重试 Err，不得 `Ok(0)` → handler 404「消息不存在」。
#[tokio::test]
async fn agent_list_status_error_alias_only_delete_is_not_not_found() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_alias_only_list_err_20261213";
    const BROTHER: &str = "cs-pufa-2nd-thermal_yunxing_u_alias_only_list_err_20261213";
    let raw = json!({
        "id": "msg-alias-only-list-err",
        "from": "agent:bob",
        "time": "2026-12-13T10:00:00",
        "content": json!({"type":"message","subject":"别名独占信","body":"只在兄弟信箱"}).to_string(),
    });
    let fake = FakeMcp::spawn(
        vec![
            FakeId {
                agent_id: CALLER,
                display_name: "李四",
                badge: "test-badge",
                ns_column: "agent/lisi-alias-only-list-err,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: BROTHER,
                display_name: "李四",
                badge: "badge-brother-alias-only-err",
                ns_column: "agent/lisi-alias-only-list-err,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
        ],
        vec![(BROTHER, raw)],
    );
    *fake.shared.agent_list_status_error_once.lock().unwrap() = true;
    let agent = test_agent(&fake.addr);

    let res = agent
        .collab_delete_message(CALLER, "test-badge", "msg-alias-only-list-err")
        .await.map(|o| o.deleted);
    assert!(
        res.is_err(),
        "agent_list 业务失败时别名副本存在性未知，不得报 Ok(0)→handler 404: {:?}",
        res
    );
    let err = res.unwrap_err();
    assert!(
        err.contains("主收件箱无此消息，别名副本删除未成功，请重试"),
        "应沿用既有别名失败口径: {}",
        err
    );
    let seen = fake.shared.a2a_delete_seen.lock().unwrap();
    assert_eq!(
        seen.iter().filter(|(a, _)| a == CALLER).count(),
        1,
        "主收件箱应尝试一次删除并得 0: {:?}",
        *seen
    );
    assert_eq!(
        seen.iter().filter(|(a, _)| a == BROTHER).count(),
        0,
        "agent_list 失败时不得进入别名删除循环: {:?}",
        *seen
    );
    let mb = fake.shared.mailboxes.lock().unwrap();
    assert_eq!(
        mb.get(BROTHER).map(|v| v.len()).unwrap_or(0),
        1,
        "别名副本必须保留以便重试: {:?}",
        mb.get(BROTHER)
    );
}

/// 乙 P2-2：别名路径 `agent_list` 挂起时，5 秒短超时 admin 客户端必须让整条
/// 收件箱在 30 秒内返回。旧实现 30 秒客户端最坏约 91 秒（握手正常）/ 121 秒
/// （握手也挂起），被外层 30 秒超时判红。
#[tokio::test]
async fn agent_list_hang_returns_within_30s() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_hang_agent_list_20261213";
    const BROTHER: &str = "cs-pufa-2nd-thermal_yunxing_u_hang_agent_list_20261213";
    let fake = FakeMcp::spawn(
        vec![
            FakeId {
                agent_id: CALLER,
                display_name: "李四",
                badge: "test-badge",
                ns_column: "agent/lisi-hang-agent-list,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: BROTHER,
                display_name: "李四",
                badge: "badge-brother-hang-list",
                ns_column: "agent/lisi-hang-agent-list,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
        ],
        vec![],
    );
    fake.shared.hang_agent_list.store(true, Ordering::SeqCst);
    let agent = test_agent(&fake.addr);

    let started = std::time::Instant::now();
    let res = tokio::time::timeout(
        Duration::from_secs(30),
        agent.collab_inbox_merged(CALLER, "test-badge", 50),
    )
    .await;
    let elapsed = started.elapsed();
    assert!(
        res.is_ok(),
        "旧实现 agent_list 最坏约 91 秒（握手正常）或 121 秒（握手也挂起），必须在 30 秒内返回: {:?}",
        res
    );
    let inner = res.unwrap();
    assert!(
        inner.is_ok(),
        "agent_list 挂起时主身份收件箱仍应可用: {:?}",
        inner
    );
    assert!(
        elapsed < Duration::from_secs(30),
        "耗时应小于 30 秒，实测 {:?}",
        elapsed
    );
    let msgs = inner.unwrap();
    assert_eq!(
        msgs.len(),
        1,
        "别名枚举失败按空处理，只应看到主身份消息: {:?}",
        msgs
    );
    let expect_id = format!("msg-{}", CALLER);
    assert_eq!(msgs[0]["id"].as_str(), Some(expect_id.as_str()));
    // 乙命中断言：挂起注入必须真的发生（否则 0 秒假绿，短超时路径未被覆盖）
    assert!(
        fake.shared.hang_agent_list_hits.load(Ordering::SeqCst) >= 1,
        "agent_list 挂起注入必须命中（hang_agent_list_hits 应 >= 1，实测 {}）",
        fake.shared.hang_agent_list_hits.load(Ordering::SeqCst)
    );
}

/// 丙 P3-4：别名 badge 取用 `register_agent` 挂起时，5 秒短超时 admin 客户端
/// 必须让整条收件箱在 30 秒内返回。旧实现 30 秒客户端最坏约 91/121 秒；
/// badge 失败返回 None，调用方已有 warn 并跳过该别名。
#[tokio::test]
async fn register_agent_hang_returns_within_30s() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_hang_register_agent_20261213";
    const BROTHER: &str = "cs-pufa-2nd-thermal_yunxing_u_hang_register_agent_20261213";
    let fake = FakeMcp::spawn(
        vec![
            FakeId {
                agent_id: CALLER,
                display_name: "李四",
                badge: "test-badge",
                ns_column: "agent/lisi-hang-register,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: BROTHER,
                display_name: "李四",
                badge: "badge-brother-hang-reg",
                ns_column: "agent/lisi-hang-register,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
        ],
        vec![],
    );
    fake.shared.hang_register_agent.store(true, Ordering::SeqCst);
    let agent = test_agent(&fake.addr);

    let started = std::time::Instant::now();
    let res = tokio::time::timeout(
        Duration::from_secs(30),
        agent.collab_inbox_merged(CALLER, "test-badge", 50),
    )
    .await;
    let elapsed = started.elapsed();
    assert!(
        res.is_ok(),
        "旧实现 register_agent 最坏约 91 秒（握手正常）或 121 秒（握手也挂起），必须在 30 秒内返回: {:?}",
        res
    );
    let inner = res.unwrap();
    assert!(
        inner.is_ok(),
        "register_agent 挂起时主身份收件箱仍应可用: {:?}",
        inner
    );
    assert!(
        elapsed < Duration::from_secs(30),
        "耗时应小于 30 秒，实测 {:?}",
        elapsed
    );
    let msgs = inner.unwrap();
    assert_eq!(
        msgs.len(),
        1,
        "badge 取不到时跳过该别名，只应看到主身份消息: {:?}",
        msgs
    );
    let expect_id = format!("msg-{}", CALLER);
    assert_eq!(msgs[0]["id"].as_str(), Some(expect_id.as_str()));
    // 丙命中断言：挂起注入必须真的发生（否则 0 秒假绿，短超时路径未被覆盖）
    assert!(
        fake.shared.hang_register_agent_hits.load(Ordering::SeqCst) >= 1,
        "register_agent 挂起注入必须命中（hang_register_agent_hits 应 >= 1，实测 {}）",
        fake.shared.hang_register_agent_hits.load(Ordering::SeqCst)
    );
}

/// 第 20 个用例：钉住 tracing 调用点兴趣缓存的线程竞态。
/// 另一个没有缓冲区的线程首次注册这个全新调用点后，本线程再命中它，
/// 日志必须仍然落进本线程的缓冲区。旧写法下稳定红，新写法下稳定绿。
#[test]
fn log_capture_survives_first_registration_on_another_thread() {
    // 1) 确保全局订阅器已装（进程内只装一次）
    ensure_global_subscriber();
    // 2) 当前线程挂日志缓冲区
    let (buf, _guard) = capture_logs();
    // 3) 另一个没有缓冲区的线程首次命中这个全新调用点
    std::thread::spawn(fresh_log_site).join().unwrap();
    // 4) 当前线程再命中同一调用点
    fresh_log_site();
    drop(_guard);
    // 5) 本线程缓冲区必须收到这行 warn
    let logs = String::from_utf8_lossy(&buf.lock().unwrap()).to_string();
    assert!(
        logs.contains("fresh site probe"),
        "无订阅器线程首注册不得把调用点兴趣缓存成 never。捕获日志:\n{}",
        logs
    );
}

/// 只在第 20 个用例里使用的全新调用点：别的用例从不触碰它，
/// 保证「首次注册」一定发生在我们指定的线程上。
fn fresh_log_site() {
    tracing::warn!(target: "collab_test_fresh_site", "fresh site probe");
}


/// 甲 P2-1：审批定位由用户点击触发，与 30 秒轮询不是一条路径——审批信落在
/// 别名信箱、主 `a2a_recv` 慢到 25 秒（> 20 秒轮询预算）时，`collab_find_message`
/// 仍必须走完别名阶段找到它。红灯形态：改动前 20 秒预算下主读一完就停，
/// 返回 `Ok(None)`。断言别名 1 的 recv 真被调用过，防止把审批定位改成不读别名。
/// 另断言定位耗时不少于 20 秒（慢读注入必须真的生效，否则 20 秒与 60 秒预算
/// 之分测不出来），以及不存在的 id 必须返回 `Ok(None)`（按 id 过滤必须生效）。
#[tokio::test]
async fn approval_locate_survives_slow_main_read() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_approval_locate_20261213";
    const ALIAS1: &str = "cs-pufa-2nd-thermal_yunxing_u_approval_locate_20261213";
    const ALIAS2: &str = "cs-pufa-2nd-thermal_operation_u_approval_locate_20261213";
    let approval_raw = json!({
        "id": "msg-approval-locate",
        "from": "agent:alice",
        "time": "2026-12-13T10:00:00",
        "content": json!({"type":"approval_request","subject":"审批请求","body":"待批"}).to_string(),
    });
    let fake = FakeMcp::spawn(
        vec![
            FakeId {
                agent_id: CALLER,
                display_name: "李四",
                badge: "test-badge",
                ns_column: "agent/lisi-approval-locate,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: ALIAS1,
                display_name: "李四",
                badge: "badge-alias1",
                ns_column: "agent/lisi-approval-locate,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: ALIAS2,
                display_name: "李四",
                badge: "badge-alias2",
                ns_column: "agent/lisi-approval-locate,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
        ],
        vec![(ALIAS1, approval_raw)],
    );
    // 主收件箱显式置空：未配置的身份首次读取会自动生成一封，会污染「审批信
    // 只在别名 1」的前提。审批信只放在别名 1 的信箱。
    fake.shared
        .mailboxes
        .lock()
        .unwrap()
        .insert(CALLER.to_string(), Vec::new());
    // 主 a2a_recv 慢响应 25 秒后正常返回：> 20 秒轮询预算，< 60 秒审批定位预算。
    fake.shared
        .delay_once
        .lock()
        .unwrap()
        .push((CALLER.to_string(), "a2a_recv".to_string(), 25));
    let agent = test_agent(&fake.addr);

    let locate_started = std::time::Instant::now();
    let found = agent
        .collab_find_message(CALLER, "test-badge", "msg-approval-locate")
        .await;
    assert!(
        found.is_ok(),
        "审批定位不应失败（handler 200/404 由上层裁定）: {:?}",
        found
    );
    // 慢读注入必须真的生效：主读取若立即返回，本用例在 20 秒预算下也会绿，
    // 就钉不住「审批定位用 60 秒预算」这件事。
    assert!(
        locate_started.elapsed() >= std::time::Duration::from_secs(20),
        "主 a2a_recv 应慢于 20 秒（25 秒延迟注入未生效？），实际 {:?}",
        locate_started.elapsed()
    );
    let m = found
        .unwrap()
        .expect("审批信在别名 1 信箱，主读慢于 20 秒预算时仍必须找到（改动前返回 None）");
    assert_eq!(
        m["id"].as_str(),
        Some("msg-approval-locate"),
        "找到的应是该审批信: {:?}",
        m
    );
    // 按 id 过滤必须生效：全系统只有这一封审批信，`find` 若忽略 id 也能绿。
    // 延迟条目只生效一次，这一次主读取立即返回。必须放在持有 seen 锁之前，
    // 假服务线程处理这次读取时要写 seen。
    let miss = agent
        .collab_find_message(CALLER, "test-badge", "msg-no-such-approval")
        .await;
    assert!(
        matches!(miss, Ok(None)),
        "不存在的消息 id 不得被定位成任何一封（按 id 过滤失效）: {:?}",
        miss
    );
    let seen = fake.shared.a2a_recv_seen.lock().unwrap();
    let alias1_calls = seen.iter().filter(|(a, _)| a == ALIAS1).count();
    assert!(
        alias1_calls >= 1,
        "审批定位必须真正读过别名 1（命中 {} 次），不得靠不读别名假绿: {:?}",
        alias1_calls,
        *seen
    );
}

/// 丁 P2-1：主收件箱读成功但已耗尽别名阶段时间预算时，别名循环必须立刻停，
/// 不得逐个别名串行放大全局锁占用。主 `a2a_recv` 慢响应 21 秒（> 20 秒预算）。
/// 红灯形态：改动前别名 a2a_recv 请求数等于别名个数 2。
#[tokio::test]
async fn alias_loop_stops_after_budget_read() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_alias_budget_read_20261213";
    const ALIAS1: &str = "cs-pufa-2nd-thermal_yunxing_u_alias_budget_read_20261213";
    const ALIAS2: &str = "cs-pufa-2nd-thermal_operation_u_alias_budget_read_20261213";
    let caller_raw = json!({
        "id": "msg-budget-read-main",
        "from": "agent:alice",
        "time": "2026-12-13T10:00:00",
        "content": json!({"type":"message","subject":"主身份信","body":"主行"}).to_string(),
    });
    let fake = FakeMcp::spawn(
        vec![
            FakeId {
                agent_id: CALLER,
                display_name: "李四",
                badge: "test-badge",
                ns_column: "agent/lisi-budget-read,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: ALIAS1,
                display_name: "李四",
                badge: "badge-alias1",
                ns_column: "agent/lisi-budget-read,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: ALIAS2,
                display_name: "李四",
                badge: "badge-alias2",
                ns_column: "agent/lisi-budget-read,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },

        ],
        vec![(CALLER, caller_raw)],
    );
    // 主身份 a2a_recv 慢响应 21 秒后正常返回：预算自函数入口计时，读完主
    // 收件箱已超 20 秒，别名循环第一句必须判停。只生效一次，别名侧不受影响。
    fake.shared
        .delay_once
        .lock()
        .unwrap()
        .push((CALLER.to_string(), "a2a_recv".to_string(), 21));
    let agent = test_agent(&fake.addr);

    let (buf, _guard) = capture_logs();
    let res = agent.collab_inbox_merged(CALLER, "test-badge", 50).await;
    let logs = String::from_utf8_lossy(&buf.lock().unwrap()).to_string();
    drop(_guard);

    assert!(res.is_ok(), "主读写成功应映射 handler 200: {:?}", res);
    let seen = fake.shared.a2a_recv_seen.lock().unwrap();
    let alias_calls = seen
        .iter()
        .filter(|(a, _)| a == ALIAS1 || a == ALIAS2)
        .count();
    assert_eq!(
        alias_calls,
        0,
        "超预算后不得再调用任何别名 a2a_recv（改动前应为别名个数 2）: {:?}",
        *seen
    );
    drop(seen);
    let msgs = res.unwrap();
    assert_eq!(
        msgs.len(),
        1,
        "预算内别名被截断，只应剩主身份消息: {:?}",
        msgs
    );
    assert_eq!(
        msgs[0]["id"].as_str(),
        Some("msg-budget-read-main"),
        "应含主身份消息"
    );
    assert!(
        logs.contains("collab_inbox_merged: 别名阶段超出时间预算，停止处理剩余别名，其消息本轮不可见"),
        "超预算必须打 target: collab warn。捕获日志:\n{}",
        logs
    );
    assert!(
        logs.contains(ALIAS1),
        "预算 warn 必须带被跳过的别名 id {}: 捕获日志:\n{}",
        ALIAS1,
        logs
    );
    assert!(
        logs.contains(ALIAS2),
        "预算 warn 必须带被跳过的别名 id {}: 捕获日志:\n{}",
        ALIAS2,
        logs
    );
}

/// 丁 P2-1：主收件箱删除成功但耗尽别名预算时，别名删除循环必须立刻停。
/// 主 `a2a_delete` 慢响应 21 秒后正常返回 `deleted: 1`，消息只在主收件箱。
#[tokio::test]
async fn alias_loop_stops_after_budget_delete_main_hit() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_alias_budget_del_hit_20261213";
    const ALIAS1: &str = "cs-pufa-2nd-thermal_yunxing_u_alias_budget_del_hit_20261213";
    const ALIAS2: &str = "cs-pufa-2nd-thermal_operation_u_alias_budget_del_hit_20261213";
    let raw = json!({
        "id": "msg-budget-del-hit",
        "from": "agent:alice",
        "time": "2026-12-13T10:00:00",
        "content": json!({"type":"message","subject":"待删","body":"只在主收件箱"}).to_string(),
    });
    let fake = FakeMcp::spawn(
        vec![
            FakeId {
                agent_id: CALLER,
                display_name: "李四",
                badge: "test-badge",
                ns_column: "agent/lisi-budget-del,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: ALIAS1,
                display_name: "李四",
                badge: "badge-alias1",
                ns_column: "agent/lisi-budget-del,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: ALIAS2,
                display_name: "李四",
                badge: "badge-alias2",
                ns_column: "agent/lisi-budget-del,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },

        ],
        vec![(CALLER, raw)],
    );
    fake.shared
        .delay_once
        .lock()
        .unwrap()
        .push((CALLER.to_string(), "a2a_delete".to_string(), 21));
    let agent = test_agent(&fake.addr);

    let res = agent
        .collab_delete_message(CALLER, "test-badge", "msg-budget-del-hit")
        .await.map(|o| o.deleted);
    assert_eq!(
        res,
        Ok(1),
        "主删除成功应映射 handler 200 且 deleted=1: {:?}",
        res
    );
    let seen = fake.shared.a2a_delete_seen.lock().unwrap();
    let alias_calls = seen
        .iter()
        .filter(|(a, _)| a == ALIAS1 || a == ALIAS2)
        .count();
    assert_eq!(
        alias_calls,
        0,
        "超预算后不得再调用任何别名 a2a_delete（改动前应为别名个数 2）: {:?}",
        *seen
    );
}

/// 丁 P2-1 + P3-2：主收件箱无此消息（`deleted: 0`）且预算耗尽时，别名副本
/// 未删除必须判别名失败——handler 返回 502「主收件箱无此消息…请重试」，
/// 不得 Ok(0) → 404。红灯形态：改动前别名 a2a_delete 请求数为别名个数 2。
#[tokio::test]
async fn alias_loop_stops_after_budget_delete_main_miss() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_alias_budget_del_miss_20261213";
    const ALIAS1: &str = "cs-pufa-2nd-thermal_yunxing_u_alias_budget_del_miss_20261213";
    const ALIAS2: &str = "cs-pufa-2nd-thermal_operation_u_alias_budget_del_miss_20261213";
    let fake = FakeMcp::spawn(
        vec![
            FakeId {
                agent_id: CALLER,
                display_name: "李四",
                badge: "test-badge",
                ns_column: "agent/lisi-budget-del,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: ALIAS1,
                display_name: "李四",
                badge: "badge-alias1",
                ns_column: "agent/lisi-budget-del,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: ALIAS2,
                display_name: "李四",
                badge: "badge-alias2",
                ns_column: "agent/lisi-budget-del,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },

        ],
        vec![],
    );
    fake.shared
        .delay_once
        .lock()
        .unwrap()
        .push((CALLER.to_string(), "a2a_delete".to_string(), 21));
    let agent = test_agent(&fake.addr);

    let (buf, _guard) = capture_logs();
    let res = agent
        .collab_delete_message(CALLER, "test-badge", "msg-budget-del-miss")
        .await.map(|o| o.deleted);
    let logs = String::from_utf8_lossy(&buf.lock().unwrap()).to_string();
    let seen = fake.shared.a2a_delete_seen.lock().unwrap();
    let alias_calls = seen
        .iter()
        .filter(|(a, _)| a == ALIAS1 || a == ALIAS2)
        .count();
    assert_eq!(
        alias_calls,
        0,
        "超预算后不得再调用任何别名 a2a_delete（改动前应为别名个数 2）: {:?}",
        *seen
    );
    drop(seen);
    assert_eq!(
        res,
        Err("主收件箱无此消息，别名副本删除未成功，请重试".to_string()),
        "主 miss 且别名未删必须返回可重试业务错误（handler 502），不得 Ok(0)→404: {:?}",
        res
    );
    assert!(
        logs.contains(ALIAS1),
        "预算 warn 必须带被跳过的别名 id {}: 捕获日志:\n{}",
        ALIAS1,
        logs
    );
    assert!(
        logs.contains(ALIAS2),
        "预算 warn 必须带被跳过的别名 id {}: 捕获日志:\n{}",
        ALIAS2,
        logs
    );
    drop(_guard);
}

/// 丁 P3-1：`agent_list` 返回 `status: "ok"` 但缺 `agents` 数组不是「已解析
/// 的空」——必须打 warn、不写 60 秒缓存，下一次调用立刻回源。假服务第一次
/// 返回畸形成功态，第二次返回正常行。红灯形态：改动前第二次命中缓存不回源。
#[tokio::test]
async fn agent_list_without_agents_is_not_cached() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_alias_list_noagents_20261213";
    const ALIAS1: &str = "cs-pufa-2nd-thermal_yunxing_u_alias_list_noagents_20261213";
    let caller_raw = json!({
        "id": "msg-noagents-main",
        "from": "agent:alice",
        "time": "2026-12-13T10:00:00",
        "content": json!({"type":"message","subject":"主身份信","body":"主行"}).to_string(),
    });
    let alias_raw = json!({
        "id": "msg-noagents-alias",
        "from": "agent:bob",
        "time": "2026-12-13T09:00:00",
        "content": json!({"type":"message","subject":"别名信","body":"兄弟行"}).to_string(),
    });
    let fake = FakeMcp::spawn(
        vec![
            FakeId {
                agent_id: CALLER,
                display_name: "李四",
                badge: "test-badge",
                ns_column: "agent/lisi-noagents,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: ALIAS1,
                display_name: "李四",
                badge: "badge-alias1",
                ns_column: "agent/lisi-noagents,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },

        ],
        vec![(CALLER, caller_raw), (ALIAS1, alias_raw)],
    );
    // 第一次 admin agent_list 返回 status:ok 但无 agents 字段，用后恢复
    *fake.shared.agent_list_missing_agents_once.lock().unwrap() = true;
    let agent = test_agent(&fake.addr);

    let (buf, _guard) = capture_logs();
    let first = agent.collab_inbox_merged(CALLER, "test-badge", 50).await;
    let first_logs = String::from_utf8_lossy(&buf.lock().unwrap()).to_string();
    assert!(
        first.is_ok(),
        "第一次缺 agents 时主身份收件箱仍应可用（handler 200）: {:?}",
        first
    );
    let first_msgs = first.as_ref().expect("第一次应成功");
    assert_eq!(
        first_msgs.len(),
        1,
        "第一次只应看到主身份消息（畸形成功态不得被当空缓存）: {:?}",
        first
    );

    let second = agent.collab_inbox_merged(CALLER, "test-badge", 50).await;
    assert!(
        second.is_ok(),
        "第二次 agent_list 应成功并合并别名: {:?}",
        second
    );
    let second_msgs = second.unwrap();
    assert_eq!(
        second_msgs.len(),
        2,
        "第二次必须回源并合并别名消息（改动前命中 60 秒缓存、仍只有主身份 1 封）: {:?}",
        second_msgs
    );
    assert!(
        second_msgs
            .iter()
            .any(|m| m["id"].as_str() == Some("msg-noagents-alias")),
        "第二次结果必须含别名消息: {:?}",
        second_msgs
    );
    assert_eq!(
        fake.shared.agent_list_calls.load(Ordering::SeqCst),
        2,
        "agent_list 必须被调用两次（缺 agents 不写缓存；改动前第二次命中缓存为 1 次）"
    );
    assert!(
        first_logs.contains("agent_list 返回体缺 agents 数组"),
        "缺 agents 必须以专属 Err 上报（此前静默当空）。捕获日志:\n{}",
        first_logs
    );
    assert!(
        first_logs.contains("collab_alias_ns_pairs: agent_list 查询失败，别名合并本轮降级"),
        "缺 agents 必须打 warn。捕获日志:\n{}",
        first_logs
    );
    drop(_guard);
}

/// 特征化 2026-12-14（归档别名读侧）。钉住现状，不改行为。
///
/// 三点。
/// 1. 别名 2 已归档。真实 memoria `agent_list` 不下发归档行（`C:\services\memoria-open\src\mcp_server.rs` 2948-2951）。假服务等价过滤，别名集合只有别名 1。
/// 2. 未归档的别名 1 信箱里有一封 M1。合并视图看得到 M1，证明同名别名路径照常工作。
/// 3. 归档的别名 2 信箱里有一封 M2。合并视图看不到 M2，且别名 2 的 `a2a_recv` 一次都没被调用。
///
/// 主身份信箱不预置，首次读取由假服务自动回放一封。这样 M1 可见性完全由别名 1 贡献，控制更干净。
/// 这是特征化测试。归档别名行的历史消息读不到是已知并接受的行为。
/// 老大 2026-12-13 裁定补测试，不改行为。
#[tokio::test]
async fn archived_alias_merged_inbox_hides_message() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_archived_alias_read_20261214";
    const ALIAS1: &str = "cs-pufa-2nd-thermal_yunxing_u_archived_alias_read_20261214";
    const ALIAS2: &str = "cs-pufa-2nd-thermal_operation_u_archived_alias_read_20261214";
    const M1: &str = "msg-archived-alias-read-m1";
    const M2: &str = "msg-archived-alias-read-m2";
    let m1_raw = json!({
        "id": M1,
        "from": "agent:alice",
        "time": "2026-12-14T10:00:00",
        "content": json!({"type":"message","subject":"别名 1 的信","body":"未归档别名"}).to_string(),
    });
    let m2_raw = json!({
        "id": M2,
        "from": "agent:bob",
        "time": "2026-12-14T09:00:00",
        "content": json!({"type":"message","subject":"别名 2 的信","body":"归档别名"}).to_string(),
    });
    let fake = FakeMcp::spawn(
        vec![
            FakeId {
                agent_id: CALLER,
                display_name: "李四",
                badge: "test-badge",
                ns_column: "agent/lisi-archived-read,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: ALIAS1,
                display_name: "李四",
                badge: "badge-arch-alias1-read",
                ns_column: "agent/lisi-archived-read,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: ALIAS2,
                display_name: "李四",
                badge: "badge-arch-alias2-read",
                ns_column: "agent/lisi-archived-read,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: true,
            },
        ],
        vec![(ALIAS1, m1_raw), (ALIAS2, m2_raw)],
    );
    let agent = test_agent(&fake.addr);

    let res = agent.collab_inbox_merged(CALLER, "test-badge", 50).await;
    assert!(res.is_ok(), "合并收件箱不应失败: {:?}", res);
    let msgs = res.unwrap();
    assert_eq!(
        msgs.len(),
        2,
        "应为主身份自动回放信加别名 1 的 M1 共两封: {:?}",
        msgs
    );
    assert!(
        msgs.iter().any(|m| m["id"].as_str() == Some(M1)),
        "未归档别名 1 的 M1 必须可见: {:?}",
        msgs
    );
    assert!(
        msgs.iter().all(|m| m["id"].as_str() != Some(M2)),
        "归档别名 2 的 M2 不得出现（现状钉住）: {:?}",
        msgs
    );
    {
        let seen = fake.shared.a2a_recv_seen.lock().unwrap();
        assert_eq!(
            seen.iter().filter(|(a, _)| a == CALLER).count(),
            1,
            "主身份收件箱应读一次: {:?}",
            *seen
        );
        assert_eq!(
            seen.iter().filter(|(a, _)| a == ALIAS1).count(),
            1,
            "别名 1 的收件箱应读一次: {:?}",
            *seen
        );
        assert_eq!(
            seen.iter().filter(|(a, _)| a == ALIAS2).count(),
            0,
            "别名 2 已归档，不得调用其 a2a_recv（现状钉住）: {:?}",
            *seen
        );
    }
}

/// 特征化 2026-12-14（归档别名删侧）。钉住现状，不改行为。
///
/// 三点。
/// 1. 别名 2 已归档。真实 memoria `agent_list` 不下发归档行（`C:\services\memoria-open\src\mcp_server.rs` 2948-2951）。假服务等价过滤，删侧别名集合没有它。
/// 2. 删归档别名 2 信箱里独占的 M2。主收件箱与可见的别名 1 都删不到，返回 `Ok(0)`。别名 2 的 `a2a_delete` 一次都没被调用，M2 仍留在它信箱里。
/// 3. 再删 M1。主收件箱与别名 1 各有一份，返回 `Ok(2)`，别名 1 的副本被删。
///
/// 任务原设想第 2 点断言 `Err`。实测主与可见别名删除都返回 status:ok 且 deleted:0，`alias_failed` 保持 false，不满足 `src/agent.rs` 11687 的 `total == 0 && alias_failed` 条件，故实测为 `Ok(0)`。
/// 这是特征化测试。归档别名行的历史消息删不掉是已知并接受的行为。
/// 老大 2026-12-13 裁定补测试，不改行为。
#[tokio::test]
async fn archived_alias_delete_cannot_remove_message() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_archived_alias_del_20261214";
    const ALIAS1: &str = "cs-pufa-2nd-thermal_yunxing_u_archived_alias_del_20261214";
    const ALIAS2: &str = "cs-pufa-2nd-thermal_operation_u_archived_alias_del_20261214";
    const M1: &str = "msg-archived-alias-del-m1";
    const M2: &str = "msg-archived-alias-del-m2";
    let m1_raw = json!({
        "id": M1,
        "from": "agent:alice",
        "time": "2026-12-14T10:00:00",
        "content": json!({"type":"message","subject":"共享的信","body":"主与别名 1 各一份"}).to_string(),
    });
    let m2_raw = json!({
        "id": M2,
        "from": "agent:bob",
        "time": "2026-12-14T09:00:00",
        "content": json!({"type":"message","subject":"归档别名的信","body":"只在别名 2"}).to_string(),
    });
    let fake = FakeMcp::spawn(
        vec![
            FakeId {
                agent_id: CALLER,
                display_name: "李四",
                badge: "test-badge",
                ns_column: "agent/lisi-archived-del,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: ALIAS1,
                display_name: "李四",
                badge: "badge-arch-alias1-del",
                ns_column: "agent/lisi-archived-del,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: ALIAS2,
                display_name: "李四",
                badge: "badge-arch-alias2-del",
                ns_column: "agent/lisi-archived-del,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: true,
            },
        ],
        vec![(CALLER, m1_raw.clone()), (ALIAS1, m1_raw), (ALIAS2, m2_raw)],
    );
    let agent = test_agent(&fake.addr);

    let res = agent.collab_delete_message(CALLER, "test-badge", M2).await.map(|o| o.deleted);
    assert_eq!(
        res,
        Ok(0),
        "删不掉，主与可见别名都无此信（现状钉住）: {:?}",
        res
    );
    {
        let seen = fake.shared.a2a_delete_seen.lock().unwrap();
        assert_eq!(
            seen.iter().filter(|(a, _)| a == ALIAS2).count(),
            0,
            "别名 2 已归档，不得调用其 a2a_delete: {:?}",
            *seen
        );
    }
    {
        let mb = fake.shared.mailboxes.lock().unwrap();
        assert_eq!(
            mb.get(ALIAS2).map(|v| v.len()),
            Some(1),
            "M2 必须仍在归档别名 2 信箱里（删不掉）: {:?}",
            mb.get(ALIAS2)
        );
    }

    let res1 = agent.collab_delete_message(CALLER, "test-badge", M1).await.map(|o| o.deleted);
    assert_eq!(
        res1,
        Ok(2),
        "主收件箱与别名 1 的 M1 都应删除: {:?}",
        res1
    );
    {
        let seen = fake.shared.a2a_delete_seen.lock().unwrap();
        assert_eq!(
            seen.iter().filter(|(a, _)| a == ALIAS2).count(),
            0,
            "两次删除都不得调用别名 2: {:?}",
            *seen
        );
    }
    {
        let mb = fake.shared.mailboxes.lock().unwrap();
        assert!(
            mb.get(CALLER).map(|v| v.is_empty()).unwrap_or(true),
            "主收件箱 M1 应删净: {:?}",
            mb.get(CALLER)
        );
        assert!(
            mb.get(ALIAS1).map(|v| v.is_empty()).unwrap_or(true),
            "别名 1 的 M1 副本应删净: {:?}",
            mb.get(ALIAS1)
        );
        assert_eq!(
            mb.get(ALIAS2).map(|v| v.len()),
            Some(1),
            "归档别名 2 的 M2 不受影响: {:?}",
            mb.get(ALIAS2)
        );
    }
}


/// 单元一行为锁（2026-12-14，十四条裁定第 14 条）：删侧预算 warn 的 id 字段
/// 必须按 Debug（?）渲染——消息 id 里的真实换行与 ESC 若按 Display（%）原样写出，
/// 后续伪造内容会被顶成一条独立日志行。做法照抄
/// `alias_loop_stops_after_budget_delete_main_miss`：主 a2a_delete 延迟 21 秒
/// 耗尽 20 秒别名预算，循环首句即判停并打 warn。
#[tokio::test]
async fn delete_log_escapes_control_chars_in_msg_id() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_log_esc_20261214";
    const ALIAS1: &str = "cs-pufa-2nd-thermal_yunxing_u_log_esc_20261214";
    const ALIAS2: &str = "cs-pufa-2nd-thermal_operation_u_log_esc_20261214";
    const FORGED: &str = "evil-forged-line-20261214";
    let fake = FakeMcp::spawn(
        vec![
            FakeId {
                agent_id: CALLER,
                display_name: "李四",
                badge: "test-badge",
                ns_column: "agent/lisi-log-esc,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: ALIAS1,
                display_name: "李四",
                badge: "badge-alias1",
                ns_column: "agent/lisi-log-esc,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: ALIAS2,
                display_name: "李四",
                badge: "badge-alias2",
                ns_column: "agent/lisi-log-esc,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
        ],
        vec![],
    );
    fake.shared
        .delay_once
        .lock()
        .unwrap()
        .push((CALLER.to_string(), "a2a_delete".to_string(), 21));
    let agent = test_agent(&fake.addr);
    // 真实换行 + ESC：Display 会原样写出换行，Debug 会转义成 \n 与 \u{1b}
    let msg_id = format!("msg-log-esc\n{}\x1b[31m", FORGED);

    let (buf, _guard) = capture_logs();
    let res = agent.collab_delete_message(CALLER, "test-badge", &msg_id).await.map(|o| o.deleted);
    let logs = String::from_utf8_lossy(&buf.lock().unwrap()).to_string();
    drop(_guard);

    assert_eq!(
        res,
        Err("主收件箱无此消息，别名副本删除未成功，请重试".to_string()),
        "主 miss 且别名未删必须返回可重试业务错误: {:?}",
        res
    );
    assert!(
        logs.contains("collab_delete_message: 别名阶段超出时间预算"),
        "必须确实打到删侧预算 warn，否则断言空跑。捕获日志:\n{}",
        logs
    );
    assert!(
        logs.contains("\\n"),
        "id 字段必须以转义两字符 \\n 形态出现（Debug）。捕获日志:\n{}",
        logs
    );
    assert!(
        !logs.contains(&format!("\n{}", FORGED)),
        "真实换行之后不得紧跟伪造内容 {}（否则可伪造日志行）。捕获日志:\n{}",
        FORGED,
        logs
    );
}

/// 单元一守护（2026-12-14，十四条裁定第 14 条；第九轮 P3-6）：collab 路径
/// warn 的外部输入字段必须用 Debug（?），不得用 Display（%）——消息 id /
/// 别名 id / agent id 里的换行与控制字符会伪造日志行。
/// 全文片段（开工核查仅出现在 collab_ 函数体内，文件内无其他合法用处）：
///   aid = % / id = %msg_id / caller = %caller_agent_id / skipped_ids = %
///   msg = %（第九轮补）
///   agent_id = %caller_agent_id（第九轮补；裸前缀 agent_id = % 在
///   agent.rs 的 #[tracing::instrument]（run_idle_tick，config identity，
///   非外部输入）里有 1 处合法用法，按字面做全文计数会永久红，故用三处
///   注入点的精确回退串锁死）
/// 区段片段：
///   `err`/`error` 后可选空白、`=`、可选空白、值以 `%` 开头的 Display 渲染
///   ——任何变量名的 Display 渲染都算，区段计数 0。匹配走
///   display_render_of_err，覆盖 `err = %e` / `err=%e` / `error = %e` /
///   `error=%e` 四种写法，且不把允许的 `err = ?e`（Debug 渲染）数进去。
///   区段由 collab_fn_region 按函数定义行锚点动态切分，不写死行号；中间
///   夹着的 summarize/reflect 等非 collab 函数自动排除。
#[test]
fn collab_log_fields_do_not_use_display_for_external_input() {
    // 先自证 strip_fn_prefix 的判别力（人工构造文本，不依赖 agent.rs）：
    // 七种可见性写法都要归一到 fn collab_ 开头。重点覆盖
    // `pub(in crate) fn` ——旧实现只剥 `pub(in ` 前缀，剩下 `crate) fn …`
    // 必然判不出（本轮缺陷二）；新实现按第一个 `)` 收尾后归一。
    for src in [
        "fn collab_x(&self) {}",
        "pub fn collab_x(&self) {}",
        "pub(crate) fn collab_x(&self) {}",
        "pub(super) fn collab_x(&self) {}",
        "pub(in crate) fn collab_x(&self) {}",
        "pub(in crate::agent) async fn collab_x(&self) {}",
        "async fn collab_x(&self) {}",
    ] {
        assert!(
            strip_fn_prefix(src.trim_start()).starts_with("fn collab_"),
            "strip_fn_prefix 未归一到 fn collab_: {:?}",
            src
        );
    }
    // 反例：非函数定义行不得被误剥成 fn 开头
    assert!(!strip_fn_prefix("// 注释里的 pub(in crate) 字样").starts_with("fn "));
    assert!(!strip_fn_prefix("let pub(in x) = 1;").starts_with("fn "));

    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("agent.rs");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read src/agent.rs: {}", e));
    // 全文计数
    for frag in [
        "aid = %",
        "id = %msg_id",
        "caller = %caller_agent_id",
        "skipped_ids = %",
        "msg = %",
        "agent_id = %caller_agent_id",
    ] {
        let n = text.matches(frag).count();
        assert_eq!(
            n, 0,
            "外部输入字段仍用 Display 渲染: {:?} 在 src/agent.rs 出现 {} 次",
            frag, n
        );
    }
    // 区段计数：err/error 的 Display 渲染（% 而非 ?）仅允许出现在 collab_
    // 函数体之外——区段（collab_ 函数体内）计数必须为 0。
    let region = collab_fn_region(&text);
    assert!(
        !region.is_empty(),
        "collab_ 函数区段为空：区段切分失效时下面的计数恒为 0，断言会变成恒真"
    );
    let n = display_render_of_err(&region);
    assert_eq!(
        n, 0,
        "collab_ 函数体内仍有 Display 渲染的 err 字段（外部输入）:\n{}",
        region
    );
}

/// 数「err / error 字段用 Display 渲染」的行数（2026-12-14 第二轮 P2-3）。
/// 形态：字段名（前一字符非标识符字符）→ 可选空白 → `=` → 可选空白 →
/// 值以 `%` 开头。覆盖 `err = %e` / `err=%e` / `error = %e` / `error=%e`；
/// 不数 `err = ?e`（Debug 渲染，允许）。按行统计，同一行多次命中只算 1。
fn display_render_of_err(text: &str) -> usize {
    const NEEDLES: &[&str] = &["error", "err"];
    let mut hits = 0usize;
    for line in text.lines() {
        let mut line_hit = false;
        for needle in NEEDLES {
            let mut cursor = 0usize;
            while let Some(pos) = line[cursor..].find(needle) {
                let abs = cursor + pos;
                // 前一个字符必须是标识符边界，避免 `my_error = %e` 之类误判
                // （rare，但按边界判更稳）也不放过 `err=` 这种紧贴写法。
                let prev_ok = abs == 0
                    || !line[..abs]
                        .chars()
                        .next_back()
                        .map(|c| c.is_ascii_alphanumeric() || c == '_')
                        .unwrap_or(false);
                let rest = line[abs + needle.len()..].trim_start();
                let is_display = rest
                    .strip_prefix('=')
                    .map(|after| after.trim_start().starts_with('%'))
                    .unwrap_or(false);
                if prev_ok && is_display {
                    line_hit = true;
                }
                cursor = abs + needle.len();
            }
        }
        if line_hit {
            hits += 1;
        }
    }
    hits
}

/// 自证 display_render_of_err 的判别力（2026-12-14 第二轮 P2-3）：两种
/// Display 写法（带空格 / 不带空格、error / err 字段名）必须数到；允许的
/// `err = ?e`（Debug）不得数到；无 `=` 的普通文本不得数到。
#[test]
fn display_err_matcher_counts_all_display_forms() {
    // 四个必须数到
    assert_eq!(display_render_of_err("tracing::warn!(error = %e, \"x\");"), 1, "error = %e");
    assert_eq!(display_render_of_err("tracing::warn!(err = %e, \"x\");"), 1, "err = %e");
    assert_eq!(display_render_of_err("tracing::warn!(err=%e, \"x\");"), 1, "err=%e");
    assert_eq!(display_render_of_err("tracing::warn!(error=%e, \"x\");"), 1, "error=%e");
    // 不得数到：Debug 渲染（?）、其它字段名、无 `=` 的提及
    assert_eq!(display_render_of_err("tracing::warn!(err = ?e, \"x\");"), 0, "err = ?e 是 Debug，允许");
    assert_eq!(display_render_of_err("tracing::warn!(error = ?e, \"x\");"), 0, "error = ?e 是 Debug，允许");
    assert_eq!(display_render_of_err("tracing::warn!(aid = %aid, \"x\");"), 0, "aid 不是 err/error");
    assert_eq!(display_render_of_err("// err = %e 出现在注释里也要数到，按行算"), 1, "注释行同样按字面命中");
    assert_eq!(
        display_render_of_err("inner_error = %x;"),
        0,
        "标识符内部含 error 子串不算（前一个字符是标识符字符）"
    );
    // 同一行多次命中只算 1
    assert_eq!(display_render_of_err("warn!(err = %e, error = %e);"), 1, "同一行只计 1");
}

/// 取 src/agent.rs 中所有 collab_ 函数体拼接。起点：trim 后用
/// strip_fn_prefix 剥掉可选的可见性（pub / pub(crate) / pub(super) /
/// pub(in <路径>)）与可选的 async，再判是不是 fn collab_。终点：下一个
/// impl 级函数定义行（恰好 4 空格缩进，同样经 strip_fn_prefix 归一）。
/// 中间夹着的 summarize/reflect/execute_tool_calls 等非 collab 函数自动
/// 排除。区段尾部会吞进下一个函数的 doc 注释——今天无害（注释里没有
/// err = %），若未来 doc 注释含该串则误红。锚点是函数签名前缀，不写死行号。
fn collab_fn_region(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = String::new();
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim_start();
        let stripped = strip_fn_prefix(t);
        let is_collab = stripped.starts_with("fn collab_");
        if !is_collab {
            continue;
        }
        out.push_str(line);
        out.push('\n');
        for l in lines.iter().skip(i + 1) {
            // impl 级函数定义：4 空格缩进，剥可见性/async 后以 fn 开头
            let t2 = l.trim_start();
            let s2 = strip_fn_prefix(t2);
            let is_fn = l.starts_with("    ")
                && !l.starts_with("     ")
                && s2.starts_with("fn ");
            if is_fn {
                break;
            }
            out.push_str(l);
            out.push('\n');
        }
    }
    out
}

/// 剥掉函数签名行首的可见性与 async 前缀，返回归一后的 `fn …` 部分。
/// 支持 `pub`、`pub(crate)`、`pub(super)`、`pub(in <路径>)`；`pub(in …)`
/// 的路径以第一个 `)` 收尾，剥掉 `)` 及其前的空白。随后剥可选的 `async `。
/// 都不匹配时原样返回。判别力由 collab_log_fields_do_not_use_display_for_external_input
/// 开头的人工构造文本自证（七种写法 + 两个反例）。
fn strip_fn_prefix(t: &str) -> &str {
    let after_vis = if let Some(rest) = t.strip_prefix("pub(in ") {
        match rest.find(')') {
            Some(i) => rest[i + 1..].trim_start(),
            None => t,
        }
    } else if let Some(rest) = t.strip_prefix("pub(super) ") {
        rest
    } else if let Some(rest) = t.strip_prefix("pub(crate) ") {
        rest
    } else if let Some(rest) = t.strip_prefix("pub ") {
        rest
    } else {
        t
    };
    after_vis.strip_prefix("async ").unwrap_or(after_vis)
}

/// 单元二（2026-12-14，十四条裁定第 10 条）：主收件箱删除成功、别名 1 副本
/// 删除在调用层失败（命中 Err 分支）时，返回必须暴露 `alias_failed`——handler
/// 据此在响应体里带 `partial`，否则调用方看不出还有副本可能留着。变异三拔掉
/// Err 分支的 `alias_failed = true` 时本用例必须转红。
#[tokio::test]
async fn delete_reports_partial_when_alias_copy_fails() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_del_partial_20261214";
    const ALIAS1: &str = "cs-pufa-2nd-thermal_yunxing_u_del_partial_20261214";
    const MID: &str = "msg-del-partial-1";
    let raw = json!({
        "id": MID,
        "from": "agent:alice",
        "time": "2026-12-14T10:00:00",
        "content": json!({"type":"message","subject":"待删","body":"删我"}).to_string(),
    });
    let fake = FakeMcp::spawn(
        vec![
            FakeId {
                agent_id: CALLER,
                display_name: "李四",
                badge: "test-badge",
                ns_column: "agent/lisi-del-partial,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: ALIAS1,
                display_name: "李四",
                badge: "badge-alias1",
                ns_column: "agent/lisi-del-partial,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
        ],
        vec![(CALLER, raw.clone()), (ALIAS1, raw)],
    );
    fake.shared
        .delete_call_fail_ids
        .lock()
        .unwrap()
        .push(ALIAS1.to_string());
    let agent = test_agent(&fake.addr);

    let res = agent.collab_delete_message(CALLER, "test-badge", MID).await;
    let outcome = res.expect("主删除成功应为 Ok（即使别名侧失败）");
    assert!(
        outcome.deleted >= 1,
        "主收件箱那封应已删除: {:?}",
        outcome
    );
    assert!(
        outcome.alias_failed,
        "别名侧失败必须暴露 alias_failed（handler 据此打 partial）: {:?}",
        outcome
    );
    let mb = fake.shared.mailboxes.lock().unwrap();
    assert!(
        mb.get(CALLER).map(|v| v.is_empty()).unwrap_or(true),
        "主收件箱应已删净: {:?}",
        mb.get(CALLER)
    );
    assert_eq!(
        mb.get(ALIAS1).map(|v| v.len()),
        Some(1),
        "别名副本仍在（partial 的语义前提）: {:?}",
        mb.get(ALIAS1)
    );
}

/// 单元二：主与别名 1 各一份且全部删除成功时，`alias_failed` 必须为假——
/// 不得把正常成功误标 partial。
#[tokio::test]
async fn delete_not_partial_when_all_copies_deleted() {
    const CALLER: &str = "cs-pufa-2nd-thermal_engineering_u_del_full_20261214";
    const ALIAS1: &str = "cs-pufa-2nd-thermal_yunxing_u_del_full_20261214";
    const MID: &str = "msg-del-full-1";
    let raw = json!({
        "id": MID,
        "from": "agent:alice",
        "time": "2026-12-14T10:00:00",
        "content": json!({"type":"message","subject":"待删","body":"删我"}).to_string(),
    });
    let fake = FakeMcp::spawn(
        vec![
            FakeId {
                agent_id: CALLER,
                display_name: "李四",
                badge: "test-badge",
                ns_column: "agent/lisi-del-full,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
            FakeId {
                agent_id: ALIAS1,
                display_name: "李四",
                badge: "badge-alias1",
                ns_column: "agent/lisi-del-full,org/cs-pufa-2nd-thermal",
                admin: false,
                allowed_ns_error: false,
                recv_status_error: false,
                archived: false,
            },
        ],
        vec![(CALLER, raw.clone()), (ALIAS1, raw)],
    );
    let agent = test_agent(&fake.addr);

    let res = agent.collab_delete_message(CALLER, "test-badge", MID).await;
    let outcome = res.expect("全部删除成功应为 Ok");
    assert_eq!(
        outcome.deleted, 2,
        "主与别名 1 各一份应合计删 2: {:?}",
        outcome
    );
    assert!(
        !outcome.alias_failed,
        "全部成功不得标 alias_failed（否则误报 partial）: {:?}",
        outcome
    );
    let mb = fake.shared.mailboxes.lock().unwrap();
    assert!(
        mb.get(CALLER).map(|v| v.is_empty()).unwrap_or(true),
        "主收件箱应删净: {:?}",
        mb.get(CALLER)
    );
    assert!(
        mb.get(ALIAS1).map(|v| v.is_empty()).unwrap_or(true),
        "别名 1 副本应删净: {:?}",
        mb.get(ALIAS1)
    );
}
