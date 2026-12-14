//! 单元 A / 单元 C 共用的测试设施（从 src/auth.rs 的 xtag_gate_tests 原样搬出）。
//!
//! 逻辑与 src/auth.rs 的 xtag_gate_tests 逐字一致，可见性改为 pub(crate)。
//! 请求头构造函数仍留在 src/auth.rs 的 xtag_gate_tests 内，不搬到这里。
//!
//! 安全闸（硬要求）：行为用例构造的 Config.server 必须显式指向本机回环
//! （假 memoria 临时端口或死端口 http://127.0.0.1:1），并在调用被测函数
//! 之前立刻调用 assert_safe_server，绝不允许落回缺省的生产 memoria
//! http://127.0.0.1:9003。假 memoria 只记录方法名与布尔判定，
//! 绝不记录任何请求头的值。

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_core::metrics::MetricsRegistry;

use crate::state::AppState;

/// 被冒充的既有身份。
pub(crate) const TAG_ID: &str = "office-agent";
/// 冒充者自称的管理员身份（本洞最严重形态）。
pub(crate) const ADMIN_TAG: &str = "admin";
/// 有效请求头 key 的明面假值。
pub(crate) const TEST_KEY: &str = "test-badge-ok";
/// 假 memoria 为既有 office-agent 回传的假 badge。
pub(crate) const MINTED_BADGE: &str = "test-badge-minted-for-existing";
/// Config.memoria_admin_key 的明面假值。
pub(crate) const FAKE_ADMIN_KEY: &str = "test-admin-not-real";
/// 缺省（生产）memoria 地址，测试绝不允许指向它。
pub(crate) const DEFAULT_MEMORIA_SERVER: &str = "http://127.0.0.1:9003";

pub(crate) static NEXT_DB_ID: AtomicU64 = AtomicU64::new(1);

// ── 测试用 AppState ──

/// assistant_platform 临时库清理句柄。
/// 作为 TestEnv 的第二个字段声明：struct 字段按声明顺序析构，
/// 保证 state 先关 sqlite 连接、句柄后删目录。
pub(crate) struct TempDbGuard {
    dir: PathBuf,
}

impl Drop for TempDbGuard {
    fn drop(&mut self) {
        // 连接已随 state 析构关闭；删除失败也只留临时文件，不影响用例判定。
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// 行为用例的测试环境。
/// 测试里必须用变量接住整个 TestEnv，不能让它提前析构（临时库句柄在其中）。
pub(crate) struct TestEnv {
    pub(crate) st: Arc<AppState>,
    pub(crate) _guard: TempDbGuard,
}

/// 构造测试用 AppState。
/// Config 经最小 TOML 反序列化（先例：config.rs 的 toml::from_str::<Config>），
/// server 由调用方显式传入，memoria_admin_key 为明面假值。
pub(crate) async fn build_state(server: &str) -> TestEnv {
    let db_id = NEXT_DB_ID.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "assistant_platform_xtag_{}_{}",
        std::process::id(),
        db_id
    ));
    std::fs::create_dir_all(&dir).expect("create assistant_platform temp dir");
    let db_path = dir.join(format!("assistant_platform_{}.db", std::process::id()));
    let assistant_platform = crate::assistant_platform::AssistantPlatformStore::open(&db_path)
        .unwrap_or_else(|e| panic!("assistant_platform open: {e}"));

    let cfg_toml = format!(
        "agent_id = \"xtag-test\"\nserver = \"{server}\"\nmemoria_admin_key = \"{}\"\n",
        FAKE_ADMIN_KEY
    );
    let config: crate::config::Config = toml::from_str(&cfg_toml).expect("minimal test Config");
    let services = agent_core::service_manager::ServiceManager::new(config.services.clone());

    let st = Arc::new(AppState {
        config: tokio::sync::Mutex::new(config),
        agent: tokio::sync::Mutex::new(None),
        config_path: db_path.to_string_lossy().into_owned(),
        auth_cache: tokio::sync::Mutex::new(HashMap::new()),
        ns_cache: tokio::sync::Mutex::new(HashMap::new()),
        dept_cache: tokio::sync::Mutex::new(None),
        collab_seen: tokio::sync::Mutex::new(HashMap::new()),
        consolidate_last_ymd: tokio::sync::Mutex::new(String::new()),
        consolidate_last: tokio::sync::Mutex::new(serde_json::json!({"status":"never"})),
        consciousness: tokio::sync::Mutex::new(None),
        local_resources: Default::default(),
        consolidate_cursor: tokio::sync::Mutex::new(0),
        background_events: tokio::sync::Mutex::new(std::collections::VecDeque::new()),
        next_event_id: AtomicU64::new(1),
        evolve_running: AtomicBool::new(false),
        metrics: Arc::new(MetricsRegistry::new()),
        meeting_tx: tokio::sync::Mutex::new(HashMap::new()),
        meeting_presence: tokio::sync::Mutex::new(HashMap::new()),
        services,
        assistant_platform,
        assistant_tool_quota: tokio::sync::Mutex::new(HashMap::new()),
    });
    TestEnv { st, _guard: TempDbGuard { dir } }
}

/// 安全闸：构造完 AppState 之后、调用被测函数之前必须立刻调用。
/// Config.server 不是本机回环，或等于缺省的生产 memoria → panic，禁止继续。
pub(crate) async fn assert_safe_server(st: &Arc<AppState>) {
    let server = st.config.lock().await.server.clone();
    assert!(
        server.starts_with("http://127.0.0.1:"),
        "SAFETY GATE: Config.server must be a loopback address (got {server})"
    );
    // McpClient 会剥掉尾斜杠，所以先把尾斜杠去掉再比，避免
    // `http://127.0.0.1:9003/` 用一个尾斜杠同时骗过两道断言。
    let normalized = server.trim_end_matches('/');
    assert_ne!(
        normalized, DEFAULT_MEMORIA_SERVER,
        "SAFETY GATE: Config.server must not be the default production memoria"
    );
    assert!(
        !normalized.contains(":9003"),
        "SAFETY GATE: Config.server must not reference the production memoria port (got {normalized})"
    );
    // key 轴：env_memoria_admin_key 优先读进程环境，带生产环境跑测试时真键
    // 会进请求头。只比布尔，panic 文案不打印任何值。
    let cfg_key = st.config.lock().await.memoria_admin_key.clone();
    let key_ok = crate::config::env_memoria_admin_key(&cfg_key) == FAKE_ADMIN_KEY;
    assert!(
        key_ok,
        "SAFETY GATE: 测试环境不得设置 MEMORIA_ADMIN_KEY"
    );
}

// ── 假 memoria ──

/// 假 memoria 的共享记录：只有方法名与布尔判定，绝不含请求头的值。
pub(crate) struct FakeShared {
    /// 被调用的方法/工具名。
    pub(crate) methods: Mutex<Vec<String>>,
    /// 每次 get_allowed_ns：请求头 X-Agent-Key 是否等于预期假值。
    pub(crate) get_allowed_ns_key_ok: Mutex<Vec<bool>>,
    /// agent_list 预置的身份名列表（spawn 默认空列表）。
    pub(crate) agent_list: Mutex<Vec<String>>,
    /// register_agent 的最小可配置项：非 None 时对任何目标身份回传该假 badge。
    pub(crate) register_badge_override: Mutex<Option<String>>,
    /// agent_list 是否返回 status=error（模拟预检解析失败；register_agent 分支不受影响）。
    pub(crate) agent_list_fail: Mutex<bool>,
    /// agent_list 是否返回 status=ok 但含畸形 agent 行（模拟形状校验破口）。
    pub(crate) agent_list_malformed: Mutex<bool>,
}

/// 本机回环临时端口上的最小 MCP HTTP 服务（协议照 mcp_client.rs）。
pub(crate) struct FakeMemoria {
    pub(crate) addr: String,
    pub(crate) shared: Arc<FakeShared>,
}

impl FakeMemoria {
    /// 既有行为：agent_list 返回空列表，register_agent 按默认分支回传。
    pub(crate) fn spawn() -> Self {
        Self::spawn_inner(Vec::new())
    }

    /// 预置 agent_list 返回的身份名列表（需要管理密钥，假服务不校验）。
    pub(crate) fn spawn_with_agents(agents: &[&str]) -> Self {
        let list = agents.iter().map(|s| (*s).to_string()).collect();
        Self::spawn_inner(list)
    }

    /// register_agent 的最小可配置项：设置后对任何目标身份回传该假 badge。
    pub(crate) fn set_register_badge_override(&self, badge: &str) {
        *self.shared.register_badge_override.lock().unwrap() = Some(badge.to_string());
    }

    /// 让 agent_list 返回 status=error（模拟预检解析失败）；register_agent 分支不受影响。
    pub(crate) fn set_agent_list_fail(&self, fail: bool) {
        *self.shared.agent_list_fail.lock().unwrap() = fail;
    }

    /// 让 agent_list 返回 status=ok 但含畸形行（首行合法 decoy + 非对象行）。
    pub(crate) fn set_agent_list_malformed(&self, fail: bool) {
        *self.shared.agent_list_malformed.lock().unwrap() = fail;
    }

    fn spawn_inner(agent_list: Vec<String>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake memoria");
        let addr = format!("http://{}", listener.local_addr().expect("fake addr"));
        let shared = Arc::new(FakeShared {
            methods: Mutex::new(Vec::new()),
            get_allowed_ns_key_ok: Mutex::new(Vec::new()),
            agent_list: Mutex::new(agent_list),
            register_badge_override: Mutex::new(None),
            agent_list_fail: Mutex::new(false),
            agent_list_malformed: Mutex::new(false),
        });
        let srv = shared.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut stream) = conn else { break };
                let srv = srv.clone();
                std::thread::spawn(move || {
                    let _ = handle_conn(&mut stream, &srv);
                });
            }
        });
        FakeMemoria { addr, shared }
    }
}

pub(crate) fn find_subsequence(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// 处理一个 HTTP 连接（单请求后 Connection: close）。
/// 请求头的值只在本函数内参与比较，不写入任何记录或日志。
pub(crate) fn handle_conn(
    stream: &mut TcpStream,
    shared: &Arc<FakeShared>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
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
    let mut content_length = 0usize;
    // 仅在本次分发中使用（get_allowed_ns 布尔判定），不进入任何记录。
    let mut x_agent_key = String::new();
    for line in header_text.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let k = k.trim();
        let v = v.trim();
        if k.eq_ignore_ascii_case("content-length") {
            content_length = v.parse().unwrap_or(0);
        } else if k.eq_ignore_ascii_case("x-agent-key") {
            x_agent_key = v.to_string();
        }
    }
    let body_end = header_end.saturating_add(content_length);
    while buf.len() < body_end {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    // 请求体只读不存：不进日志、不进断言消息。
    let Some(body) = buf.get(header_end..body_end) else { return Ok(()) };
    let req: serde_json::Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return Ok(()),
    };
    let resp = dispatch(shared, &req, &x_agent_key);

    let payload = resp.to_string();
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(payload.as_bytes())?;
    stream.flush()
}

pub(crate) fn mcp_ok(text: String) -> serde_json::Value {
    serde_json::json!({"jsonrpc":"2.0","id":1,
                       "result":{"content":[{"type":"text","text":text}]}})
}

/// 工具分发：本规格需要的工具 + initialize 握手。
pub(crate) fn dispatch(
    shared: &Arc<FakeShared>,
    req: &serde_json::Value,
    x_agent_key: &str,
) -> serde_json::Value {
    match req["method"].as_str().unwrap_or("") {
        "initialize" => {
            shared.methods.lock().unwrap().push("initialize".to_string());
            serde_json::json!({"jsonrpc":"2.0","id":1,"result":{}})
        }
        "tools/call" => {
            let tool = req["params"]["name"].as_str().unwrap_or("");
            shared.methods.lock().unwrap().push(tool.to_string());
            let args = &req["params"]["arguments"];
            match tool {
                "get_allowed_ns" => {
                    // 只记布尔判定，绝不记 key 的值。
                    let key_ok = x_agent_key == TEST_KEY;
                    shared.get_allowed_ns_key_ok.lock().unwrap().push(key_ok);
                    let allowed = if key_ok {
                        serde_json::json!(["agent/office-agent"])
                    } else {
                        serde_json::json!([])
                    };
                    mcp_ok(serde_json::json!({"allowed_ns": allowed}).to_string())
                }
                "agent_list" => {
                    if *shared.agent_list_malformed.lock().unwrap() {
                        // status 仍是 ok，但 agents 混入非对象行：专打「解析不了
                        // 绝不算不存在」的形状校验。首行是 decoy（别的身份）。
                        return mcp_ok(
                            serde_json::json!({"status":"ok","agents":[{"agent_id":"cs-pufa-2nd-thermal_engineering_zhaoliu"},"not-an-object"]}).to_string(),
                        );
                    }
                    if *shared.agent_list_fail.lock().unwrap() {
                        return mcp_ok(
                            serde_json::json!({"status":"error","message":"simulated agent_list failure"}).to_string(),
                        );
                    }
                    let agents: Vec<serde_json::Value> = shared
                        .agent_list
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|id| serde_json::json!({"agent_id": id}))
                        .collect();
                    mcp_ok(
                        serde_json::json!({"status":"ok","agents":agents}).to_string(),
                    )
                }
                "register_agent" => {
                    let target = args["agent_id"].as_str().unwrap_or("");
                    let override_badge = shared.register_badge_override.lock().unwrap().clone();
                    let badge = if let Some(b) = override_badge {
                        b
                    } else if target == ADMIN_TAG {
                        // 存量 admin：memoria 会把库内凭据原样回传。此处只回一个
                        // 固定的假值哨兵进响应，绝不回显收到的 X-Agent-Key——
                        // 测试进程的环境里可能有真实的管理密钥。
                        "test-badge-admin-stand-in".to_string()
                    } else if target == TAG_ID {
                        MINTED_BADGE.to_string()
                    } else {
                        "test-badge-minted-other".to_string()
                    };
                    mcp_ok(
                        serde_json::json!({"status":"registered","badge":badge}).to_string(),
                    )
                }
                _ => serde_json::json!({"jsonrpc":"2.0","id":1,
                    "error":{"code":-32601,"message":"unknown tool"}}),
            }
        }
        _ => serde_json::json!({"jsonrpc":"2.0","id":1,
            "error":{"code":-32601,"message":"unknown method"}}),
    }
}
