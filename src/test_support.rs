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

use std::collections::{HashMap, HashSet};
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
    build_state_with_admin_key(server, FAKE_ADMIN_KEY).await
}

/// 同 build_state，但可指定 Config.memoria_admin_key。
/// 只能用于「该键必须为空才可达」的分支（如轮换端点的 503），
/// 配套安全闸是 `assert_safe_server_without_admin_key`。
pub(crate) async fn build_state_with_admin_key(server: &str, admin_key: &str) -> TestEnv {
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
        admin_key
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
        register_limiter: tokio::sync::Mutex::new(crate::state::RegisterLimiter::new()),
        rotate_lock: tokio::sync::Mutex::new(()),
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

/// 安全闸变体：断言生效的管理密钥**为空**（配合 build_state_with_admin_key
/// 构造的 503 分支用例）。比 assert_safe_server 在 key 轴上更严——它证明进程
/// 环境里也没有 MEMORIA_ADMIN_KEY，503 确实是「未配置」而不是被环境变量救活。
pub(crate) async fn assert_safe_server_without_admin_key(st: &Arc<AppState>) {
    let server = st.config.lock().await.server.clone();
    assert!(
        server.starts_with("http://127.0.0.1:"),
        "SAFETY GATE: Config.server must be a loopback address (got {server})"
    );
    let normalized = server.trim_end_matches('/');
    assert_ne!(
        normalized, DEFAULT_MEMORIA_SERVER,
        "SAFETY GATE: Config.server must not be the default production memoria"
    );
    assert!(
        !normalized.contains(":9003"),
        "SAFETY GATE: Config.server must not reference the production memoria port (got {normalized})"
    );
    // 只比布尔，panic 文案不打印任何值。
    let cfg_key = st.config.lock().await.memoria_admin_key.clone();
    let key_empty = crate::config::env_memoria_admin_key(&cfg_key).is_empty();
    assert!(
        key_empty,
        "SAFETY GATE: 503 分支用例要求生效的管理密钥为空（环境不得设置 MEMORIA_ADMIN_KEY）"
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
    /// register_agent 的最小可配置项：非 None 时对**首次建行**的目标身份回传
    /// 该假 badge（行已存在时按 live 表回读旧徽章，见 P2-5 行状态建模）。
    pub(crate) register_badge_override: Mutex<Option<String>>,
    /// agent_list 是否返回 status=error（模拟预检解析失败；register_agent 分支不受影响）。
    pub(crate) agent_list_fail: Mutex<bool>,
    /// agent_list 是否返回 status=ok 但含畸形 agent 行（模拟形状校验破口）。
    pub(crate) agent_list_malformed: Mutex<bool>,
    /// 每次 agent_list：请求头 X-Agent-Id 是否为 admin（只存布尔，与
    /// get_allowed_ns_key_ok 同风格；绝不记录请求头的值）。
    pub(crate) agent_list_admin_id: Mutex<Vec<bool>>,
    /// 审计载荷是否出现过 register_rate_limited 动作名（只存布尔，
    /// 不存审计正文）。
    pub(crate) audit_rate_limited_seen: Mutex<bool>,
    /// register_rate_limited 审计载荷累计条数（P2-B：每来源每窗口至多一条）。
    /// 只计数，不存审计正文。
    pub(crate) audit_rate_limited_calls: AtomicU64,
    /// 最近一条 register_rate_limited 审计的 detail（P2-B：断言来源标识）。
    /// 只保存这一条动作的正文，其它动作不落。
    pub(crate) audit_rate_limited_detail: Mutex<Option<String>>,
    /// 审计载荷是否出现过 agent_badge_rotated 动作名（布尔）。
    pub(crate) audit_rotated_seen: Mutex<bool>,
    /// 审计载荷是否出现过 agent_badge_rotate_failed 动作名（布尔）。
    pub(crate) audit_rotate_failed_seen: Mutex<bool>,
    /// 轮换用例预置的目标档案 (agent_id, display_name, namespace, permission)。
    /// 仅档案字段，非密钥、非请求头；agent_list 据此返回该行，同时作为
    /// 「重建参数带回原字段」的期望值。
    pub(crate) rotate_agent: Mutex<Option<(String, String, String, String)>>,
    /// 每次 register_agent 收到的 (display_name, namespace, permission)。
    /// 只记档案字段，不记密钥/请求头，仅供重建参数断言。
    pub(crate) rotate_register_args: Mutex<Vec<(String, String, String)>>,
    /// 每次 agent_update 收到的 (namespace, permission)，同上。
    pub(crate) rotate_update_args: Mutex<Vec<(String, String)>>,
    /// register_agent 还要连续失败几次（模拟重签失败）。
    pub(crate) register_fail_remaining: Mutex<u32>,
    /// agent_revoke 要返回 deleted:0 的剩余次数（模拟 DELETE 被吞错 / 行没删掉）。
    pub(crate) revoke_deleted_zero_remaining: Mutex<u32>,
    /// 呈现这些工具名时返回 JSON-RPC error（模拟传输层失败）。
    pub(crate) transport_fail: Mutex<HashSet<String>>,
    /// 当前仍持有真实凭据（行存在）的 agent_id → 已发徽章。假服务据此模拟
    /// memoria 的行状态语义：删行 → 下次注册发新徽章；行还在 → 下次注册回
    /// 读旧徽章（INSERT OR IGNORE + 无条件回读，memoria-open/src/auth.rs
    /// 99-126）。徽章值全是固定假哨兵，不含真实凭据。
    pub(crate) live_badges: Mutex<HashMap<String, String>>,
    /// 审计载荷是否出现过 agent_badge_rotate_partial 动作名（布尔）。
    pub(crate) audit_rotate_partial_seen: Mutex<bool>,
    /// 审计载荷是否出现过 agent_badge_rotate_denied 动作名（布尔）。
    pub(crate) audit_rotate_denied_seen: Mutex<bool>,
    /// 审计 detail 里出现过的 `reason=<token>` 值（只认我方固定写法，token
    /// 取到空白或结尾）。同一动作名下多个失败分支靠它区分，逐条对账用。
    pub(crate) audit_reasons: Mutex<HashSet<String>>,
    /// agent_revoke 用指定 status 覆盖正常回值（模拟非 revoked 的异常形状）。
    pub(crate) revoke_status_override: Mutex<Option<String>>,
    /// agent_update 还要连续失败几次（模拟权限回补失败）。
    pub(crate) update_fail_remaining: Mutex<u32>,
    /// 呈现这些 agent_id 时 get_allowed_ns 回 ["*"]（模拟库里 permission=admin
    /// 的非字面 admin 身份，真实 memoria 的口径见 memoria-open/src/auth.rs
    /// 350-354）。字面 admin 默认也回 ["*"]，不需登记。
    pub(crate) star_ns_agents: Mutex<HashSet<String>>,
    /// 字面 admin 身份是否回 ["*"]（默认 true）。P2-C 专用：置 false 后
    /// admin 只拿到普通 ns，使「caller_id == "admin"」成为唯一的放行理由，
    /// 从而给这半条闸门一个独立守护用例。
    pub(crate) admin_tag_star: Mutex<bool>,
    /// P2-7：这些工具名被调用时先阻塞，直到测试调用 `release_block`。
    /// 用于把「第一个轮换请求」钉在 agent_revoke/register_agent 上，从而让
    /// 第二个并发请求确定性地撞上 rotate_lock，而不是靠 sleep 猜时序。
    pub(crate) block_tools: Mutex<HashSet<String>>,
    /// 已进入阻塞点、正在等待放行的调用数（测试据此确认「真的停住了」）。
    pub(crate) blocked_waiting: AtomicU64,
    /// 放行闸门：true 时阻塞点立即通过（默认 true，即不阻塞）。
    pub(crate) block_released: AtomicBool,
    /// P2-7 专用工具名阻塞闸门的 Condvar 对（只用一把互斥量 + 条件变量）。
    pub(crate) block_cv_mutex: Mutex<()>,
    pub(crate) block_cv: std::sync::Condvar,
    /// HTTP 状态码覆盖（None=正常 200）；模拟 memoria 网关 5xx / 明确 4xx。
    pub(crate) http_status_override: Mutex<Option<u16>>,
    /// 返回 HTTP 200 但响应体是畸形 JSON（模拟对端明确答复但无法解析）。
    pub(crate) malformed_body: Mutex<bool>,
    /// 响应前的延迟（零=立即回复）；模拟 memoria 挂住不应答。
    pub(crate) response_delay: Mutex<Duration>,
    /// 仅对 `tools/call` 追加的响应延迟（initialize 等其它请求不受影响）。
    pub(crate) tools_call_delay: Mutex<Duration>,
}

/// 本机回环临时端口上的最小 MCP HTTP 服务（协议照 mcp_client.rs）。
pub(crate) struct FakeMemoria {
    pub(crate) addr: String,
    pub(crate) shared: Arc<FakeShared>,
}

/// FakeMemoria 的共享句柄：只持有 Arc，可搬进 spawn_blocking / 别的任务。
pub(crate) struct FakeMemoriaHandle {
    pub(crate) shared: Arc<FakeShared>,
}

impl FakeMemoriaHandle {
    /// 当前停在阻塞点上的调用数（P2-7 并发用例据此判定「真的停住了」）。
    pub(crate) fn blocked_waiting(&self) -> u64 {
        self.shared.blocked_waiting.load(Ordering::SeqCst)
    }
}

impl FakeMemoria {
    /// 可跨线程/跨任务搬运的共享句柄（P2-7 的并发用例把它搬进 spawn_blocking）。
    pub(crate) fn clone_handle(&self) -> FakeMemoriaHandle {
        FakeMemoriaHandle {
            shared: self.shared.clone(),
        }
    }

    /// 既有行为：agent_list 返回空列表，register_agent 按默认分支回传。
    pub(crate) fn spawn() -> Self {
        Self::spawn_inner(Vec::new())
    }

    /// 预置 agent_list 返回的身份名列表（需要管理密钥，假服务不校验）。
    pub(crate) fn spawn_with_agents(agents: &[&str]) -> Self {
        let list = agents.iter().map(|s| (*s).to_string()).collect();
        Self::spawn_inner(list)
    }

    /// register_agent 的最小可配置项：设置后对首次建行的目标身份回传该假 badge
    /// （行已存在时按 live 表回读旧徽章）。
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

    /// 预置轮换用例的目标档案：agent_list 返回该行（含四个字段），
    /// 同时作为「重建参数带回原字段」的期望值。
    pub(crate) fn set_rotate_agent(
        &self,
        agent_id: &str,
        display_name: &str,
        namespace: &str,
        permission: &str,
    ) {
        *self.shared.rotate_agent.lock().unwrap() = Some((
            agent_id.to_string(),
            display_name.to_string(),
            namespace.to_string(),
            permission.to_string(),
        ));
    }

    /// 让 register_agent 连续失败 n 次（模拟重签失败）。
    pub(crate) fn set_register_fail_remaining(&self, n: u32) {
        *self.shared.register_fail_remaining.lock().unwrap() = n;
    }

    /// 让 agent_revoke 连续 n 次返回 deleted:0（模拟行没删掉 / DELETE 被吞错）。
    /// 期间假服务不会把目标身份标记为「已删行」，后续 register_agent 因此
    /// 回传旧徽章——与真实 memoria 的 INSERT OR IGNORE + 无条件回读同语义。
    pub(crate) fn set_revoke_deleted_zero_remaining(&self, n: u32) {
        *self.shared.revoke_deleted_zero_remaining.lock().unwrap() = n;
    }

    /// 预置某身份在库内的当前徽章（固定假哨兵，供「旧凭据是否被回传」断言）。
    /// 行存在时 register_agent 回读该旧徽章；deleted≥1 的 agent_revoke 会把
    /// 它删掉，此后 register 才发新徽章。
    pub(crate) fn set_live_badge(&self, agent_id: &str, badge: &str) {
        self.shared
            .live_badges
            .lock()
            .unwrap()
            .insert(agent_id.to_string(), badge.to_string());
    }

    /// 让指定工具返回 JSON-RPC error（模拟传输层失败）。
    pub(crate) fn set_transport_fail(&self, tool: &str) {
        self.shared
            .transport_fail
            .lock()
            .unwrap()
            .insert(tool.to_string());
    }

    /// 登记「库里 permission=admin」的非字面 admin 身份：get_allowed_ns
    /// 对其回 ["*"]（真实 memoria 同口径）。
    pub(crate) fn mark_star_identity(&self, agent_id: &str) {
        self.shared
            .star_ns_agents
            .lock()
            .unwrap()
            .insert(agent_id.to_string());
    }

    /// 关掉字面 admin 的 ["*"]（默认开）。P2-C 专用：关掉后 admin 身份只
    /// 拿普通 ns，`caller_id == "admin"` 这半条闸门成为唯一放行理由。
    pub(crate) fn clear_admin_tag_star(&self) {
        *self.shared.admin_tag_star.lock().unwrap() = false;
    }

    /// 让 agent_revoke 返回指定 status（模拟非 revoked 的异常形状）。
    pub(crate) fn set_revoke_status_override(&self, status: &str) {
        *self.shared.revoke_status_override.lock().unwrap() = Some(status.to_string());
    }

    /// 某身份当前是否仍在库里持有一行（假服务 live 表口径）。
    /// P3-C 用它断言「revoke 返回非 revoked 时行未被删」。
    pub(crate) fn has_live_badge(&self, agent_id: &str) -> bool {
        self.shared
            .live_badges
            .lock()
            .unwrap()
            .contains_key(agent_id)
    }

    /// 让 agent_update 连续失败 n 次（模拟权限回补失败）。
    pub(crate) fn set_update_fail_remaining(&self, n: u32) {
        *self.shared.update_fail_remaining.lock().unwrap() = n;
    }

    /// 让所有 MCP HTTP 响应都使用指定状态码（模拟传输不可达/对端明确拒绝）。
    pub(crate) fn set_http_status(&self, status: u16) {
        *self.shared.http_status_override.lock().unwrap() = Some(status);
    }

    /// 让所有 MCP HTTP 响应延迟 `delay` 再返回（模拟 memoria 挂住不应答）。
    pub(crate) fn set_delay(&self, delay: Duration) {
        *self.shared.response_delay.lock().unwrap() = delay;
    }

    /// 让所有 MCP HTTP 200 响应体变成畸形 JSON（模拟明确答复但不可解析）。
    pub(crate) fn set_malformed_body(&self) {
        *self.shared.malformed_body.lock().unwrap() = true;
    }

    /// 只延迟 `tools/call` 响应（initialize 仍立即回复），用于只测查询阶段超时。
    pub(crate) fn set_tools_call_delay(&self, delay: Duration) {
        *self.shared.tools_call_delay.lock().unwrap() = delay;
    }

    /// P2-7：把 `tool` 设为**一次性**阻塞点——该工具第一次被调用时先停住，
    /// 直到 `release_block` 被调用；后续调用直接通过。用于让第一个轮换请求
    /// 确定性地停在 agent_revoke 上，第二个请求（无论是否被锁挡住）都不会
    /// 卡在同一个点上，测试因此不会挂死。
    pub(crate) fn set_block_tool(&self, tool: &str) {
        self.shared
            .block_tools
            .lock()
            .unwrap()
            .insert(tool.to_string());
        self.shared.block_released.store(false, Ordering::SeqCst);
    }

    /// 当前停在阻塞点上的调用数（测试据此确认「真的停住了」再发第二个请求）。
    pub(crate) fn blocked_waiting(&self) -> u64 {
        self.shared.blocked_waiting.load(Ordering::SeqCst)
    }

    /// 放行所有阻塞点上的调用（单向门：一旦放行，后续调用不再阻塞）。
    pub(crate) fn release_block(&self) {
        self.shared.block_released.store(true, Ordering::SeqCst);
        let _g = self.shared.block_cv_mutex.lock().unwrap();
        self.shared.block_cv.notify_all();
    }

    /// 单个工具的阻塞闸门（在 dispatch 里被调用）。登记过且尚未放行时停住；
    /// 停住前把该工具从登记表里摘掉，保证同一工具只阻塞第一次调用。
    pub(crate) fn wait_if_blocked(shared: &Arc<FakeShared>, tool: &str) {
        let registered = shared.block_tools.lock().unwrap().remove(tool);
        if !registered {
            return;
        }
        let mut g = shared.block_cv_mutex.lock().unwrap();
        shared.blocked_waiting.fetch_add(1, Ordering::SeqCst);
        while !shared.block_released.load(Ordering::SeqCst) {
            g = shared.block_cv.wait(g).unwrap();
        }
        drop(g);
        shared.blocked_waiting.fetch_sub(1, Ordering::SeqCst);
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
            agent_list_admin_id: Mutex::new(Vec::new()),
            audit_rate_limited_seen: Mutex::new(false),
            audit_rate_limited_calls: AtomicU64::new(0),
            audit_rate_limited_detail: Mutex::new(None),
            audit_rotated_seen: Mutex::new(false),
            audit_rotate_failed_seen: Mutex::new(false),
            rotate_agent: Mutex::new(None),
            rotate_register_args: Mutex::new(Vec::new()),
            rotate_update_args: Mutex::new(Vec::new()),
            register_fail_remaining: Mutex::new(0),
            revoke_deleted_zero_remaining: Mutex::new(0),
            transport_fail: Mutex::new(HashSet::new()),
            live_badges: Mutex::new(HashMap::new()),
            audit_rotate_partial_seen: Mutex::new(false),
            audit_rotate_denied_seen: Mutex::new(false),
            audit_reasons: Mutex::new(HashSet::new()),
            revoke_status_override: Mutex::new(None),
            update_fail_remaining: Mutex::new(0),
            star_ns_agents: Mutex::new(HashSet::new()),
            admin_tag_star: Mutex::new(true),
            block_tools: Mutex::new(HashSet::new()),
            blocked_waiting: AtomicU64::new(0),
            block_released: AtomicBool::new(true),
            block_cv_mutex: Mutex::new(()),
            block_cv: std::sync::Condvar::new(),
            http_status_override: Mutex::new(None),
            malformed_body: Mutex::new(false),
            response_delay: Mutex::new(Duration::ZERO),
            tools_call_delay: Mutex::new(Duration::ZERO),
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
    // 仅在本次分发中使用（布尔判定），不进入任何记录。
    let mut x_agent_key = String::new();
    let mut x_agent_id = String::new();
    for line in header_text.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let k = k.trim();
        let v = v.trim();
        if k.eq_ignore_ascii_case("content-length") {
            content_length = v.parse().unwrap_or(0);
        } else if k.eq_ignore_ascii_case("x-agent-key") {
            x_agent_key = v.to_string();
        } else if k.eq_ignore_ascii_case("x-agent-id") {
            x_agent_id = v.to_string();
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
    let resp = dispatch(shared, &req, &x_agent_key, &x_agent_id);
    let mut delay = *shared.response_delay.lock().unwrap();
    if req["method"].as_str() == Some("tools/call") {
        delay += *shared.tools_call_delay.lock().unwrap();
    }
    if !delay.is_zero() {
        std::thread::sleep(delay);
    }

    let override_status = *shared.http_status_override.lock().unwrap();
    if let Some(status) = override_status {
        let payload = serde_json::json!({"jsonrpc":"2.0","id":1,
            "error":{"code":-32000,"message":"simulated http status"}})
        .to_string();
        let reason = match status {
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            500 => "Internal Server Error",
            503 => "Service Unavailable",
            _ => "Status",
        };
        let head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        stream.write_all(head.as_bytes())?;
        stream.write_all(payload.as_bytes())?;
        return stream.flush();
    }

    if *shared.malformed_body.lock().unwrap() {
        let payload = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":";
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        stream.write_all(head.as_bytes())?;
        stream.write_all(payload.as_bytes())?;
        return stream.flush();
    }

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
    x_agent_id: &str,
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
            // 传输层失败模拟：该工具名登记过就直接回 JSON-RPC error
            // （mcp_client 侧 call_json 得到 Err，对应 handler 的 Err 分支）。
            if shared.transport_fail.lock().unwrap().contains(tool) {
                return serde_json::json!({"jsonrpc":"2.0","id":1,
                    "error":{"code":-32000,"message":"simulated transport failure"}});
            }
            // P2-7：可选的阻塞点。测试用它把第一个轮换请求钉住，制造确定性的并发窗口。
            FakeMemoria::wait_if_blocked(shared, tool);
            match tool {
                "get_allowed_ns" => {
                    // 只记布尔判定，绝不记 key 的值。
                    let key_ok = x_agent_key == TEST_KEY;
                    shared.get_allowed_ns_key_ok.lock().unwrap().push(key_ok);
                    // P2-4：按呈现身份区分授权面。真实 memoria 对
                    // permission=admin 的身份回 ["*"]
                    // （memoria-open/src/auth.rs 350-354），普通身份回自身 ns。
                    // 假服务同构：字面 admin（可用 admin_tag_star 关掉）或登记过的
                    // 通配身份 + 有效 key → ["*"]；其余有效 key → 普通 ns；
                    // key 无效 → 空。
                    let star = key_ok
                        && ((x_agent_id == ADMIN_TAG
                            && *shared.admin_tag_star.lock().unwrap())
                            || shared.star_ns_agents.lock().unwrap().contains(x_agent_id));
                    let allowed = if !key_ok {
                        serde_json::json!([])
                    } else if star {
                        serde_json::json!(["*"])
                    } else {
                        serde_json::json!(["agent/office-agent"])
                    };
                    mcp_ok(serde_json::json!({"allowed_ns": allowed}).to_string())
                }
                "agent_list" => {
                    // 只记布尔判定（X-Agent-Id 是否 admin），不记请求头的值。
                    shared
                        .agent_list_admin_id
                        .lock()
                        .unwrap()
                        .push(x_agent_id == ADMIN_TAG);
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
                    let mut agents: Vec<serde_json::Value> = shared
                        .agent_list
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|id| serde_json::json!({"agent_id": id}))
                        .collect();
                    if let Some((id, dn, ns, perm)) =
                        shared.rotate_agent.lock().unwrap().clone()
                    {
                        // 轮换档案行：补全 agent_list 真实返回的四个字段。
                        agents.retain(|a| a["agent_id"].as_str() != Some(id.as_str()));
                        agents.push(serde_json::json!({
                            "agent_id": id,
                            "display_name": dn,
                            "namespace": ns,
                            "permission": perm,
                            "registered_at": "2026-01-01T00:00:00",
                        }));
                    }
                    mcp_ok(
                        serde_json::json!({"status":"ok","agents":agents}).to_string(),
                    )
                }
                "register_agent" => {
                    let target = args["agent_id"].as_str().unwrap_or("");
                    // 只记档案字段（非密钥、非请求头），供「重建参数带回原字段」断言。
                    shared.rotate_register_args.lock().unwrap().push((
                        args["display_name"].as_str().unwrap_or("").to_string(),
                        args["namespace"].as_str().unwrap_or("").to_string(),
                        args["permission"].as_str().unwrap_or("").to_string(),
                    ));
                    // 重签失败模拟：配置的连续前 N 次返回 error。
                    {
                        let mut remaining = shared.register_fail_remaining.lock().unwrap();
                        if *remaining > 0 {
                            *remaining -= 1;
                            return mcp_ok(serde_json::json!({
                                "status": "error",
                                "message": "simulated register failure"
                            }).to_string());
                        }
                    }
                    // P2-5：建模真实 memoria 的行状态语义——register_agent 是
                    // INSERT OR IGNORE + 无条件回读（memoria-open/src/auth.rs
                    // 99-126）：行还在（目标在 live 表里）→ 回传库内旧徽章；
                    // 行已删 → 发新徽章并登记 live。徽章值全是固定假哨兵。
                    let stale = shared.live_badges.lock().unwrap().get(target).cloned();
                    let badge = match stale {
                        Some(b) => b,
                        None => {
                            let override_badge =
                                shared.register_badge_override.lock().unwrap().clone();
                            let minted = if let Some(b) = override_badge {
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
                            shared
                                .live_badges
                                .lock()
                                .unwrap()
                                .insert(target.to_string(), minted.clone());
                            minted
                        }
                    };
                    mcp_ok(
                        serde_json::json!({"status":"registered","badge":badge}).to_string(),
                    )
                }
                "agent_revoke" => {
                    // P2-5：建模真实 memoria 的 deleted 信号——DELETE 失败被
                    // `.unwrap_or(0)` 吞成 0，且无论删没删都回 status revoked
                    // （memoria-open/src/mcp_server.rs 2985-2994）。
                    let target = args["agent_id"].as_str().unwrap_or("");
                    let deleted = {
                        let mut remaining = shared.revoke_deleted_zero_remaining.lock().unwrap();
                        if *remaining > 0 {
                            *remaining -= 1;
                            0u64
                        } else {
                            1u64
                        }
                    };
                    let status = shared
                        .revoke_status_override
                        .lock()
                        .unwrap()
                        .clone()
                        .unwrap_or_else(|| "revoked".to_string());
                    // P3-C：真实 memoria 只有 status=revoked 一条路径会删行，
                    // 不存在「返回别的 status 但行已删」的组合。所以删行副作用
                    // 必须在 status 确定为 revoked 之后才执行，否则
                    // revoke_status_override 生效时会让假服务状态比真实上游更脏。
                    if deleted >= 1 && status == "revoked" {
                        // 删行 → 该身份不再持有真实凭据。
                        shared.live_badges.lock().unwrap().remove(target);
                    }
                    mcp_ok(serde_json::json!({
                        "status": status,
                        "agent_id": target,
                        "deleted": deleted
                    }).to_string())
                }
                "agent_update" => {
                    // 只记档案字段，供权限回补断言；不含密钥/请求头。
                    shared.rotate_update_args.lock().unwrap().push((
                        args["namespace"].as_str().unwrap_or("").to_string(),
                        args["permission"].as_str().unwrap_or("").to_string(),
                    ));
                    // 权限回补失败模拟：配置的连续前 N 次返回 error 形状。
                    {
                        let mut remaining = shared.update_fail_remaining.lock().unwrap();
                        if *remaining > 0 {
                            *remaining -= 1;
                            return mcp_ok(serde_json::json!({
                                "status": "error",
                                "message": "simulated update failure"
                            }).to_string());
                        }
                    }
                    mcp_ok(serde_json::json!({
                        "status": "updated",
                        "agent_id": args["agent_id"].as_str().unwrap_or(""),
                        "display_name": args["display_name"].as_str().unwrap_or(""),
                        "namespace": args["namespace"].as_str().unwrap_or(""),
                        "permission": args["permission"].as_str().unwrap_or("")
                    }).to_string())
                }
                "memory_observe" => {
                    // 审计写入：只做动作名存在性判定（布尔），不存审计正文。
                    let detail = req["params"]["arguments"]["params"]["detail"]
                        .as_str()
                        .unwrap_or("");
                    if detail.contains("register_rate_limited") {
                        *shared.audit_rate_limited_seen.lock().unwrap() = true;
                    }
                    if detail.contains("agent_badge_rotated") {
                        *shared.audit_rotated_seen.lock().unwrap() = true;
                    }
                    if detail.contains("agent_badge_rotate_failed") {
                        *shared.audit_rotate_failed_seen.lock().unwrap() = true;
                    }
                    if detail.contains("agent_badge_rotate_partial") {
                        *shared.audit_rotate_partial_seen.lock().unwrap() = true;
                    }
                    if detail.contains("agent_badge_rotate_denied") {
                        *shared.audit_rotate_denied_seen.lock().unwrap() = true;
                    }
                    // 被拒注册审计的条数：P2-B 的「每来源每窗口最多一次」靠它计数。
                    if detail.contains("register_rate_limited") {
                        shared.audit_rate_limited_calls.fetch_add(1, Ordering::SeqCst);
                        *shared.audit_rate_limited_detail.lock().unwrap() =
                            Some(detail.to_string());
                    }
                    // 记录出现过的 reason token（我方固定写法 reason=<短词>），
                    // 同一动作名下多个失败分支靠它区分。
                    if let Some(pos) = detail.find("reason=") {
                        let tok: String = detail[pos + "reason=".len()..]
                            .chars()
                            .take_while(|c| !c.is_whitespace() && *c != ',')
                            .collect();
                        if !tok.is_empty() {
                            shared.audit_reasons.lock().unwrap().insert(tok);
                        }
                    }
                    mcp_ok(serde_json::json!({"ok": true}).to_string())
                }
                _ => serde_json::json!({"jsonrpc":"2.0","id":1,
                    "error":{"code":-32601,"message":"unknown tool"}}),
            }
        }
        _ => serde_json::json!({"jsonrpc":"2.0","id":1,
            "error":{"code":-32601,"message":"unknown method"}}),
    }
}
