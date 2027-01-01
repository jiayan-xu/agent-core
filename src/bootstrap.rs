//! 启动辅助（从 src/main.rs 拆出，P7 重构）。
//!
//! 承载：CORS 层构造、tracing 初始化、trace 中间件、窗口图标加载，
//! 以及服务端启动（`spawn_server`：AppState 构造 / 端口绑定 / agent 注册 /
//! 巡检循环 / 路由装配 / HTTP serve）。
//! 纯搬移 + `pub(crate)` 可见性，零行为变更。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use axum::extract::Request;
use axum::middleware::Next;
use chrono::{Local, Timelike};
use rand::Rng;
use tokio::sync::Mutex;
use tokio::time::interval;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tracing::Instrument;
use tracing_subscriber::fmt::writer::MakeWriterExt;
use tracing_subscriber::EnvFilter;

use agent_core::metrics::MetricsRegistry;
use agent_core::resources::SharedResourceSnapshot;

use crate::config::*;
use crate::handlers::identity::build_agent;
use crate::handlers::meetings::{
    spawn_meeting_channel_sweeper, spawn_meeting_presence_sweeper,
};
use crate::routes::build_router;
use crate::state::*;

// agent worker 兜底拉起链（方案 A）：URL 固定回环字面量，避免 SSRF。
const WORKER_HEALTH_URL: &str = "http://127.0.0.1:8011/health";
const WORKER_START_URL: &str = "http://127.0.0.1:8000/api/system/start-service/agent";

/// 跨巡检相位共享的拉起冷却状态（锁内只读写 Option<Instant>，绝不跨 await 持锁）。
#[derive(Default)]
struct WorkerReviveState {
    last_attempt: Option<Instant>,
}

/// 已解析的兜底拉起参数，测试可直接构造，避免并行改全局环境变量。
struct WorkerReviveOptions {
    admin_id: String,
    admin_key: String,
    health_timeout: Duration,
    start_timeout: Duration,
    debounce: usize,
    cooldown: Duration,
    probe_interval: Duration,
}

fn worker_revive_env_secs(name: &str, default: u64) -> Duration {
    let secs = std::env::var(name)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default);
    Duration::from_secs(secs)
}

fn start_timeout_from_secs(secs: u64) -> Duration {
    Duration::from_secs(secs.max(60))
}

fn worker_revive_options_from_env() -> WorkerReviveOptions {
    WorkerReviveOptions {
        admin_id: std::env::var("AGENT_WORKER_ADMIN_ID")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "admin".to_string()),
        admin_key: env_memoria_admin_key(""),
        health_timeout: worker_revive_env_secs("AGENT_WORKER_HEALTH_TIMEOUT_SEC", 5),
        start_timeout: start_timeout_from_secs(
            worker_revive_env_secs("AGENT_WORKER_START_TIMEOUT_SEC", 90).as_secs(),
        ),
        debounce: std::env::var("AGENT_WORKER_DEBOUNCE_MISSES")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(2)
            .max(1),
        cooldown: worker_revive_env_secs("AGENT_WORKER_RESTART_COOLDOWN_SEC", 1800),
        probe_interval: Duration::from_secs(10),
    }
}

fn worker_healthy(body: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.get("status")
                .and_then(|s| s.as_str())
                .map(|s| s == "running")
        })
        .unwrap_or(false)
}

fn start_success(body: &str) -> Option<bool> {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("success").and_then(|s| s.as_bool()))
}

fn truncate_log(s: &str, limit: usize) -> String {
    s.chars().take(limit).collect()
}

/// 同相位去抖 + 跨相位冷却的 agent worker 兜底拉起。
/// HTTP 边界（client/URL/options）全部可注入，业务判定由纯函数完成。
async fn check_and_revive_agent_worker(
    client: &reqwest::Client,
    state: &StdMutex<WorkerReviveState>,
    options: &WorkerReviveOptions,
    health_url: &str,
    start_url: &str,
) {
    let mut probe_result = String::from("transport_error");
    let mut healthy = false;
    for attempt in 0..options.debounce {
        match client
            .get(health_url)
            .timeout(options.health_timeout)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => match resp.text().await {
                Ok(body) => {
                    healthy = worker_healthy(&body);
                    probe_result = if healthy {
                        "running".to_string()
                    } else {
                        format!("unhealthy_body={}", truncate_log(&body, 120))
                    };
                }
                Err(e) => {
                    probe_result = format!("health_body_error={}", truncate_log(&e.to_string(), 200));
                }
            },
            Ok(resp) => probe_result = format!("health_http={}", resp.status()),
            Err(e) => {
                probe_result = if e.is_timeout() {
                    "health_timeout".to_string()
                } else {
                    format!("health_error={}", truncate_log(&e.to_string(), 200))
                };
            }
        }
        if healthy {
            break;
        }
        if attempt + 1 < options.debounce {
            tracing::warn!(
                "agent worker 不健康: reason={} miss={}/{} 待同相位下一次探测 url={}",
                probe_result,
                attempt + 1,
                options.debounce,
                health_url
            );
            tokio::time::sleep(options.probe_interval).await;
        }
    }

    if healthy {
        tracing::info!("agent worker 健康: status=running url={}", health_url);
        return;
    }
    tracing::warn!(
        "agent worker 不健康: reason={} miss={}/{} url={}",
        probe_result,
        options.debounce,
        options.debounce,
        health_url
    );

    // 冷却判断与写入都在锁内瞬时完成，不跨 await 持锁。
    {
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(last) = guard.last_attempt {
            let elapsed = last.elapsed();
            if elapsed < options.cooldown {
                tracing::warn!(
                    "agent worker 拉起冷却中: remain_sec={} url={}",
                    (options.cooldown - elapsed).as_secs(),
                    start_url
                );
                return;
            }
        }
        // 发请求前置冷却，失败也进入冷却，避免每轮刷接口。
        guard.last_attempt = Some(Instant::now());
    }

    if options.admin_key.is_empty() {
        tracing::error!(
            "agent worker 拉起跳过: MEMORIA_ADMIN_KEY 未设置 url={}",
            start_url
        );
        return;
    }

    let send_result = client
        .post(start_url)
        .header("X-Agent-Id", &options.admin_id)
        .header("X-Agent-Key", &options.admin_key)
        .timeout(options.start_timeout)
        .send()
        .await;
    match send_result {
        Ok(resp) => {
            let status = resp.status();
            match resp.text().await {
                Ok(body) if status.is_success() => match start_success(&body) {
                    Some(true) => tracing::info!(
                        "agent worker 拉起成功: url={} status={} success=true",
                        start_url,
                        status
                    ),
                    Some(false) => tracing::warn!(
                        "agent worker 拉起返回 success=false: url={} status={} body={}",
                        start_url,
                        status,
                        truncate_log(&body, 200)
                    ),
                    None => tracing::warn!(
                        "agent worker 拉起响应解析失败: url={} status={} body={}",
                        start_url,
                        status,
                        truncate_log(&body, 200)
                    ),
                },
                Ok(body) => tracing::warn!(
                    "agent worker 拉起 HTTP 非 200: url={} status={} body={}",
                    start_url,
                    status,
                    truncate_log(&body, 200)
                ),
                Err(e) => tracing::warn!(
                    "agent worker 拉起响应读取失败: url={} status={} err={}",
                    start_url,
                    status,
                    truncate_log(&e.to_string(), 200)
                ),
            }
        }
        Err(e) if e.is_timeout() => tracing::warn!(
            "agent worker 拉起请求超时: url={} timeout_sec={} err={}",
            start_url,
            options.start_timeout.as_secs(),
            truncate_log(&e.to_string(), 200)
        ),
        Err(e) => tracing::warn!(
            "agent worker 拉起请求失败: url={} err={}",
            start_url,
            truncate_log(&e.to_string(), 200)
        ),
    }
}

pub(crate) fn build_cors_layer(host: &str, port: u16, configured: &[String]) -> CorsLayer {
    // 未配置 cors_origins 时：本地壳（Tauri / vite）任意 Origin 可探测/聊天；
    // 生产若收紧，在 config.toml 显式填写 cors_origins 白名单。
    if configured.is_empty() {
        let _ = (host, port);
        return CorsLayer::new()
            .allow_origin(AllowOrigin::mirror_request())
            .allow_methods(Any)
            .allow_headers(Any);
    }
    let header_values: Vec<axum::http::HeaderValue> = configured
        .iter()
        .cloned()
        .filter_map(|o| axum::http::HeaderValue::try_from(o).ok())
        .collect();
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(header_values))
        .allow_methods(Any)
        .allow_headers(Any)
}

/// 解析日志文件路径：按日期命名，避免单文件无限增长。
///
/// 优先级：`AGENT_CORE_LOG_FILE`（可为文件或目录）> 当前工作目录 > exe 同目录。
/// 三处都不可写时返回 None（退回纯 stdout，不因日志问题阻塞启动）。
fn resolve_log_file_path() -> Option<PathBuf> {
    let name = format!("agentcore_{}.log", Local::now().format("%Y-%m-%d"));
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(p) = std::env::var("AGENT_CORE_LOG_FILE") {
        let p = PathBuf::from(p);
        candidates.push(if p.is_dir() { p.join(&name) } else { p });
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join(&name));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(&name));
        }
    }
    for c in candidates {
        let parent_ok = match c.parent() {
            Some(p) => p.exists() || std::fs::create_dir_all(p).is_ok(),
            None => false,
        };
        if parent_ok
            && std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&c)
                .is_ok()
        {
            return Some(c);
        }
    }
    None
}

/// 初始化 tracing：同时写入日志文件与 stdout。
///
/// 日志落盘由代码保证，**不依赖启动时是否做了 shell 重定向**——此前仅写
/// stdout，一旦重启忘了 `>> xxx.log 2>&1`，日志就整段丢失（2026-08-21 起
/// 连续丢失 8 天运行日志即由此造成）。
pub(crate) fn init_tracing() {
    let filter = EnvFilter::try_from_env("AGENT_CORE_LOG")
        .or_else(|_| EnvFilter::try_from_env("RUST_LOG"))
        .unwrap_or_else(|_| EnvFilter::new("info"));

    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true);

    let log_path = resolve_log_file_path();
    match log_path {
        Some(path) => match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            Ok(file) => {
                eprintln!("[agent-core] log file: {}", path.display());
                let _ = builder.with_writer(Arc::new(file).and(std::io::stdout)).try_init();
            }
            Err(e) => {
                eprintln!(
                    "[agent-core] open log file failed ({}): {e}, stdout only",
                    path.display()
                );
                let _ = builder.try_init();
            }
        },
        None => {
            eprintln!("[agent-core] no writable log path, stdout only");
            let _ = builder.try_init();
        }
    }

    // 未捕获 panic 也落日志：否则「进程突然消失、日志戛然而止」事后无法定位。
    // payload 取不到时退到占位文本，避免 hook 自身 panic 造成递归；按字符截断与全文件边界口径一致。
    // init_tracing 只由 main.rs 调一次，无需 hook 幂等守卫。
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "<non-string panic payload>".to_string()
        };
        let payload = payload.chars().take(500).collect::<String>();
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".to_string());
        let thread = std::thread::current()
            .name()
            .unwrap_or("<unnamed>")
            .to_string();
        tracing::error!(
            "[panic] pid={} thread={} location={} payload={}",
            std::process::id(),
            thread,
            location,
            payload
        );
        prev(info);
    }));
}

pub(crate) async fn trace_middleware(request: Request, next: Next) -> axum::response::Response {
    let trace_id = format!("{:x}", rand::thread_rng().gen::<u128>());
    let path = request.uri().path().to_string();
    let method = request.method().to_string();
    let span =
        tracing::info_span!("http.request", trace_id = %trace_id, method = %method, path = %path);
    let mut res = next.run(request).instrument(span).await;
    if let Ok(v) = axum::http::HeaderValue::try_from(trace_id) {
        res.headers_mut().insert("x-trace-id", v);
    }
    res
}

/// 后台线程启动 axum 服务：AppState 构造 → 端口绑定 → agent 注册 →
/// 巡检循环 → 路由装配 → HTTP serve。`server_ready` 在端口绑定成功后置位。
/// 从 src/main.rs 迁入，零行为变更。
pub(crate) fn spawn_server(
    config: Config,
    path: String,
    server_ready: Arc<AtomicBool>,
    metrics: Arc<MetricsRegistry>,
) {
    let addr = format!("{}:{}", config.host, config.port);
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Runtime::new() {
            Ok(r) => r,
            Err(e) => {
                eprintln!("✗ Tokio 运行时创建失败: {}", e);
                tracing::error!("[exit] Tokio 运行时创建失败: pid={} err={}", std::process::id(), e);
                std::process::exit(1);
            }
        };
        // 白龙马 Phase C: 启动扫描一次本机资源只读元数据（ssh/git），供条件式门控注入
        let local_resources: SharedResourceSnapshot =
            Arc::new(std::sync::Mutex::new(agent_core::resources::scan_local_resources()));
        // Personal Assistant Platform Phase 0：控制面持久化跟随 agent.toml 同目录。
        let assistant_db_path = std::path::Path::new(&path)
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("assistant_platform.db");
        let assistant_platform =
            crate::assistant_platform::AssistantPlatformStore::open(&assistant_db_path)
                .unwrap_or_else(|e| {
                    eprintln!(
                        "✗ Assistant Platform DB 初始化失败（{}）：{e}",
                        assistant_db_path.display()
                    );
                    tracing::error!(
                        "[exit] Assistant Platform DB 初始化失败: pid={} path={} err={}",
                        std::process::id(),
                        assistant_db_path.display(),
                        e
                    );
                    std::process::exit(1);
                });
        // PFAiX 计划提醒：规则/配置/实例库跟随 agent.toml 同目录；首次启动拷种子。
        let plan_base = std::path::Path::new(&path)
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .to_path_buf();
        let plan = Arc::new(crate::plan::runtime::PlanRuntime::open(&plan_base));
        rt.block_on(async move {
            let state = Arc::new(AppState {
                config: Mutex::new(config.clone()),
                agent: Mutex::new(None),
                audit_logger: Arc::new(agent_core::audit::AuditLogger::new()),
                config_path: path,
                auth_cache: tokio::sync::Mutex::new(HashMap::new()),
                ns_cache: tokio::sync::Mutex::new(HashMap::new()),
                dept_cache: tokio::sync::Mutex::new(None),
                collab_seen: tokio::sync::Mutex::new(HashMap::new()),
                consolidate_last_ymd: tokio::sync::Mutex::new(String::new()),
                consolidate_last: tokio::sync::Mutex::new(serde_json::json!({"status":"never"})),
                health_cache: tokio::sync::Mutex::new(None),
                consciousness: tokio::sync::Mutex::new(None),
                local_resources: local_resources.clone(),
                consolidate_cursor: tokio::sync::Mutex::new(0),
                background_events: tokio::sync::Mutex::new(std::collections::VecDeque::new()),
                next_event_id: AtomicU64::new(1),
                evolve_running: AtomicBool::new(false),
                metrics: metrics.clone(),
                meeting_tx: tokio::sync::Mutex::new(HashMap::new()),
                meeting_presence: tokio::sync::Mutex::new(HashMap::new()),
                // P2：配置为空表时 ServiceManager 为惰性（is_empty），保活循环不启动
                services: agent_core::service_manager::ServiceManager::new(
                    config.services.clone(),
                ),
                assistant_platform,
                // P4：Resource Gateway 工具限流（内存计数）
                assistant_tool_quota: tokio::sync::Mutex::new(std::collections::HashMap::new()),
                register_limiter: tokio::sync::Mutex::new(crate::state::RegisterLimiter::new()),
                // P2-7：轮换端点并发互斥（低频管理操作，一把全局锁足够）。
                rotate_lock: tokio::sync::Mutex::new(()),
                plan,
            });

            // P2 服务保活（2026-10-22）：配置空表则完全不启动循环 → 零行为变化。
            // 首轮延迟 60s：避免 agent-core 与托盘同时抢着拉起同一批服务（双起抢端口）。
            // 语义与 sandbox 的 Job Object 相反：这里**不**把服务挂进 kill-on-close Job，
            // agent-core 重启/升级时被管服务必须继续跑。
            if !state.services.is_empty() {
                tracing::info!(
                    target: "agent.services",
                    "服务编排已启用：{} 项（保活周期 30s，首轮延迟 60s）",
                    state.services.len()
                );
                let svc_state = state.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                    loop {
                        for a in svc_state.services.tick().await {
                            tracing::info!(target: "agent.services", "{a}");
                        }
                        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    }
                });
            }

            // 先绑定端口，确保服务立即可用（即使 Memoria 慢/未就绪也不阻塞启动）
            let listener = match tokio::net::TcpListener::bind(&addr).await {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("✗ 端口 {} 绑定失败: {}", &addr, e);
                    tracing::error!(
                        "[exit] 端口绑定失败: pid={} addr={} err={}",
                        std::process::id(),
                        &addr,
                        e
                    );
                    std::process::exit(1);
                }
            };
            server_ready.store(true, Ordering::SeqCst);

            if config.configured() {
                // 后台异步注册 Agent：避免 register_agent 阻塞端口绑定与请求服务
                let reg_state = state.clone();
                let mut reg_config = config.clone();
                // 双保险：确保分身专属 llm 的 ${ENV} 也展开（与全局池一致），
                // 避免 reg_config 在 load 展开之后被重新填充未展开副本时，persona tick 把字面量 ${...} 发往平台。
                expand_config_llm_env(&mut reg_config);
                tokio::spawn(async move {
                    match build_agent(&resolve_config_for_runtime(&reg_config), local_resources.clone(), reg_state.metrics.clone(), reg_state.audit_logger.clone()).await {
                        Ok(agent) => {
                            println!(
                                "✓ Agent 已就绪（{}@{}）",
                                reg_config.agent_id, reg_config.server
                            );
                            *reg_state.agent.lock().await = Some(Arc::new(agent));
                            // PFAiX 计划提醒：agent 就绪后启动周期调度（首轮跳过立即执行）
                            crate::handlers::plan::spawn_plan_loop(reg_state.clone());
                            // Phase 5：从 agent.toml [[personas]] 配置表加载并联分身（default 已在 AgentCore::new 注册）
                            {
                                let g = reg_state.agent.lock().await;
                                if let Some(ref a) = *g {
                                    for pc in &reg_config.personas {
                                        let owner = if pc.owner_user_id.is_empty() { &reg_config.agent_id } else { &pc.owner_user_id };
                                        let _ = a.create_persona(
                                            &pc.id,
                                            &pc.display_name,
                                            owner,
                                            pc.tool_allowlist.clone(),
                                            pc.memory_namespace.clone(),
                                            pc.llm.clone(),
                                            false,
                                            pc.instructions.clone(),
                                        );
                                        for goal in &pc.goals {
                                            let _ = a.push_persona_goal(&pc.id, goal);
                                        }
                                    }
                                    // 启动恢复：分身私有属性 + 圆桌会议记录（跨重启不丢）
                                    a.load_personas_from_disk();
                                    a.load_meetings_from_disk();
                                }
                            }
                            // A2: 启动白龙马 TICK 心跳（空闲 20min / 抢占 / 600s watchdog）
                            let cons = Consciousness::new(reg_state.clone());
                            tokio::spawn(cons.clone().run());
                            *reg_state.consciousness.lock().await = Some(cons);
                            // 启动回填 /health.dream：避免进程重启后假象 status=never
                            // agent 已就绪，同步回填（失败不阻断）；TICK 稍后还会再写 trigger=tick
                            hydrate_dream_health_from_memoria(&reg_state).await;
                        }
                        Err(e) => {
                            println!("! Agent 初始化失败: {}（可在设置页重试）", e);
                        }
                    }
                });
            }

            // 巡检循环（含失败计数）
            let patrol_state = state.clone();
            tokio::spawn(async move {
                let worker_revive_state = StdMutex::new(WorkerReviveState::default());
                let mut timer = interval(Duration::from_secs(1800));
                timer.tick().await;
                let mut fail_count = 0u32;
                let mut insight_cycle = 0u32;
                let mut last_nvr_ymd = String::new();
                loop {
                    timer.tick().await;
                    insight_cycle += 1;
                    // 2026-12-31：巡检的慢调用（system_ops、NVR 下载、consolidate 等）
                    // 不得持全局 agent 锁跨 await，否则 /api/admin/audit 等争同一把锁的
                    // 接口会被阻塞至调用方超时；先克隆 Arc 并立即释放锁。
                    let agent = patrol_state.agent.lock().await.clone();
                    if let Some(ref agent) = agent {
                        // 巡检须覆盖 dashboard 部门 ns（system_ops 挂在 dept/gufei）
                        let mut agent_ns = vec![agent.config.identity.ns()];
                        agent_core::dept_ops::enrich_allowed_ns(&mut agent_ns);
                        let tasks = [("system_ops", serde_json::json!({"action": "status"}))];
                        for (tool, args) in &tasks {
                            match agent.call_tool_routed(tool, "default", args, &agent_ns, "", None).await {
                                Ok(reply) => {
                                    fail_count = 0;
                                    tracing::info!(
                                        "巡检 {}: {}",
                                        tool,
                                        &reply.chars().take(60).collect::<String>()
                                    );
                                }
                                Err(e) => {
                                    fail_count = fail_count.saturating_add(1);
                                    if fail_count >= 3 {
                                        tracing::error!(
                                            "巡检连续失败 {} 次，工具 {}",
                                            fail_count,
                                            tool
                                        );
                                    } else {
                                        tracing::warn!(
                                            "巡检 {} 失败: {}（第 {} 次）",
                                            tool,
                                            e,
                                            fail_count
                                        );
                                    }
                                }
                            }
                        }
                        // 每日 23:30 后自动下载当天 NVR 录像（每天一次）。
                        // 2026-09-13 起改为单次无 company 调用：nvr_nightly_download.py
                        // 白名单动态模式会自行分组——5 家白名单公司全摄像头，其他白名单
                        // 车辆仅 cam_276（垃圾吊控制室）。此前逐家传 company 的调用使
                        // 「其他白名单车辆」分支永远空转（e9f0909 两档改造漏改调度链，
                        // 当天非五家的白名单车辆全部漏下）。锁在脚本层 (日期,企业) 双键
                        // 互斥，与 Windows 计划任务 23:40 的无参调用互为备份不抢写。
                        let nvr_now = chrono::Local::now();
                        let nvr_ymd = nvr_now.format("%Y-%m-%d").to_string();
                        let nvr_hour = nvr_now.hour();
                        let nvr_minute = nvr_now.minute();
                        if (nvr_hour == 23 && nvr_minute >= 30) && last_nvr_ymd != nvr_ymd {
                            let nvr_args = serde_json::json!({
                                "date": nvr_ymd,
                                "workers": 1
                            });
                            match agent.call_tool_routed("download_nvr_videos", "default", &nvr_args, &agent_ns, "", None).await {
                                Ok(reply) => {
                                    tracing::info!("NVR定时下载(白名单全量): {}", &reply.chars().take(120).collect::<String>());
                                }
                                Err(e) => {
                                    tracing::error!("NVR定时下载失败: {}", e);
                                }
                            }
                            last_nvr_ymd = nvr_ymd;
                        }
                        // 每 4 轮（约 2 小时）执行一次洞见发现
                        if insight_cycle % 4 == 0 {
                            let insight = agent.run_insights(&agent_ns).await;
                            tracing::info!("{}", insight);
                        }
                        // 暗知识层 A2：低峰（02:00-04:59 本地）每日最多巩固一轮
                        let now_local = Local::now();
                        let hour = now_local.hour();
                        let ymd = now_local.format("%Y-%m-%d").to_string();
                        let already = {
                            let g = patrol_state.consolidate_last_ymd.lock().await;
                            *g == ymd
                        };
                        if (2..=4).contains(&hour) && !already {
                            let default_ns = format!("agent/{}", agent.config.identity.agent_id);
                            let ns_list = std::env::var("CONSOLIDATE_NAMESPACES")
                                .unwrap_or(default_ns.clone());
                            let ns_vec: Vec<String> = ns_list
                                .split(',')
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .collect();
                            let mut results = Vec::new();
                            for ns in &ns_vec {
                                let res = agent.consolidate(ns).await;
                                tracing::info!("[consolidate] {}", res.summary_line());
                                results.push(serde_json::json!({"ns": ns, "result": res.detail, "patterns_added": res.patterns_added}));
                            }
                            // PR5 自驱：低峰 consolidate 维护周期后触发一轮元进化
                            // （受 meta_evolution.enabled + cooldown_hours 双重保护，非低峰/未开启则不动作）
                            let me_val = agent.run_meta_evolution(&default_ns).await;
                            tracing::info!(target: "consciousness", "meta_evolution(nightly): {}", me_val);
                            results.push(serde_json::json!({"ns": default_ns, "meta_evolution": me_val}));
                            // 记忆库维护：衰减循环 + GFS 轮转备份（每日一次，与 consolidate 同周期；
                            // decay 需逐 ns 显式传 namespace，见 agent.rs::memoria_maintenance）
                            let maint = agent.memoria_maintenance(&ns_vec).await;
                            if maint.contains("failed") {
                                tracing::warn!(target: "consciousness", "nightly maintenance reported failure: {}", maint);
                            }
                            results.push(serde_json::json!({"ns": "system", "maintenance": maint}));
                            record_dream_health(&patrol_state, "nightly", results, true).await;
                        }
                        // 每轮检查 dashboard agent_worker 健康并按方案 A 兜底拉起。
                        // 锁外 await；URL 固定回环字面量，凭据只发往 127.0.0.1:8000。
                        check_and_revive_agent_worker(
                            &reqwest::Client::new(),
                            &worker_revive_state,
                            &worker_revive_options_from_env(),
                            WORKER_HEALTH_URL,
                            WORKER_START_URL,
                        )
                        .await;
                    }
                }
            });

            let cors = build_cors_layer(&config.host, config.port, &config.cors_origins);
            let app = build_router(state.clone(), cors);

            // ── 局域网 PFAiX 更新通道（2026-09-10）──
            // 主路由的监听地址取决于配置（生产是通配地址），而客户端回退列表敲的是这几个局域网地址。
            // 在这些地址上单独挂「仅更新路径」的最小路由（其余 403），
            // 主路由上另有 lan_guard 按「对端非回环」把管理接口限定在本机。
            // 默认与客户端内置回退列表一致，可用 PFAIX_LAN_UPDATE_BINDS 覆盖。
            // 单地址绑定失败只告警不退出（DHCP 换址/网卡缺席不拖垮主服务）。
            {
                let lan_binds = std::env::var("PFAIX_LAN_UPDATE_BINDS").unwrap_or_else(|_| {
                    "192.168.1.171:9753,192.168.6.79:9753,172.16.1.59:9753".to_string()
                });
                for b in lan_binds.split(',') {
                    let b = b.trim().trim_end_matches('/').to_string();
                    if b.is_empty() {
                        continue;
                    }
                    let lan_state = state.clone();
                    tokio::spawn(async move {
                        match tokio::net::TcpListener::bind(&b).await {
                            Ok(l) => {
                                println!("✓ PFAiX 局域网更新通道: http://{}/updates/pfaix/", &b);
                                // 带 ConnectInfo：与主路由同一装配方式。这条路由上的注册只回升级指引，不再按对端限流。
                                let maker = crate::routes::build_updates_only_router(lan_state)
                                    .into_make_service_with_connect_info::<std::net::SocketAddr>();
                                if let Err(e) = axum::serve(l, maker).await
                                {
                                    eprintln!("✗ 局域网更新通道 {} 异常终止: {}", b, e);
                                }
                            }
                            Err(e) => {
                                eprintln!("! 局域网更新通道 {} 绑定失败(跳过): {}", b, e);
                            }
                        }
                    });
                }
            }

            // 后台周期回收无接收者的会议 broadcast 通道（兜底清理并发退出竞态导致的 Sender 泄漏）
            spawn_meeting_channel_sweeper(state.clone());
            spawn_meeting_presence_sweeper(state.clone());

            // 服务方式运行时，SCM 发 STOP 会置 stop_requested()；带上它做优雅关停，
            // 让在途请求收尾再退出（否则 ServiceMain 返回时线程被硬切）。
            // 命令行方式下 stop_requested() 恒为 false，行为与之前完全一致。
            let shutdown = async {
                loop {
                    if crate::windows_service::stop_requested() {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                }
            };
            // 带 ConnectInfo：供注册限流与 lan_guard 取对端地址；不挂的话守卫会拒绝所有请求。
            let maker = app.into_make_service_with_connect_info::<std::net::SocketAddr>();
            let serve_result = axum::serve(listener, maker)
                .with_graceful_shutdown(shutdown)
                .await;
            if let Err(e) = &serve_result {
                tracing::error!("HTTP 服务异常终止: {}", e);
            }
            tracing::warn!(
                "[exit] HTTP 服务已返回: pid={} stop_requested={} result={}",
                std::process::id(),
                crate::windows_service::stop_requested(),
                if serve_result.is_ok() { "ok" } else { "err" }
            );
        });
    });
}

/// 加载窗口图标（从 logo.png 解码，保留 2:1 比例；仅 GUI 模式使用）
pub(crate) fn _load_icon() -> Option<tao::window::Icon> {
    let cwd = std::env::current_dir().unwrap_or_default();
    for path in &[
        cwd.join("logo.png"),
        cwd.join("static").join("logo.png"),
        cwd.join("assets").join("logo.png"),
    ] {
        if let Ok(data) = std::fs::read(path) {
            if let Ok(img) = image::load_from_memory(&data) {
                // 原图 2114x1051 (2:1)，缩放到 48x24 保留比例
                let resized = img.resize(48, 24, image::imageops::FilterType::Lanczos3);
                let rgba = resized.to_rgba8();
                let (w, h) = rgba.dimensions();
                if let Ok(icon) = tao::window::Icon::from_rgba(rgba.into_raw(), w, h) {
                    return Some(icon);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod worker_revive_tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::{Duration, Instant};

    use axum::extract::State;
    use axum::http::{HeaderMap, Method, StatusCode, Uri};
    use axum::response::{IntoResponse, Response};
    use axum::routing::{get, post};
    use axum::Router;

    use super::{
        check_and_revive_agent_worker, start_success, start_timeout_from_secs, worker_healthy,
        WorkerReviveOptions, WorkerReviveState,
    };

    const STUB_ADMIN_ID: &str = "admin";
    const STUB_ADMIN_KEY: &str = "stub-admin-key-not-real";

    #[test]
    fn worker_healthy_parses_status_field() {
        assert!(worker_healthy(r#"{"status":"running","pid":123}"#));
        assert!(!worker_healthy(r#"{"status":"stopped"}"#));
        assert!(!worker_healthy(""));
        assert!(!worker_healthy("{not json"));
        assert!(!worker_healthy(r#"{"pid":123}"#));
        assert!(!worker_healthy(r#"{"status":123}"#));
    }

    #[test]
    fn start_success_parses_boolean_field() {
        assert_eq!(start_success(r#"{"success":true}"#), Some(true));
        assert_eq!(
            start_success(r#"{"success":false,"message":"已在运行中"}"#),
            Some(false)
        );
        assert_eq!(start_success(r#"{"message":"ok"}"#), None);
        assert_eq!(start_success("{broken"), None);
        assert_eq!(start_success(r#"{"success":"true"}"#), None);
    }

    #[test]
    fn start_timeout_clamp_enforces_60s_minimum() {
        assert_eq!(start_timeout_from_secs(10), Duration::from_secs(60));
        assert_eq!(start_timeout_from_secs(60), Duration::from_secs(60));
        assert_eq!(start_timeout_from_secs(90), Duration::from_secs(90));
    }

    #[derive(Clone, Debug)]
    struct StubReply {
        status: u16,
        body: String,
        delay: Duration,
    }

    impl StubReply {
        fn json(status: u16, body: &str) -> Self {
            Self {
                status,
                body: body.to_string(),
                delay: Duration::ZERO,
            }
        }
    }

    impl IntoResponse for StubReply {
        fn into_response(self) -> Response {
            let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::OK);
            (status, self.body).into_response()
        }
    }

    #[derive(Clone, Debug)]
    struct StubStartRequest {
        method: String,
        path: String,
        agent_id: Option<String>,
        agent_key: Option<String>,
        has_cookie: bool,
    }

    #[derive(Clone)]
    struct StubWorkerController {
        health: Arc<StdMutex<VecDeque<StubReply>>>,
        start: Arc<StdMutex<Option<StubReply>>>,
        health_hits: Arc<AtomicUsize>,
        start_requests: Arc<StdMutex<Vec<StubStartRequest>>>,
    }

    async fn stub_health(State(ctrl): State<StubWorkerController>) -> StubReply {
        ctrl.health_hits.fetch_add(1, Ordering::SeqCst);
        let reply = {
            let mut q = ctrl.health.lock().unwrap();
            if q.len() > 1 {
                q.pop_front().unwrap()
            } else {
                q.front().cloned().unwrap_or_else(|| {
                    StubReply::json(200, r#"{"status":"running"}"#)
                })
            }
        };
        if !reply.delay.is_zero() {
            tokio::time::sleep(reply.delay).await;
        }
        reply
    }

    async fn stub_start(
        State(ctrl): State<StubWorkerController>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
    ) -> StubReply {
        ctrl.start_requests.lock().unwrap().push(StubStartRequest {
            method: method.to_string(),
            path: uri.path().to_string(),
            agent_id: headers
                .get("x-agent-id")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
            agent_key: headers
                .get("x-agent-key")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
            has_cookie: headers.contains_key("cookie"),
        });
        let reply = ctrl.start.lock().unwrap().clone().unwrap_or_else(|| {
            StubReply::json(200, r#"{"success":true}"#)
        });
        if !reply.delay.is_zero() {
            tokio::time::sleep(reply.delay).await;
        }
        reply
    }

    /// 随机回环端口上的假 8011/8000，供边界注入；Drop 时关闭服务。
    struct StubServer {
        health_url: String,
        start_url: String,
        ctrl: StubWorkerController,
        _handle: tokio::task::JoinHandle<()>,
    }

    impl StubServer {
        async fn spawn(health: Vec<StubReply>, start: Option<StubReply>) -> Self {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .expect("bind worker revive stub");
            let addr = listener.local_addr().expect("stub addr");
            let ctrl = StubWorkerController {
                health: Arc::new(StdMutex::new(VecDeque::from(health))),
                start: Arc::new(StdMutex::new(start)),
                health_hits: Arc::new(AtomicUsize::new(0)),
                start_requests: Arc::new(StdMutex::new(Vec::new())),
            };
            let app = Router::new()
                .route("/health", get(stub_health))
                .route("/api/system/start-service/agent", post(stub_start))
                .with_state(ctrl.clone());
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            Self {
                health_url: format!("http://{addr}/health"),
                start_url: format!("http://{addr}/api/system/start-service/agent"),
                ctrl,
                _handle: handle,
            }
        }

        fn health_hits(&self) -> usize {
            self.ctrl.health_hits.load(Ordering::SeqCst)
        }

        fn start_requests(&self) -> Vec<StubStartRequest> {
            self.ctrl.start_requests.lock().unwrap().clone()
        }

        fn assert_start_shape(&self) {
            let reqs = self.start_requests();
            assert!(!reqs.is_empty(), "expected at least one POST");
            for r in reqs {
                assert_eq!(r.method, "POST");
                assert_eq!(r.path, "/api/system/start-service/agent");
                assert_eq!(r.agent_id.as_deref(), Some(STUB_ADMIN_ID));
                assert_eq!(r.agent_key.as_deref(), Some(STUB_ADMIN_KEY));
                assert!(!r.has_cookie, "must not send Cookie header");
            }
        }
    }

    impl Drop for StubServer {
        fn drop(&mut self) {
            self._handle.abort();
        }
    }

    fn stub_options(
        admin_key: &str,
        debounce: usize,
        start_timeout: Duration,
    ) -> WorkerReviveOptions {
        WorkerReviveOptions {
            admin_id: STUB_ADMIN_ID.to_string(),
            admin_key: admin_key.to_string(),
            health_timeout: Duration::from_secs(2),
            start_timeout,
            debounce,
            cooldown: Duration::from_secs(1800),
            probe_interval: Duration::from_millis(10),
        }
    }

    fn stopped() -> StubReply {
        StubReply::json(200, r#"{"status":"stopped"}"#)
    }

    fn running() -> StubReply {
        StubReply::json(200, r#"{"status":"running"}"#)
    }

    async fn run_revive(
        srv: &StubServer,
        state: &StdMutex<WorkerReviveState>,
        options: &WorkerReviveOptions,
    ) {
        let client = reqwest::Client::new();
        check_and_revive_agent_worker(
            &client,
            state,
            options,
            &srv.health_url,
            &srv.start_url,
        )
        .await;
    }

    #[tokio::test]
    async fn healthy_worker_only_probes_once_and_never_starts() {
        let srv = StubServer::spawn(vec![running()], None).await;
        let state = StdMutex::new(WorkerReviveState::default());
        let options = stub_options(STUB_ADMIN_KEY, 2, Duration::from_secs(60));
        run_revive(&srv, &state, &options).await;
        assert_eq!(srv.health_hits(), 1);
        assert!(srv.start_requests().is_empty());
        assert!(state.lock().unwrap().last_attempt.is_none());
    }

    #[tokio::test]
    async fn first_miss_then_healthy_within_same_phase_does_not_start() {
        let srv = StubServer::spawn(vec![stopped(), running()], None).await;
        let state = StdMutex::new(WorkerReviveState::default());
        let options = stub_options(STUB_ADMIN_KEY, 2, Duration::from_secs(60));
        run_revive(&srv, &state, &options).await;
        assert_eq!(srv.health_hits(), 2);
        assert!(srv.start_requests().is_empty());
        assert!(state.lock().unwrap().last_attempt.is_none());
    }

    #[tokio::test]
    async fn two_consecutive_misses_trigger_exactly_one_start_with_expected_shape() {
        let srv = StubServer::spawn(
            vec![stopped(), stopped()],
            Some(StubReply::json(200, r#"{"success":true}"#)),
        )
        .await;
        let state = StdMutex::new(WorkerReviveState::default());
        let options = stub_options(STUB_ADMIN_KEY, 2, Duration::from_secs(60));
        let before = Instant::now();
        run_revive(&srv, &state, &options).await;
        assert_eq!(srv.health_hits(), 2);
        assert_eq!(srv.start_requests().len(), 1);
        srv.assert_start_shape();
        let last = state.lock().unwrap().last_attempt;
        assert!(last.is_some_and(|t| t >= before));
    }

    #[tokio::test]
    async fn start_success_false_enters_cooldown() {
        let srv = StubServer::spawn(
            vec![stopped(), stopped()],
            Some(StubReply::json(
                200,
                r#"{"success":false,"message":"已在运行中"}"#,
            )),
        )
        .await;
        let state = StdMutex::new(WorkerReviveState::default());
        let options = stub_options(STUB_ADMIN_KEY, 2, Duration::from_secs(60));
        run_revive(&srv, &state, &options).await;
        run_revive(&srv, &state, &options).await;
        assert_eq!(srv.start_requests().len(), 1);
        srv.assert_start_shape();
    }

    #[tokio::test]
    async fn start_http_non_200_enters_cooldown() {
        let srv = StubServer::spawn(
            vec![stopped(), stopped()],
            Some(StubReply::json(401, r#"{"detail":"invalid key"}"#)),
        )
        .await;
        let state = StdMutex::new(WorkerReviveState::default());
        let options = stub_options(STUB_ADMIN_KEY, 2, Duration::from_secs(60));
        run_revive(&srv, &state, &options).await;
        run_revive(&srv, &state, &options).await;
        assert_eq!(srv.start_requests().len(), 1);
    }

    #[tokio::test]
    async fn start_response_parse_failure_enters_cooldown() {
        let srv = StubServer::spawn(
            vec![stopped(), stopped()],
            Some(StubReply::json(200, "<html>not json</html>")),
        )
        .await;
        let state = StdMutex::new(WorkerReviveState::default());
        let options = stub_options(STUB_ADMIN_KEY, 2, Duration::from_secs(60));
        run_revive(&srv, &state, &options).await;
        run_revive(&srv, &state, &options).await;
        assert_eq!(srv.start_requests().len(), 1);
    }

    #[tokio::test]
    async fn start_timeout_enters_cooldown() {
        let srv = StubServer::spawn(
            vec![stopped(), stopped()],
            Some(StubReply {
                status: 200,
                body: r#"{"success":true}"#.to_string(),
                delay: Duration::from_secs(3),
            }),
        )
        .await;
        let state = StdMutex::new(WorkerReviveState::default());
        // 桩测试用短超时以便快速触发；生产解析层由 start_timeout_clamp_enforces_60s_minimum 守护 >=60s。
        let options = stub_options(STUB_ADMIN_KEY, 2, Duration::from_secs(1));
        run_revive(&srv, &state, &options).await;
        run_revive(&srv, &state, &options).await;
        assert_eq!(srv.start_requests().len(), 1);
        srv.assert_start_shape();
    }

    #[tokio::test]
    async fn empty_admin_key_sends_no_start_request() {
        let srv = StubServer::spawn(
            vec![stopped(), stopped()],
            Some(StubReply::json(200, r#"{"success":true}"#)),
        )
        .await;
        let state = StdMutex::new(WorkerReviveState::default());
        let options = stub_options("", 2, Duration::from_secs(60));
        run_revive(&srv, &state, &options).await;
        assert!(srv.start_requests().is_empty());
    }

    /// 线程局部 tracing 捕获器：不触碰全局默认 subscriber，避免与其它测试的 try_init 冲突。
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

    /// 在 with_default 的线程局部 subscriber 下用单线程 runtime 执行异步体并返回日志。
    /// 所有捕获路径统一守住安全不变量：日志文本不得包含假 admin key。
    fn captured_logs<F, Fut>(body: F) -> String
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let capture = LogCapture::default();
        let writer = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build single-thread tokio runtime");
            rt.block_on(body());
        });
        let logs = capture.text();
        assert!(
            !logs.contains(STUB_ADMIN_KEY),
            "admin key leaked into logs: {logs}"
        );
        logs
    }

    fn captured_revive(
        health: Vec<StubReply>,
        start: Option<StubReply>,
        admin_key: &str,
        start_timeout: Duration,
        rounds: usize,
    ) -> String {
        let admin_key = admin_key.to_string();
        captured_logs(move || async move {
            let srv = StubServer::spawn(health, start).await;
            let state = StdMutex::new(WorkerReviveState::default());
            let options = stub_options(&admin_key, 2, start_timeout);
            for _ in 0..rounds {
                run_revive(&srv, &state, &options).await;
            }
        })
    }

    #[test]
    fn logs_health_and_start_success_without_key_leak() {
        let healthy = captured_revive(vec![running()], None, STUB_ADMIN_KEY, Duration::from_secs(60), 1);
        assert!(
            healthy.contains("agent worker 健康"),
            "missing healthy log: {healthy}"
        );
        assert!(
            !healthy.contains(STUB_ADMIN_KEY),
            "admin key leaked into healthy logs: {healthy}"
        );

        let revived = captured_revive(
            vec![stopped(), stopped()],
            Some(StubReply::json(200, r#"{"success":true}"#)),
            STUB_ADMIN_KEY,
            Duration::from_secs(60),
            1,
        );
        assert!(
            revived.contains("agent worker 不健康"),
            "missing unhealthy log: {revived}"
        );
        assert!(
            revived.contains("agent worker 拉起成功"),
            "missing start success log: {revived}"
        );
    }

    #[test]
    fn logs_start_failure_results_cover_success_false_http_parse_and_timeout() {
        let false_logs = captured_revive(
            vec![stopped(), stopped()],
            Some(StubReply::json(
                200,
                r#"{"success":false,"message":"已在运行中"}"#,
            )),
            STUB_ADMIN_KEY,
            Duration::from_secs(60),
            1,
        );
        assert!(
            false_logs.contains("拉起返回 success=false"),
            "missing success=false log: {false_logs}"
        );

        let http_logs = captured_revive(
            vec![stopped(), stopped()],
            Some(StubReply::json(401, r#"{"detail":"invalid key"}"#)),
            STUB_ADMIN_KEY,
            Duration::from_secs(60),
            1,
        );
        assert!(
            http_logs.contains("HTTP 非 200"),
            "missing HTTP non-200 log: {http_logs}"
        );

        let parse_logs = captured_revive(
            vec![stopped(), stopped()],
            Some(StubReply::json(200, "<html>not json</html>")),
            STUB_ADMIN_KEY,
            Duration::from_secs(60),
            1,
        );
        assert!(
            parse_logs.contains("拉起响应解析失败"),
            "missing parse failure log: {parse_logs}"
        );

        let timeout_logs = captured_revive(
            vec![stopped(), stopped()],
            Some(StubReply {
                status: 200,
                body: r#"{"success":true}"#.to_string(),
                delay: Duration::from_secs(3),
            }),
            STUB_ADMIN_KEY,
            Duration::from_secs(1),
            1,
        );
        assert!(
            timeout_logs.contains("拉起请求超时"),
            "missing timeout log: {timeout_logs}"
        );
    }

    #[test]
    fn logs_start_request_failure() {
        let logs = captured_logs(|| async {
            let srv = StubServer::spawn(
                vec![stopped(), stopped()],
                Some(StubReply::json(200, r#"{"success":true}"#)),
            )
            .await;
            let dead_start_url = srv.start_url.clone();
            let health_url = srv.health_url.clone();
            drop(srv);
            let state = StdMutex::new(WorkerReviveState::default());
            let options = stub_options(STUB_ADMIN_KEY, 2, Duration::from_secs(60));
            check_and_revive_agent_worker(
                &reqwest::Client::new(),
                &state,
                &options,
                &health_url,
                &dead_start_url,
            )
            .await;
        });
        assert!(
            logs.contains("拉起请求失败"),
            "missing request failure log: {logs}"
        );
    }

    #[test]
    fn logs_cooldown_hit() {
        let logs = captured_revive(
            vec![stopped(), stopped()],
            Some(StubReply::json(200, r#"{"success":true}"#)),
            STUB_ADMIN_KEY,
            Duration::from_secs(60),
            2,
        );
        assert!(
            logs.contains("拉起冷却中"),
            "missing cooldown log: {logs}"
        );
    }

    #[test]
    fn logs_empty_admin_key_skips_start_as_error() {
        let logs = captured_revive(
            vec![stopped(), stopped()],
            Some(StubReply::json(200, r#"{"success":true}"#)),
            "",
            Duration::from_secs(60),
            1,
        );
        assert!(
            logs.lines()
                .any(|line| line.contains("ERROR") && line.contains("拉起跳过")),
            "missing ERROR skip log: {logs}"
        );
    }
}
