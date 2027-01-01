//! 启动辅助（从 src/main.rs 拆出，P7 重构）。
//!
//! 承载：CORS 层构造、tracing 初始化、trace 中间件、窗口图标加载，
//! 以及服务端启动（`spawn_server`：AppState 构造 / 端口绑定 / agent 注册 /
//! 巡检循环 / 路由装配 / HTTP serve）。
//! 纯搬移 + `pub(crate)` 可见性，零行为变更。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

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
                        // 每轮检查 dashboard agent_worker 健康（端口 8011）
                        // 健康检查与登录 5s 超时；agent/start 因 dashboard 侧串行锁
                        // （同锁启停耗时 33~43s）单独 60s 超时
                        let agent_ok = reqwest::Client::new()
                            .get("http://127.0.0.1:8011/health")
                            .timeout(Duration::from_secs(5))
                            .send()
                            .await
                            .map(|r| r.status().is_success())
                            .unwrap_or(false);
                        if !agent_ok {
                            // P0-3 修复：dashboard 凭据移出源码，改读环境变量。
                            // DASHBOARD_USER 默认 admin；DASHBOARD_PASSWORD 未设置则跳过重启（不泄露/不崩溃）。
                            let dash_user = std::env::var("DASHBOARD_USER")
                                .unwrap_or_else(|_| "admin".to_string());
                            let dash_pass = std::env::var("DASHBOARD_PASSWORD").unwrap_or_default();
                            if dash_pass.is_empty() {
                                tracing::warn!(
                                    "未设置 DASHBOARD_PASSWORD，跳过 dashboard agent worker 重启"
                                );
                            } else {
                                tracing::warn!("Agent worker 无响应，通过 dashboard API 重启");
                                let client = reqwest::Client::new();
                                if let Ok(login) = client
                                    .post("http://127.0.0.1:8000/api/login")
                                    .form(&[
                                        ("username", dash_user.as_str()),
                                        ("password", dash_pass.as_str()),
                                    ])
                                    .timeout(Duration::from_secs(5))
                                    .send()
                                    .await
                                {
                                    let cookie = login
                                        .headers()
                                        .get("set-cookie")
                                        .and_then(|v| v.to_str().ok())
                                        .unwrap_or("")
                                        .to_string();
                                    if !cookie.is_empty() {
                                        match client
                                            .post("http://127.0.0.1:8000/api/snmis/agent/start")
                                            .header("Cookie", &cookie)
                                            .timeout(Duration::from_secs(60))
                                            .send()
                                            .await
                                        {
                                            Ok(resp) if resp.status().is_success() => {
                                                tracing::info!(
                                                    "dashboard agent worker 重启请求已被接受: status={}",
                                                    resp.status()
                                                );
                                            }
                                            Ok(resp) => {
                                                tracing::warn!(
                                                    "dashboard agent worker 重启请求未成功: status={}",
                                                    resp.status()
                                                );
                                            }
                                            Err(e) if e.is_timeout() => {
                                                tracing::warn!(
                                                    "dashboard agent worker 重启请求超时(60s): {}",
                                                    e
                                                );
                                            }
                                            Err(e) => {
                                                tracing::warn!(
                                                    "dashboard agent worker 重启请求失败: {}",
                                                    e
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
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
            if let Err(e) = axum::serve(listener, maker)
                .with_graceful_shutdown(shutdown)
                .await
            {
                tracing::error!("HTTP 服务异常终止: {}", e);
            }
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
