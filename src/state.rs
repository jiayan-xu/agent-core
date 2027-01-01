//! 运行时状态层（从 src/main.rs 拆出，P2 重构）。
//!
//! 承载：`AppState`（全局共享状态）、`BackgroundEvent`（多端唤醒事件队列）、
//! `Consciousness`（白龙马 A2 TICK 意识主循环）、dream health 写/回填。
//! 所有字段 `pub(crate)`：供 handlers / main 跨模块访问（纯搬移，零行为变更）。

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_core::agent::{AgentCore, MeetingEvent};
use agent_core::audit::AuditLogger;
use agent_core::metrics::MetricsRegistry;
use agent_core::resources::SharedResourceSnapshot;
use chrono::Local;
use tokio::sync::broadcast;
use tokio::sync::Mutex;

use crate::config::Config;

/// ns 授权缓存条目。
///
/// 绑定「写入该条目时调用方呈现的 key 指纹」——缓存命中仍须指纹一致，
/// 否则 `authenticate` 在缓存命中时跳过 Memoria badge 校验，任何请求
/// 冒充该 agent_id + 任意 key 即可通过全部受保护端点。
/// （P0 绕过，2026-11-23 生产因果实锤：真实 badge 一发 → 紧接垃圾 key 200；
/// 冷缓存垃圾 key 正确 401。）
#[derive(Clone)]
pub(crate) struct NsCacheEntry {
    /// 写入时呈现 key 的指纹（仅进程内比较；缓存随进程重启清空，不跨进程）
    pub(crate) key_fp: u64,
    /// Memoria 原始授予 ns（写闸用，P1-1b）
    pub(crate) raw_ns: Vec<String>,
    /// enrich 后 ns（技能/读可见性用，不得作写授权）
    pub(crate) enriched_ns: Vec<String>,
    pub(crate) ts: std::time::Instant,
}

/// `/api/register` 的固定窗口限流（P2-2，2026-12-14）。
///
/// 回环注册入口（非回环对端自 2026-12-24 起在 `lan_guard` 处被拒）无鉴权，每请求都触发 Memoria `agent_list` 全表扫，故按对端 IP
/// 计数：60 秒窗口内最多 10 次，另有全局 60 秒 120 次兜底。取不到对端地址时
/// （未配 ConnectInfo 或单测直调 handler）统一落进 `None` 桶，同样计数，绝不放行。
/// 固定窗口：跨窗口即清零重计。条目按最近活动清理，超过 10 分钟无活动的 IP
/// 从表中移除，保证表有界。
/// `now` 由调用方传入以便单测注入时钟；生产传 `Instant::now()`。
pub(crate) struct RegisterLimiter {
    /// 每个对端 IP 一个窗口；None = 未知来源（固定桶）。
    per_ip: HashMap<Option<std::net::IpAddr>, FixedWindow>,
    /// 全局兜底窗口。
    global: FixedWindow,
}

/// 单个固定窗口：起始时刻 + 窗口内累计请求数 + 本窗口是否已记过拒绝。
/// `start` 为 None 表示尚未使用；`denial_flagged` 每个窗口重置一次。
#[derive(Default)]
struct FixedWindow {
    start: Option<std::time::Instant>,
    count: u64,
    /// 本窗口内是否已经标记过「首次被拒」。P2-B：被拒审计按来源每窗口
    /// 只写一次，靠这个位判断；窗口过期时随 count 一起清零。
    denial_flagged: bool,
}

impl FixedWindow {
    /// 计入一次请求，返回窗口内累计次数；窗口已过期则先清零。
    fn bump(&mut self, now: std::time::Instant) -> u64 {
        let expired = self
            .start
            .map(|s| now.saturating_duration_since(s) >= REGISTER_WINDOW)
            .unwrap_or(true);
        if expired {
            self.start = Some(now);
            self.count = 0;
            self.denial_flagged = false;
        }
        self.count += 1;
        self.count
    }

    /// 取走本窗口的「首次被拒」标记：窗口内第一次返回 true，之后一律 false。
    /// 只有窗口过期（`bump` 清位）才会重新置位。
    fn take_denial_flag(&mut self) -> bool {
        if self.denial_flagged {
            false
        } else {
            self.denial_flagged = true;
            true
        }
    }

    /// 距最近活动是否已超过清理阈值（从未使用视为可清理）。
    fn stale(&self, now: std::time::Instant) -> bool {
        self.start
            .map(|s| now.saturating_duration_since(s) >= REGISTER_STALE)
            .unwrap_or(true)
    }
}

/// 注册限流：单个固定窗口长度。
const REGISTER_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
/// 注册限流：单 IP 每窗口上限。
const REGISTER_PER_IP_LIMIT: u64 = 10;
/// 注册限流：全局每窗口上限（兜底）。
const REGISTER_GLOBAL_LIMIT: u64 = 120;
/// 注册限流：无活动条目清理阈值（10 分钟）。
const REGISTER_STALE: std::time::Duration = std::time::Duration::from_secs(600);

impl RegisterLimiter {
    pub(crate) fn new() -> Self {
        Self {
            per_ip: HashMap::new(),
            global: FixedWindow::default(),
        }
    }

    /// 记一次注册请求并判定是否放行。`ip` 为 None 表示未知来源，
    /// 落进同一个固定桶（绝不因取不到地址而放行）。
    /// 每次调用顺手清掉超过 10 分钟没活动的条目，表保持有界。
    ///
    /// 返回 `(allowed, first_denial)`：第二项只在「本次被拒且是该来源本窗口
    /// 第一次被拒」时为 true，调用方据此把被拒审计压到每窗口一条（P2-B）。
    pub(crate) fn allow(
        &mut self,
        now: std::time::Instant,
        ip: Option<std::net::IpAddr>,
    ) -> (bool, bool) {
        // 清理：只保留最近 10 分钟内活动过的 IP 桶。
        self.per_ip.retain(|_, w| !w.stale(now));
        let ip_count = self.per_ip.entry(ip).or_default().bump(now);
        // P1-1：全局窗口只统计**通过 per-IP 闸**的请求。被拒流量若也计入
        // 全局，单台主机 2 次/秒刷 121 次就能把唯一入职通道全时段打死
        // （含另一台机器的首次入职与 127.0.0.1）。修后单 IP 每窗口最多向
        // 全局贡献 10 次，打满 120 至少需要 12 个不同来源。
        if ip_count > REGISTER_PER_IP_LIMIT {
            // P2-B：per-IP 闸拒了，仍按该来源的窗口记一次「首次被拒」。
            let first_denial = self
                .per_ip
                .get_mut(&ip)
                .map(|w| w.take_denial_flag())
                .unwrap_or(false);
            return (false, first_denial);
        }
        let global_count = self.global.bump(now);
        if global_count > REGISTER_GLOBAL_LIMIT {
            // 全局闸的拒绝同样只在该来源本窗口首次被拒时要求审计，
            // 单 IP 每窗口最多贡献一条被拒审计。
            let first_denial = self
                .per_ip
                .get_mut(&ip)
                .map(|w| w.take_denial_flag())
                .unwrap_or(false);
            return (false, first_denial);
        }
        (true, false)
    }

    /// 当前表内条目数（单测：验证清理使表有界）。
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.per_ip.len()
    }
}

pub(crate) struct AppState {
    pub(crate) config: Mutex<Config>,
    /// 用 Arc 包装：chat/consolidate 等 handler 克隆 Arc 后立即释放全局锁，
    /// 使 LLM 往返在锁外并发执行（解除单点串行瓶颈）。
    pub(crate) agent: Mutex<Option<Arc<AgentCore>>>,
    /// 共享审计日志记录器（与 `AgentCore.audit_logger` 同一 Arc）。
    /// 用于不持有 / 尚未构建 AgentCore 的路径（如 identity 安全审计）；
    /// 耐久库 `audit_events.db` 只在 `build_agent` 挂载一次。
    pub(crate) audit_logger: Arc<AuditLogger>,
    #[allow(dead_code)]
    pub(crate) config_path: String,
    /// 身份认证缓存 (agent_id → (badge_token, expires_at))
    /// P2-10 修复：添加 TTL 过期
    pub(crate) auth_cache: tokio::sync::Mutex<HashMap<String, (String, std::time::Instant)>>,
    /// 部门注册表缓存（memoria agent_list 快照：成员归属 + 经理管辖），TTL 300s 懒刷新。
    /// 部门经理判定权威在 memoria 注册表（read_write + dept ns），此处仅同步缓存。
    pub(crate) dept_cache: tokio::sync::Mutex<Option<std::sync::Arc<crate::auth::DeptCache>>>,
    /// ns 授权缓存 agent_id → NsCacheEntry（key 指纹 + 原始授予 + enrich 后 + 时间）
    /// 条目按 agent_id 索引，但**消费时必须校验 key 指纹**（见 NsCacheEntry 注释）；
    /// 原始授予用于写闸（feedback 等，P1-1b），enrich 后用于技能/读可见性。
    /// 不在内存留存明文 key，仅存指纹（P1-1 口径）。
    /// 短 TTL（60s）以在「每次请求反查 memoria」的性能与「权限即时生效」间取平衡（R1）
    pub(crate) ns_cache: tokio::sync::Mutex<HashMap<String, NsCacheEntry>>,
    /// 协作收件箱「已读游标」：agent_id → 最近一次查看的 ISO 时间（用于未读计数）
    pub(crate) collab_seen: tokio::sync::Mutex<HashMap<String, String>>,
    /// Dream 巩固：上次成功跑完的本地日历日（YYYY-MM-DD），避免 02–05 点巡检重复巩固
    pub(crate) consolidate_last_ymd: tokio::sync::Mutex<String>,
    /// Dream 巩固：最近一次结果摘要（供 /health、/api/admin/consolidate）
    pub(crate) consolidate_last: tokio::sync::Mutex<serde_json::Value>,
    /// `/health` 上游 memoria 探测结果的短缓存：(取到结果的时刻, memoria 可达, embed 子对象)。
    pub(crate) health_cache: tokio::sync::Mutex<Option<(std::time::Instant, bool, serde_json::Value)>>,
    /// 白龙马 A2 TICK 心跳句柄（用户消息到达时 interrupt 抢占在途 tick）
    pub(crate) consciousness: tokio::sync::Mutex<Option<Arc<Consciousness>>>,
    /// 白龙马 Phase B A4: consolidation round-robin 游标（内存态，v1 不持久化，对齐白龙马游标）
    pub(crate) consolidate_cursor: tokio::sync::Mutex<usize>,
    /// 白龙马 Phase B: 多端唤醒 —— 后台活动事件队列（供 PFAiX 轮询拉取"唤醒"）
    pub(crate) background_events: tokio::sync::Mutex<VecDeque<BackgroundEvent>>,
    /// 白龙马 Phase C: 条件式本地资源门控 —— 启动扫描的只读资源快照句柄（与 AgentCore 共享）
    pub(crate) local_resources: SharedResourceSnapshot,
    /// 白龙马 Phase B: 事件自增 id
    pub(crate) next_event_id: AtomicU64,
    /// Phase 7：进化回路并发守卫（true=正在跑 /api/evolve，防止多请求并发覆盖隔离仓库）
    pub(crate) evolve_running: AtomicBool,
    /// 战略罗盘「可观测」：运行指标注册表（与 AgentCore 共享同一 Arc，供 /api/metrics 暴露）
    pub(crate) metrics: Arc<MetricsRegistry>,
    /// Step3：会议实时事件广播中枢（所有 SSE 订阅者从此订阅，按 meeting_id 过滤）
    // 每会议独立 broadcast 通道：避免单通道下单个繁忙会议的事件洪流唤醒所有会议的所有订阅者
    // （全局单通道会让无关订阅者被反复唤醒、落后 256 缓冲触发 Lagged、进而整会克隆 + 序列化，
    // 造成跨会议吞吐/延迟耦合与 agent 锁竞争）。通道仅在订阅时按需创建、SSE 任务结束时回收。
    pub(crate) meeting_tx: tokio::sync::Mutex<HashMap<String, broadcast::Sender<MeetingEvent>>>,
    /// Step3：会议在线表 meeting_id → (agent_id → 最近心跳 Instant)
    pub(crate) meeting_presence:
        tokio::sync::Mutex<HashMap<String, HashMap<String, std::time::Instant>>>,
    /// P2 服务编排（2026-10-22）：接管本机常驻服务的启停与保活，托盘退化为纯面板。
    /// 配置空表时 `is_empty()` 为真，保活循环不启动 → 零行为变化。
    pub(crate) services: agent_core::service_manager::ServiceManager,
    /// Personal Assistant Platform（2026-10-23 Phase 0）：
    /// BYO 本地智能体的 binding/token/A2A/事件持久化存储。
    pub(crate) assistant_platform: crate::assistant_platform::AssistantPlatformStore,
    /// P4（2026-10-24）：Resource Gateway 工具调用限流——binding → (日期, 次数)。
    /// 进程内存计数（重启清零；超额事件另有持久审计可追责）。
    pub(crate) assistant_tool_quota:
        tokio::sync::Mutex<std::collections::HashMap<String, (String, usize)>>,
    /// /api/register 固定窗口限流（每 IP 10 次/60s + 全局 120 次/60s；未知来源共桶）。
    /// P2-2：未鉴权的回环注册入口（非回环对端自 2026-12-24 起在 `lan_guard` 处被拒）每请求触发 Memoria agent_list 全表扫。
    pub(crate) register_limiter: tokio::sync::Mutex<RegisterLimiter>,
    /// 凭据轮换端点的并发互斥（P2-7）。
    ///
    /// 两次并发轮换同一身份时，后到者的 agent_revoke 会删掉先到者刚重建的行，
    /// 让先返回给操作者的徽章变成死凭据。用一把全局锁而不是按身份加锁：
    /// 这是低频管理操作，全局锁足够，且不需要维护「哪些身份在轮换」的集合并
    /// 保证每条返回路径都清理。守卫在 handler 作用域结束时自动释放。
    pub(crate) rotate_lock: Mutex<()>,
    /// PFAiX 计划提醒：规则/配置/实例库/注册表缓存（与 agent.toml 同目录）。
    pub(crate) plan: Arc<crate::plan::runtime::PlanRuntime>,
}

/// 白龙马 Phase B：多端唤醒 —— 后台活动事件（心跳自主产生的活动，供 PFAiX 拉取"唤醒"）
/// 采用拉模型：agent-core 单方面维护队列 + 暴露 /api/agent/events，不依赖 PFAiX 改代码。
#[derive(Clone, serde::Serialize)]
pub(crate) struct BackgroundEvent {
    pub(crate) id: u64,
    pub(crate) ts: String,
    pub(crate) kind: String, // "consolidate" | "prefetch"
    pub(crate) summary: String,
}
impl BackgroundEvent {
    pub(crate) fn new(kind: &str, summary: String) -> Self {
        Self {
            id: 0, // 由 emit_event 分配自增 id
            ts: Local::now().to_rfc3339(),
            kind: kind.to_string(),
            summary,
        }
    }
}

/// 白龙马 A2: TICK 意识主循环（心跳 / 抢占 / watchdog）
/// 持有 AppState 以便空闲 tick 访问 Agent；interrupt 由用户消息 handler 触发抢占。
pub(crate) struct Consciousness {
    state: Arc<AppState>,
    interrupt: Arc<tokio::sync::Notify>,
    /// 白龙马 A2 深化：最近一次用户活动 unix 秒（interrupt 时刷新），驱动自适应 TICK 节奏。
    /// 用 AtomicU64 避免 Arc<Self> 内部可变性的锁开销（interrupt 与 run 并发访问）。
    last_activity_secs: AtomicU64,
}

/// 读 env 并解析为给定类型，失败/缺失回退 default（仅用于整数类配置）。
pub(crate) fn env_parse<T: std::str::FromStr>(key: &str, default: T) -> T {
    std::env::var(key)
        .ok()
        .and_then(|s| s.parse::<T>().ok())
        .unwrap_or(default)
}

pub(crate) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 写 `/health.dream` 摘要。`touch_ymd=true` 时同步夜间去重游标（manual/nightly）；
/// tick/hydrate 必须 `false`，以免挡住当日低峰 meta_evolution。
pub(crate) async fn record_dream_health(
    state: &AppState,
    trigger: &str,
    results: Vec<serde_json::Value>,
    touch_ymd: bool,
) {
    let now_local = Local::now();
    let ymd = now_local.format("%Y-%m-%d").to_string();
    let summary = serde_json::json!({
        "status": "ok",
        "trigger": trigger,
        "ymd": ymd,
        "at": now_local.to_rfc3339(),
        "results": results,
    });
    if touch_ymd {
        *state.consolidate_last_ymd.lock().await = ymd;
    }
    *state.consolidate_last.lock().await = summary;
}

/// 启动时从 Memoria dream_state 回填 health（仅当仍为 never）。
pub(crate) async fn hydrate_dream_health_from_memoria(state: &AppState) {
    let still_never = {
        let g = state.consolidate_last.lock().await;
        g.get("status").and_then(|s| s.as_str()) == Some("never")
    };
    if !still_never {
        return;
    }
    let guard = state.agent.lock().await;
    let Some(agent) = guard.as_ref() else { return };
    let default_ns = format!("agent/{}", agent.config.identity.agent_id);
    let ns_list: Vec<String> = std::env::var("CONSOLIDATE_NAMESPACES")
        .unwrap_or_else(|_| default_ns.clone())
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let mut results = Vec::new();
    for ns in &ns_list {
        match agent.peek_dream_consolidate(ns).await {
            Some(v) => {
                results.push(serde_json::json!({
                    "ns": ns,
                    "last_run": v.get("last_run").cloned().unwrap_or(serde_json::Value::Null),
                    "cursor_ts": v.get("cursor_ts").cloned().unwrap_or(serde_json::Value::Null),
                    "runs": v.get("runs").cloned().unwrap_or(serde_json::Value::Null),
                }));
            }
            None => {
                results.push(serde_json::json!({"ns": ns, "error": "dream_state_get failed"}));
            }
        }
    }
    drop(guard);
    if results.iter().any(|r| r.get("last_run").is_some()) {
        tracing::info!(target: "consciousness", "hydrate /health.dream from memoria dream_state");
        record_dream_health(state, "hydrate", results, false).await;
    }
}

impl Consciousness {
    pub(crate) fn new(state: Arc<AppState>) -> Arc<Self> {
        Arc::new(Self {
            state,
            interrupt: Arc::new(tokio::sync::Notify::new()),
            last_activity_secs: AtomicU64::new(now_unix_secs()),
        })
    }

    /// 用户消息到达 → 打断在途 tick（等价白龙马 AbortController.abort），并刷新活动时间戳。
    pub(crate) fn interrupt(&self) {
        self.last_activity_secs.store(now_unix_secs(), Ordering::SeqCst);
        self.interrupt.notify_one();
    }

    pub(crate) async fn run(self: Arc<Self>) {
        // 白龙马 A2 深化：自适应节奏（env 可配，默认向后兼容）
        // - AGENT_TICK_IDLE_SEC：无近期活动时空闲节奏（默认 1200s=20min）
        // - AGENT_TICK_ACTIVE_WINDOW_SEC：用户活动窗口（默认 600s）；窗口内下一跳缩到 min(idle, 120s)
        // - AGENT_TICK_BOOTSTRAP_SEC：启动后首跳（默认 15s），让 dream health 尽快离开 never
        // - 活跃期下限 120s：避免对话密集时 tick 过频挤占响应
        let idle_sec: u64 = env_parse("AGENT_TICK_IDLE_SEC", 1200);
        let active_window_sec: u64 = env_parse("AGENT_TICK_ACTIVE_WINDOW_SEC", 600);
        let bootstrap_sec: u64 = env_parse("AGENT_TICK_BOOTSTRAP_SEC", 15);
        let fast_sec: u64 = 120;
        let mut bootstrapped = false;
        tracing::info!(
            target: "consciousness",
            idle_sec, active_window_sec, fast_sec, bootstrap_sec,
            "consciousness: TICK 循环启动（自适应节奏 / 抢占 / 600s watchdog）"
        );
        loop {
            // 计算下一跳：首跳 bootstrap；其后最近有用户活动 → 加速；否则按 idle 节奏
            let next_sec = if !bootstrapped {
                bootstrapped = true;
                bootstrap_sec.max(1)
            } else {
                let since = now_unix_secs()
                    .saturating_sub(self.last_activity_secs.load(Ordering::SeqCst));
                if since < active_window_sec {
                    idle_sec.min(fast_sec)
                } else {
                    idle_sec
                }
            };
            let sleep = tokio::time::sleep(Duration::from_secs(next_sec));
            tokio::select! {
                _ = self.interrupt.notified() => {
                    tracing::info!("consciousness: 收到抢占信号（用户消息在途），跳过本轮空闲 tick");
                    continue;
                }
                _ = sleep => {}
            }
            let st = self.state.clone();
            let intr = self.interrupt.clone();
            let wd = tokio::time::timeout(Duration::from_secs(600), async move {
                tokio::select! {
                    _ = intr.notified() => {
                        tracing::info!("consciousness: tick 工作进行中被抢占，终止");
                    }
                    _ = Consciousness::tick_once(&st) => {}
                }
            })
            .await;
            if wd.is_err() {
                tracing::warn!(target: "consciousness_watchdog", "consciousness: 空闲 tick 超时(>600s)被 watchdog 回收");
            }
        }
    }

    async fn tick_once(state: &AppState) {
        // 2027-01-01：锁内只克隆 Arc 立即放锁，慢 await 在锁外以免阻塞 /api/admin/audit。
        let agent = { state.agent.lock().await.clone() };
        let Some(agent) = agent else { return; };

        // 1) 静默心跳（更新内部状态，不回复用户）—— A2 原始语义
        agent.run_idle_tick().await;

        // 2) A4 深化: round-robin consolidation（每 tick 可推进 K 个 namespace）
        let events = Self::consolidate_round_robin(state, &agent).await;
        for ev in events {
            Self::emit_event(state, ev).await;
        }

        // 3) 主动预取（深化：默认在线探针；exec 需显式开）
        if let Some(ev) = Self::guarded_prefetch(&agent).await {
            Self::emit_event(state, ev).await;
        }

        // Phase 2: 分身真实 tick（复用空闲 tick 循环，每个已注册分身跑一次真实 LLM tick）
        for (pid, line) in agent.persona_tick_all().await {
            tracing::info!(target: "consciousness", "persona tick [{}]: {}", pid, line);
        }
    }

    /// A4 深化: 空闲 tick 推进 K 个 namespace 的 consolidation（round-robin 游标）
    /// 对齐白龙马 consolidation-loop.js：每轮按 `AGENT_CONSOLIDATE_PER_TICK`（默认 1，封顶 ns 数）推进，游标内存态不持久化。
    async fn consolidate_round_robin(
        state: &AppState,
        agent: &AgentCore,
    ) -> Vec<BackgroundEvent> {
        let default_ns = format!("agent/{}", agent.config.identity.agent_id);
        let ns_list: Vec<String> = std::env::var("CONSOLIDATE_NAMESPACES")
            .unwrap_or_else(|_| default_ns.clone())
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if ns_list.is_empty() {
            return Vec::new();
        }
        let per_tick: usize = env_parse("AGENT_CONSOLIDATE_PER_TICK", 1).clamp(1, ns_list.len());
        let mut out = Vec::with_capacity(per_tick);
        let mut results_json: Vec<serde_json::Value> = Vec::with_capacity(per_tick);
        for _ in 0..per_tick {
            let idx = {
                let mut c = state.consolidate_cursor.lock().await;
                let i = *c % ns_list.len();
                *c = *c + 1;
                i
            };
            let ns = &ns_list[idx];
            tracing::info!(target: "consciousness", ns = %ns, cursor = idx, "A4: 空闲 tick 推进 consolidation round-robin");
            // 内层预算超时（外层 TICK 已有 600s watchdog），避免单次 consolidate 卡住整轮
            // 420s 覆盖典型批次：主提炼 chat_batch 单次尝试（确定性 ≤300s，ocr PR#70
            // 第二轮：无重试无 failover）+ memoria 拉取/写入往返。evolve 循环
            // 默认跳过（CONSOLIDATE_SKIP_EVOLVE），开启且批次巨大时会被本层
            // 截断——类型化 LlmError 优先于外层超时的不变量由 chat_batch 的
            // 单次尝试语义保证（≤300s < 420s）
            let res = tokio::time::timeout(Duration::from_secs(420), agent.consolidate(ns)).await;
            match res {
                Ok(outcome) => {
                    // P1-d：BackgroundEvent.summary 改为**结构化 JSON**（patterns_added 等字段
                    // 可被事件消费方直接读取，LLM 人读文本沉入 detail）——不再用一句转述文本
                    // 当事件载荷。
                    let line = outcome.summary_line();
                    tracing::info!(target: "consciousness", "{}", line);
                    results_json.push(serde_json::json!({
                        "ns": outcome.ns, "result": outcome.detail,
                        "status": outcome.status,
                        "patterns_added": outcome.patterns_added,
                        "observations": outcome.observations,
                        "observations_visible": outcome.observations_visible,
                    }));
                    let structured = serde_json::json!({
                        "kind": "consolidate", "ns": outcome.ns,
                        "status": outcome.status,
                        "patterns_added": outcome.patterns_added,
                        "observations": outcome.observations,
                        "observations_visible": outcome.observations_visible,
                        "fetched": outcome.fetched,
                        "cursor": outcome.cursor,
                        "detail": outcome.detail,
                    });
                    out.push(BackgroundEvent::new("consolidate", structured.to_string()));
                }
                Err(_) => {
                    tracing::warn!(target: "consciousness_watchdog", ns = %ns, "A4: consolidate 超时(>300s)跳过");
                    results_json.push(serde_json::json!({"ns": ns, "result": "timeout"}));
                }
            }
        }
        // 回写 /health.dream（不碰 consolidate_last_ymd，避免挡掉夜间 meta_evolution）
        if !results_json.is_empty() {
            record_dream_health(state, "tick", results_json, false).await;
        }
        out
    }

    /// 主动预取实验（深化：默认在线探针）
    /// 对齐白龙马死代码 cron 预热的反面：识别「只读 + 无必填参数」的候选工具并发事件，不预执行业务数据。
    /// 默认开启（AGENT_PRETEST=0/false 才关）；AGENT_PRETEST_EXEC=1 才实际 dummy 调用（默认关）。
    async fn guarded_prefetch(agent: &AgentCore) -> Option<BackgroundEvent> {
        // 深化：默认开启探针；仅 AGENT_PRETEST=0/false 才彻底关闭
        let enabled = std::env::var("AGENT_PRETEST")
            .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
            .unwrap_or(true);
        if !enabled {
            return None;
        }
        let allowed_ns: Vec<String> = vec![format!("agent/{}", agent.config.identity.agent_id)];
        let tools = agent.fetch_tools_filtered(&allowed_ns).await;
        // 收集至多 5 个「只读 + 无必填参数」的工具做 liveness probe 候选
        let mut candidates: Vec<String> = tools
            .iter()
            .filter(|t| {
                let name = t.function.name.as_str();
                if !agent_core::boundary::is_read_only_tool(name) {
                    return false;
                }
                let required = t.function.parameters.get("required").and_then(|r| r.as_array());
                match required {
                    None => true,
                    Some(arr) => arr.is_empty(),
                }
            })
            .map(|t| t.function.name.clone())
            .take(5)
            .collect();
        if candidates.is_empty() {
            tracing::info!(target: "consciousness", "guarded_prefetch: 无合适只读候选工具");
            return None;
        }
        let exec = std::env::var("AGENT_PRETEST_EXEC")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if !exec {
            let summary = format!(
                "prefetch[probe]: 候选只读工具={}（未实际调用，AGENT_PRETEST_EXEC 未开）",
                candidates.join(", ")
            );
            tracing::info!(target: "consciousness", "{}", summary);
            return Some(BackgroundEvent::new("prefetch", summary));
        }
        // 实际 dummy 调用（仅无副作用的空参 READ 工具），带 60s 预算（取首个候选）
        let tool_name = candidates.remove(0);
        let trace_id = format!("prefetch-{}", Local::now().timestamp());
        let call = tokio::time::timeout(
            Duration::from_secs(60),
            agent.call_tool_routed(
                &tool_name,
                "default",
                &serde_json::json!({}),
                &allowed_ns,
                &trace_id,
                None,
            ),
        )
        .await;
        let summary = match call {
            Ok(Ok(out)) => format!("prefetch[exec]: {}=ok ({}B)", tool_name, out.len()),
            Ok(Err(e)) => format!("prefetch[exec]: {}=err: {}", tool_name, e),
            Err(_) => format!("prefetch[exec]: {}=timeout(>60s)", tool_name),
        };
        tracing::info!(target: "consciousness", "{}", summary);
        Some(BackgroundEvent::new("prefetch", summary))
    }

    /// 多端唤醒：把后台活动事件入队（供 PFAiX 轮询 /api/agent/events 拉取"唤醒"）
    async fn emit_event(state: &AppState, mut ev: BackgroundEvent) {
        let id = state.next_event_id.fetch_add(1, Ordering::SeqCst);
        ev.id = id;
        let mut q = state.background_events.lock().await;
        q.push_back(ev);
        while q.len() > 200 {
            q.pop_front();
        }
    }
}

#[cfg(test)]
mod register_limiter_tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::RegisterLimiter;

    fn ip(a: u8, b: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, a, b))
    }

    /// 窗口内第 11 次被限，窗口过期后恢复（注入时钟，不等真实 60 秒）。
    #[test]
    fn window_resets_after_expiry() {
        let mut lim = RegisterLimiter::new();
        let t0 = std::time::Instant::now();
        let src = Some(ip(1, 1));
        for i in 0..10 {
            assert!(lim.allow(t0, src).0, "窗口内第 {} 次应放行", i + 1);
        }
        assert!(!lim.allow(t0, src).0, "同窗口第 11 次应被限");
        let t1 = t0 + std::time::Duration::from_secs(61);
        assert!(lim.allow(t1, src).0, "窗口过期后应恢复放行");
    }

    /// P2-B：同一来源同一窗口内，只有第一次被拒带首次标记；
    /// 窗口过期后再次被拒必须重新标记（否则审计退化成每进程一次）。
    #[test]
    fn first_denial_flag_is_per_source_per_window() {
        let mut lim = RegisterLimiter::new();
        let t0 = std::time::Instant::now();
        let src = Some(ip(1, 7));
        let other = Some(ip(2, 8));
        for _ in 0..10 {
            assert!(lim.allow(t0, src).0, "窗口内前 10 次应放行");
            assert!(lim.allow(t0, other).0, "另一来源窗口内前 10 次应放行");
        }
        let (allowed, first) = lim.allow(t0, src);
        assert!(!allowed, "同窗口第 11 次应被拒");
        assert!(first, "本窗口首次被拒必须置首次标记");
        let (allowed, first) = lim.allow(t0, src);
        assert!(!allowed, "同窗口第 12 次应被拒");
        assert!(!first, "同窗口第二次被拒不得再置首次标记");
        // 另一来源有自己的首次标记，不被 src 的标记影响。
        let (allowed, first) = lim.allow(t0, other);
        assert!(!allowed, "另一来源第 11 次应被拒");
        assert!(first, "首次标记按来源独立，不能共用同一窗口位");
        // 窗口过期：重新获得 10 次额度，随后再次被拒应重新置位。
        let t1 = t0 + std::time::Duration::from_secs(61);
        for _ in 0..10 {
            assert!(lim.allow(t1, src).0, "新窗口前 10 次应放行");
        }
        let (allowed, first) = lim.allow(t1, src);
        assert!(!allowed, "新窗口第 11 次应被拒");
        assert!(first, "窗口过期后再次被拒必须重新置首次标记");
    }

    /// 超过 10 分钟没活动的条目在下次调用时被清掉，表保持有界。
    #[test]
    fn stale_entries_are_evicted() {
        let mut lim = RegisterLimiter::new();
        let t0 = std::time::Instant::now();
        assert!(lim.allow(t0, Some(ip(1, 1))).0);
        assert!(lim.allow(t0, Some(ip(1, 2))).0);
        let t1 = t0 + std::time::Duration::from_secs(11 * 60);
        assert!(lim.allow(t1, Some(ip(1, 3))).0);
        assert_eq!(lim.len(), 1, "超过 10 分钟无活动的条目应被清理");
    }

    /// 全局 120 次/60s 兜底：换 IP 绕不过全局窗口。
    #[test]
    fn global_limit_caps_across_many_ips() {
        let mut lim = RegisterLimiter::new();
        let t0 = std::time::Instant::now();
        for i in 0..120u16 {
            assert!(
                lim.allow(t0, Some(ip(0, i as u8))).0,
                "全局第 {} 次应放行",
                i + 1
            );
        }
        let (allowed, first) = lim.allow(t0, Some(ip(9, 9)));
        assert!(!allowed, "全局第 121 次应被限");
        assert!(first, "全局闸拒绝同样按该来源本窗口首次置标记");
    }

    /// P1-1：单 IP 洪水不得打满全局窗口。被 per-IP 拒绝的请求不进全局计数，
    /// 否则同一来源刷 121 次就能让另一台机器的首次入职（含 127.0.0.1）429。
    #[test]
    fn single_ip_flood_does_not_exhaust_global_for_others() {
        let mut lim = RegisterLimiter::new();
        let t0 = std::time::Instant::now();
        let flood = Some(ip(1, 10));
        for _ in 0..120 {
            // 前 10 次放行，其余全被 per-IP 拒；洪水源不得计入全局配额。
            lim.allow(t0, flood);
        }
        assert!(
            lim.allow(t0, Some(ip(2, 20))).0,
            "单 IP 洪水后，另一 IP 的首次注册不得被全局窗口拒绝"
        );
        assert!(
            lim.allow(t0, Some(ip(127, 0))).0,
            "单 IP 洪水后，本机回环的首次注册不得被全局窗口拒绝"
        );
    }
}
