//! 对端地址守卫（2026-12-24）。
//!
//! 生产监听地址按配置可能是通配地址，主路由在本机所有网卡地址上可达。
//! 本模块按对端地址与请求路径做统一门禁：回环对端放行全部；取不到对端地址
//! 按非回环处理；非回环对端只放行只读放行清单，`/api/register` 返回明确的
//! 升级指引，其余一律 403。被拒请求的告警按对端每分钟限频（注册拒绝同口径），
//! 对端表满时新对端并入溢出桶（同样每窗口一行），路径进日志前截断到 200 个字符。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

#[derive(Debug, PartialEq, Eq)]
enum LanDecision {
    Pass,
    RejectRegister,
    Forbidden,
}

/// 只读放行清单：非回环对端用 `GET`/`HEAD` 可访问的路径。
fn is_read_only_exempt(path: &str) -> bool {
    path == "/health"
        || path == "/api/registry"
        || path.starts_with("/updates/pfaix/")
        || path.starts_with("/v1/updates/pfaix/")
        || path.starts_with("/pages/")
}

/// 被拒请求的告警限频窗口与对端表上限。表满且清不掉过期项时，新对端并入溢出桶
/// （同样每窗口一行），真实对端最多占 `LOG_MAX_PEERS - 1` 行。
const LOG_WINDOW: Duration = Duration::from_secs(60);
const LOG_MAX_PEERS: usize = 1024;
/// 表满时新对端并入的溢出桶。IPv6 未指定地址不会是真实对端。
const OVERFLOW_PEER: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
/// 表满时清理过期项的最小间隔，避免每条请求都重扫整张表。
const SWEEP_EVERY: Duration = Duration::from_secs(1);
/// 进日志的路径最长字符数。
const LOG_PATH_CHARS: usize = 200;

#[derive(Default)]
struct LogState {
    peers: HashMap<IpAddr, (Instant, u32)>,
    swept: Option<Instant>,
}

fn log_state() -> &'static Mutex<LogState> {
    static STATE: OnceLock<Mutex<LogState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(LogState::default()))
}

/// 同一对端在一个窗口内只放行第一条日志，其余计数；窗口结束后的下一条带上
/// 上一窗口被抑制的条数。返回 None 表示这一条不记。
/// 对端表满且清不掉过期项时，新对端并入溢出桶，同样每窗口一行；桶要占一行，
/// 所以真实对端最多占 `LOG_MAX_PEERS - 1` 行。
fn admit_log(state: &Mutex<LogState>, peer: IpAddr, now: Instant) -> Option<u32> {
    let mut st = match state.lock() {
        Ok(st) => st,
        Err(poisoned) => poisoned.into_inner(),
    };
    let mut key = peer;
    if !st.peers.contains_key(&key) && st.peers.len() >= LOG_MAX_PEERS {
        if st.swept.is_none_or(|at| now.duration_since(at) >= SWEEP_EVERY) {
            st.peers.retain(|_, (at, _)| now.duration_since(*at) < LOG_WINDOW);
            st.swept = Some(now);
        }
        if st.peers.len() >= LOG_MAX_PEERS {
            key = OVERFLOW_PEER;
            if !st.peers.contains_key(&key) {
                // 给溢出桶腾一行：淘汰任意一个真实对端，它下次再来会重新占行或进桶。
                if let Some(victim) = st.peers.keys().next().cloned() {
                    st.peers.remove(&victim);
                }
            }
        }
    }
    if let Some(entry) = st.peers.get_mut(&key) {
        if now.duration_since(entry.0) < LOG_WINDOW {
            entry.1 = entry.1.saturating_add(1);
            return None;
        }
        let suppressed = std::mem::take(&mut entry.1);
        entry.0 = now;
        return Some(suppressed);
    }
    if st.peers.len() < LOG_MAX_PEERS {
        st.peers.insert(key, (now, 0));
    }
    Some(0)
}

/// 按字符截断，不会切坏多字节字符。
fn short_path(path: &str) -> String {
    path.chars().take(LOG_PATH_CHARS).collect()
}

/// 纯判定：回环对端放行全部；对端地址缺失按非回环处理；非回环只认只读放行清单，
/// `/api/register` 单独归类为明确拒绝，其余一律 `Forbidden`。
fn lan_decision(peer: Option<IpAddr>, method: &Method, path: &str) -> LanDecision {
    // 取不到对端地址按非回环处理：主监听若漏挂 ConnectInfo，所有请求都会被拒，
    // 健康检查立刻失败，问题当场暴露；放行则守卫会悄悄失效。
    let Some(ip) = peer else {
        return LanDecision::Forbidden;
    };
    // 回环规范化（含 IPv4 映射的 IPv6 回环）只留 is_loopback_peer 一份。
    if is_loopback_peer(Some(ip)) {
        return LanDecision::Pass;
    }
    if (method == Method::GET || method == Method::HEAD) && is_read_only_exempt(path) {
        return LanDecision::Pass;
    }
    if path == "/api/register" {
        return LanDecision::RejectRegister;
    }
    LanDecision::Forbidden
}

/// 回环对端判定。取不到对端地址一律不算回环（与 `lan_decision` 同口径）。
pub(crate) fn is_loopback_peer(peer: Option<IpAddr>) -> bool {
    peer.is_some_and(|ip| ip.to_canonical().is_loopback())
}

/// 同步部分：取对端地址、方法、路径，判定并按限频记日志。`None` 表示放行。
enum GuardOutcome {
    RejectRegister,
    Forbidden(Response),
}

fn guard_step(request: &Request) -> Option<GuardOutcome> {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    match lan_decision(peer, &method, &path) {
        LanDecision::Pass => None,
        LanDecision::RejectRegister => {
            // 限频记一行，便于发现还在尝试局域网注册的旧客户端。
            match peer {
                Some(p) => {
                    if let Some(suppressed) = admit_log(log_state(), p, Instant::now()) {
                        tracing::warn!(target: "auth", peer = %p, suppressed, "register rejected for non-loopback peer");
                    }
                }
                None => tracing::warn!(target: "auth", "register rejected: peer address unavailable"),
            }
            Some(GuardOutcome::RejectRegister)
        }
        LanDecision::Forbidden => {
            let shown = short_path(&path);
            match peer {
                Some(p) => {
                    if let Some(suppressed) = admit_log(log_state(), p, Instant::now()) {
                        tracing::warn!(target: "auth", path = %shown, peer = %p, suppressed, "loopback-only endpoint");
                    }
                }
                // 取不到对端地址无法按对端限频。这只应出现在监听漏挂 ConnectInfo 时，
                // 那时所有请求都被拒，逐条记录反而便于当场发现问题。
                None => tracing::warn!(target: "auth", path = %shown, "loopback-only endpoint: peer address unavailable"),
            }
            Some(GuardOutcome::Forbidden(
                (StatusCode::FORBIDDEN, "loopback-only endpoint").into_response(),
            ))
        }
    }
}

/// 无状态中间件：从 `ConnectInfo<SocketAddr>` 取对端地址后交给 `lan_decision`。
/// 生产监听统一挂了 `into_make_service_with_connect_info`，因此一定取得到；
/// 取不到按非回环处理并拒绝，漏挂时所有请求都会被拒，问题当场暴露。
pub(crate) async fn lan_guard(request: Request, next: Next) -> Response {
    match guard_step(&request) {
        None => next.run(request).await,
        Some(GuardOutcome::RejectRegister) => {
            crate::handlers::identity::handle_register_rejected().await
        }
        Some(GuardOutcome::Forbidden(resp)) => resp,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        admit_log, guard_step, is_loopback_peer, lan_decision, short_path, GuardOutcome,
        LanDecision, LogState, LOG_MAX_PEERS, LOG_PATH_CHARS, LOG_WINDOW,
    };
    use axum::body::Body;
    use axum::extract::{ConnectInfo, Request};
    use axum::http::{Method, StatusCode};
    use std::net::{IpAddr, Ipv6Addr, SocketAddr};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    const LAN_V4: &str = "192.0.2.10";
    const LAN_V6: &str = "2001:db8::1";

    fn parse_ip(s: &str) -> IpAddr {
        s.parse().expect("test ip literal")
    }

    fn decide(peer: Option<&str>, method: Method, path: &str) -> LanDecision {
        lan_decision(peer.map(parse_ip), &method, path)
    }

    #[test]
    fn loopback_peers_pass_management_endpoints() {
        for lp in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            for path in ["/api/save-config", "/api/services/tick", "/api/register"] {
                assert_eq!(
                    decide(Some(lp), Method::POST, path),
                    LanDecision::Pass,
                    "loopback peer {lp} must pass {path}"
                );
            }
        }
    }

    #[test]
    fn missing_peer_is_forbidden() {
        for path in [
            "/api/save-config",
            "/health",
            "/api/registry",
            "/pages/model.html",
            "/api/register",
        ] {
            for method in [Method::GET, Method::POST] {
                assert_eq!(
                    decide(None, method.clone(), path),
                    LanDecision::Forbidden,
                    "missing peer must be forbidden on {path} with {method}"
                );
            }
        }
    }

    #[test]
    fn lan_peer_reads_exempt_paths_with_get_and_head() {
        for path in [
            "/health",
            "/api/registry",
            "/updates/pfaix/latest.json",
            "/v1/updates/pfaix/latest.json",
            "/pages/model.html",
        ] {
            for method in [Method::GET, Method::HEAD] {
                assert_eq!(
                    decide(Some(LAN_V4), method.clone(), path),
                    LanDecision::Pass,
                    "lan peer must read {path} with {method}"
                );
                assert_eq!(
                    decide(Some(LAN_V6), method, path),
                    LanDecision::Pass,
                    "lan v6 peer must read {path}"
                );
            }
        }
    }

    #[test]
    fn lan_peer_forbidden_outside_exempt_list() {
        for path in [
            "/api/save-config",
            "/api/services/tick",
            "/api/services/x/restart",
            "/api/chat",
            "/api/register_user",
            "/api/login",
            "/api/config",
            "/api/admin/audit",
            "/",
            "/pages",
            "/api/registry/",
            "/v1/updates/",
            "/healthz",
            "/api/registry/x",
            "/updates/pfaix",
            "/pagesx/index.html",
            "/api/register/",
        ] {
            for method in [Method::GET, Method::POST, Method::HEAD] {
                assert_eq!(
                    decide(Some(LAN_V4), method.clone(), path),
                    LanDecision::Forbidden,
                    "lan peer must be forbidden on {path} with {method}"
                );
            }
        }
    }

    /// 实际上 `/updates/pfaix/` 正好等于放行前缀，按前缀规则它是 `Pass`
    /// 而不是 `Forbidden`；放行边界在「不以该前缀开头」的路径上。
    #[test]
    fn lan_peer_trailing_updates_prefix_matches_prefix_rule() {
        for method in [Method::GET, Method::HEAD] {
            assert_eq!(
                decide(Some(LAN_V4), method, "/updates/pfaix/"),
                LanDecision::Pass
            );
        }
        assert_eq!(
            decide(Some(LAN_V4), Method::POST, "/updates/pfaix/"),
            LanDecision::Forbidden
        );
    }

    #[test]
    fn lan_peer_post_to_updates_manifest_is_forbidden() {
        assert_eq!(
            decide(Some(LAN_V4), Method::POST, "/updates/pfaix/latest.json"),
            LanDecision::Forbidden
        );
        assert_eq!(
            decide(Some(LAN_V6), Method::POST, "/v1/updates/pfaix/latest.json"),
            LanDecision::Forbidden
        );
    }

    #[test]
    fn lan_peer_register_is_rejected_for_post_and_get() {
        for method in [Method::POST, Method::GET] {
            assert_eq!(
                decide(Some(LAN_V4), method.clone(), "/api/register"),
                LanDecision::RejectRegister
            );
            assert_eq!(
                decide(Some(LAN_V6), method, "/api/register"),
                LanDecision::RejectRegister
            );
        }
    }

    /// IPv4 映射的非回环地址按非回环处理，不能被误当成回环放行。
    #[test]
    fn ipv4_mapped_non_loopback_peer_is_not_treated_as_loopback() {
        assert_eq!(
            decide(Some("::ffff:192.0.2.10"), Method::POST, "/api/save-config"),
            LanDecision::Forbidden
        );
        // 放行清单路径上的非只读方法同样要拒（回环对端才会全部放行）。
        assert_eq!(
            decide(Some("::ffff:192.0.2.10"), Method::POST, "/api/registry"),
            LanDecision::Forbidden
        );
        assert_eq!(
            decide(Some("::ffff:192.0.2.10"), Method::GET, "/api/registry"),
            LanDecision::Pass
        );
    }

    #[test]
    fn admit_log_first_line_per_window_then_counts_suppressed() {
        let state = Mutex::new(LogState::default());
        let peer = parse_ip(LAN_V4);
        let t0 = Instant::now();
        assert_eq!(admit_log(&state, peer, t0), Some(0));
        assert_eq!(admit_log(&state, peer, t0 + Duration::from_secs(1)), None);
        assert_eq!(admit_log(&state, peer, t0 + Duration::from_secs(2)), None);
        // 窗口结束后的下一条放行，并带上上一窗口被抑制的两条。
        let t1 = t0 + LOG_WINDOW + Duration::from_secs(1);
        assert_eq!(admit_log(&state, peer, t1), Some(2));
        assert_eq!(admit_log(&state, peer, t1 + Duration::from_secs(1)), None);
        // 再往后又是新窗口，重新从这一窗口的抑制数算起。
        let t2 = t1 + LOG_WINDOW + Duration::from_secs(1);
        assert_eq!(admit_log(&state, peer, t2), Some(1));
    }

    #[test]
    fn admit_log_peers_are_independent() {
        let state = Mutex::new(LogState::default());
        let a = parse_ip(LAN_V4);
        let b = parse_ip(LAN_V6);
        let t0 = Instant::now();
        assert_eq!(admit_log(&state, a, t0), Some(0));
        assert_eq!(admit_log(&state, b, t0), Some(0));
        assert_eq!(admit_log(&state, a, t0 + Duration::from_secs(1)), None);
        assert_eq!(admit_log(&state, b, t0 + Duration::from_secs(1)), None);
        let t1 = t0 + LOG_WINDOW + Duration::from_secs(1);
        assert_eq!(admit_log(&state, a, t1), Some(1));
        assert_eq!(admit_log(&state, b, t1), Some(1));
    }

    #[test]
    fn admit_log_full_table_admits_new_peer_without_growing() {
        let state = Mutex::new(LogState::default());
        let t0 = Instant::now();
        for i in 0..LOG_MAX_PEERS {
            let peer = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, i as u16));
            assert_eq!(admit_log(&state, peer, t0), Some(0));
        }
        assert_eq!(
            state.lock().expect("log state").peers.len(),
            LOG_MAX_PEERS
        );
        let extra = parse_ip(LAN_V4);
        assert_eq!(admit_log(&state, extra, t0), Some(0));
        assert_eq!(
            state.lock().expect("log state").peers.len(),
            LOG_MAX_PEERS
        );
    }

    #[test]
    fn admit_log_overflow_bucket_rate_limits_new_peers_when_table_is_full() {
        let state = Mutex::new(LogState::default());
        let t0 = Instant::now();
        for i in 0..LOG_MAX_PEERS {
            let peer = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, i as u16));
            assert_eq!(admit_log(&state, peer, t0), Some(0));
        }
        assert_eq!(
            state.lock().expect("log state").peers.len(),
            LOG_MAX_PEERS
        );
        let a = parse_ip(LAN_V4);
        let b = parse_ip("198.51.100.7");
        let c = parse_ip("203.0.113.5");
        assert_eq!(
            admit_log(&state, a, t0 + Duration::from_millis(500)),
            Some(0)
        );
        assert!(
            state.lock().expect("log state").peers.len() <= LOG_MAX_PEERS,
            "overflow bucket must not grow the table past LOG_MAX_PEERS"
        );
        // 乙、丙并入同一个溢出桶，窗口内不再逐条记。
        assert_eq!(
            admit_log(&state, b, t0 + Duration::from_millis(700)),
            None
        );
        assert_eq!(
            admit_log(&state, c, t0 + Duration::from_millis(900)),
            None
        );
        assert!(
            state.lock().expect("log state").peers.len() <= LOG_MAX_PEERS,
            "table must stay bounded while overflow peers arrive"
        );
        // 一个窗口之后清理过期项，新对端重新拿到一行。
        let d = parse_ip("198.51.100.8");
        assert_eq!(admit_log(&state, d, t0 + Duration::from_secs(125)), Some(0));
        let len = state.lock().expect("log state").peers.len();
        assert!(
            len < LOG_MAX_PEERS,
            "sweep must clear expired entries, table len {len}"
        );
    }

    #[test]
    fn admit_log_sweeps_at_most_once_per_interval() {
        let state = Mutex::new(LogState::default());
        let t0 = Instant::now();
        for i in 0..LOG_MAX_PEERS {
            let peer = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, i as u16));
            assert_eq!(admit_log(&state, peer, t0), Some(0));
        }
        let first_peer = parse_ip(LAN_V4);
        assert_eq!(
            admit_log(&state, first_peer, t0 + Duration::from_millis(200)),
            Some(0)
        );
        let swept_first = state.lock().expect("log state").swept;
        assert_eq!(swept_first, Some(t0 + Duration::from_millis(200)));
        let second_peer = parse_ip("198.51.100.7");
        assert_eq!(
            admit_log(&state, second_peer, t0 + Duration::from_millis(400)),
            None
        );
        assert_eq!(
            state.lock().expect("log state").swept,
            swept_first,
            "两次清理间隔不足 SWEEP_EVERY 时不应再扫表"
        );
        let third_peer = parse_ip("203.0.113.5");
        assert_eq!(
            admit_log(&state, third_peer, t0 + Duration::from_millis(1200)),
            None
        );
        assert_eq!(
            state.lock().expect("log state").swept,
            Some(t0 + Duration::from_millis(1200)),
            "间隔达到 SWEEP_EVERY 后应重新清理"
        );
    }

    #[test]
    fn short_path_truncates_long_paths_to_limit() {
        let short = "/api/registry";
        assert_eq!(short_path(short), short);

        let long: String = std::iter::repeat('a').take(LOG_PATH_CHARS + 50).collect();
        let cut = short_path(&long);
        assert_eq!(cut.chars().count(), LOG_PATH_CHARS);
        assert_eq!(cut, "a".repeat(LOG_PATH_CHARS));
    }

    #[test]
    fn short_path_truncation_is_char_boundary_safe_for_multibyte() {
        let long: String = std::iter::repeat('字').take(LOG_PATH_CHARS + 30).collect();
        let cut = short_path(&long);
        assert_eq!(cut.chars().count(), LOG_PATH_CHARS);
        assert!(cut.chars().count() <= LOG_PATH_CHARS);
        assert!(std::str::from_utf8(cut.as_bytes()).is_ok());
        assert!(cut.chars().all(|c| c == '字'));
    }

    fn request_with_peer(method: Method, path: &str, peer: Option<IpAddr>) -> Request {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .body(Body::empty())
            .expect("test request");
        if let Some(ip) = peer {
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::new(ip, 40000)));
        }
        req
    }

    #[test]
    fn guard_step_allows_loopback_peers() {
        for lp in ["127.0.0.1", "::ffff:127.0.0.1"] {
            let req = request_with_peer(Method::POST, "/api/save-config", Some(parse_ip(lp)));
            assert!(
                guard_step(&req).is_none(),
                "loopback peer {lp} must pass save-config"
            );
        }
    }

    #[test]
    fn guard_step_allows_lan_reads_of_exempt_paths() {
        let peer = parse_ip(LAN_V4);
        for path in ["/health", "/pages/x.html"] {
            let req = request_with_peer(Method::GET, path, Some(peer));
            assert!(guard_step(&req).is_none(), "lan peer must read {path}");
        }
    }

    #[tokio::test]
    async fn guard_step_forbids_lan_management_post_with_plain_text_403() {
        let req = request_with_peer(Method::POST, "/api/save-config", Some(parse_ip(LAN_V4)));
        let Some(GuardOutcome::Forbidden(resp)) = guard_step(&req) else {
            panic!("non-loopback save-config must be forbidden");
        };
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read forbidden body");
        assert_eq!(&body[..], b"loopback-only endpoint");
    }

    #[test]
    fn guard_step_rejects_lan_register() {
        let req = request_with_peer(Method::POST, "/api/register", Some(parse_ip(LAN_V4)));
        assert!(matches!(
            guard_step(&req),
            Some(GuardOutcome::RejectRegister)
        ));
    }

    #[test]
    fn guard_step_forbids_when_peer_address_missing() {
        let req = request_with_peer(Method::GET, "/health", None);
        match guard_step(&req) {
            Some(GuardOutcome::Forbidden(resp)) => {
                assert_eq!(resp.status(), StatusCode::FORBIDDEN);
            }
            _ => panic!("missing peer on health must be forbidden"),
        }
    }

    #[test]
    fn is_loopback_peer_accepts_loopback_forms_only() {
        for lp in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            assert!(is_loopback_peer(Some(parse_ip(lp))), "loopback peer {lp}");
        }
        for other in [LAN_V4, "198.51.100.7", LAN_V6, "::ffff:192.0.2.10"] {
            assert!(
                !is_loopback_peer(Some(parse_ip(other))),
                "non-loopback peer {other}"
            );
        }
        assert!(!is_loopback_peer(None), "missing peer is not loopback");
    }
}
