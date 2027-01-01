//! 源码锚定回归：`AppState.agent` 全局 Mutex guard 不得跨 `.await` 存活。
//!
//! 契约（重构阶段1「先钉住行为契约」）：async fn 里取这把锁只为克隆 `Arc<AgentCore>`，
//! 慢 `.await` 必须发生在放锁之后，否则会挡住同样需要 `st.agent` 锁的 `/api/admin/audit`。
//! 参考已落地写法：`bootstrap.rs:326`、`state.rs:424`（tick_once）、`handlers/chat.rs:445`。
//!
//! 判定方式（按每次取锁逐次判断，不用「紧跟 .clone()」这种过强的一次性断言）：
//! 对函数体中每处 `.agent.lock().await`：
//!   1) 若 guard 是临时值且当场链式 `.clone()` / `.as_ref()` 消费（锁内克隆 Arc）→ 合规；
//!   2) 否则找出绑定 guard 的 `let <id> = ...` 与它所在的最内层花括号块；
//!      若该块内从取锁到出块没有 `.await`（块结束即放锁）→ 合规；
//!      若第一个 `.await` 之前出现 `drop(<id>)`（显式放锁）→ 合规；
//!      否则 → 违规：guard 活到 `.await`，锁定整条慢调用链。
//!
//! 说明：`include_str!` 为编译期读取，无网络、无运行时文件读取、无环境变量依赖。
//! 生产行为不变，仅断言源码结构；`#[cfg(test)]` 之外不编译本模块。

const EVOLVE: &str = include_str!("handlers/evolve.rs");
const STATE: &str = include_str!("state.rs");
const ADMIN: &str = include_str!("handlers/admin.rs");
const APPROVAL: &str = include_str!("handlers/approval.rs");
const COLLAB: &str = include_str!("handlers/collab.rs");
const CHAT: &str = include_str!("handlers/chat.rs");

const LOCK_SITE: &str = ".agent.lock().await";

/// 跳过空白与 `//`、`/* */` 注释，返回首个有效字节位置。
fn skip_ws_comments(s: &str, mut i: usize) -> usize {
    let b = s.as_bytes();
    loop {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'/' {
            i += 2;
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
            continue;
        }
        return i;
    }
}

/// 若 `s[i..]` 起于字符串/原始字符串/字符字面量，返回其结束后的字节位置。
/// 注意 Rust 生命周期（`'a`）不是字符字面量，不得误判。
fn skip_literal(s: &str, i: usize) -> Option<usize> {
    let b = s.as_bytes();
    if i >= b.len() {
        return None;
    }
    // 原始字符串 r"..." / r#"..."#
    if b[i] == b'r' {
        let mut j = i + 1;
        let mut hashes = 0usize;
        while j < b.len() && b[j] == b'#' {
            hashes += 1;
            j += 1;
        }
        if j < b.len() && b[j] == b'"' {
            j += 1;
            let close = b'"';
            while j < b.len() {
                if b[j] == close {
                    let mut k = j + 1;
                    let mut ok = true;
                    for _ in 0..hashes {
                        if k >= b.len() || b[k] != b'#' {
                            ok = false;
                            break;
                        }
                        k += 1;
                    }
                    if ok {
                        return Some(k);
                    }
                }
                j += 1;
            }
            return Some(b.len());
        }
    }
    if b[i] == b'"' {
        let mut j = i + 1;
        while j < b.len() {
            if b[j] == b'\\' {
                j += 2;
            } else if b[j] == b'"' {
                return Some(j + 1);
            } else {
                j += 1;
            }
        }
        return Some(b.len());
    }
    if b[i] == b'\'' {
        let j = i + 1;
        let mut k = j;
        if k < b.len() && b[k] == b'\\' {
            k += 2;
        } else if k < b.len() && b[k] != b'\'' && b[k] != b'\n' {
            k += 1;
        } else {
            return None;
        }
        if k < b.len() && b[k] == b'\'' {
            return Some(k + 1);
        }
    }
    None
}

/// 从 `{` 位置起找到配对 `}` 的字节位置（跳过注释与字面量中的花括号）。
fn matching_brace(s: &str, open: usize) -> usize {
    let b = s.as_bytes();
    assert_eq!(b[open], b'{');
    let mut i = open + 1;
    let mut depth = 1usize;
    while i < b.len() && depth > 0 {
        i = skip_ws_comments(s, i);
        if i >= b.len() {
            break;
        }
        if let Some(end) = skip_literal(s, i) {
            i = end;
            continue;
        }
        match b[i] {
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return i;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    panic!("unbalanced braces starting at {open}");
}

/// 按 `async fn <name>(` 定位函数，返回（含外层花括号的函数体, 函数起始行号）。
fn fn_body<'a>(src: &'a str, name: &str) -> (&'a str, usize) {
    let needle = format!("async fn {}(", name);
    let pos = src
        .find(&needle)
        .unwrap_or_else(|| panic!("未找到函数锚点 `{needle}`"));
    let line = src[..pos].bytes().filter(|&c| c == b'\n').count() + 1;
    // 参数列表的配对右括号
    let mut i = pos + needle.len() - 1;
    let b = src.as_bytes();
    let mut paren = 0usize;
    while i < b.len() {
        i = skip_ws_comments(src, i);
        if i >= b.len() {
            break;
        }
        if let Some(end) = skip_literal(src, i) {
            i = end;
            continue;
        }
        match b[i] {
            b'(' => {
                paren += 1;
                i += 1;
            }
            b')' => {
                paren -= 1;
                if paren == 0 {
                    i += 1;
                    break;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    // 参数后可有返回类型 / where 子句，继续找首个 `{`
    loop {
        i = skip_ws_comments(src, i);
        if i >= b.len() {
            panic!("函数 `{name}` 缺少花括号体");
        }
        if let Some(end) = skip_literal(src, i) {
            i = end;
            continue;
        }
        if b[i] == b'{' {
            break;
        }
        i += 1;
    }
    let end = matching_brace(src, i);
    (&src[i..=end], line)
}

/// 将注释与字面量内容逐字节替换成空格（保留换行），使返回值与原文字节偏移一一对齐。
fn blank_comments_and_literals(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        let ws_start = i;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        out.extend_from_slice(&b[ws_start..i]);
        if i >= b.len() {
            break;
        }
        if let Some(end) = skip_literal(s, i) {
            for &c in &b[i..end] {
                out.push(if c == b'\n' { b'\n' } else { b' ' });
            }
            i = end;
            continue;
        }
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'/' {
            i += 2;
            while i < b.len() && b[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
            out.extend_from_slice(b"  ");
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                out.push(if b[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            if i + 1 < b.len() {
                out.extend_from_slice(b"  ");
                i += 2;
            }
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).expect("blanking preserves UTF-8 validity")
}

/// 返回包含 `pos` 的最内层花括号块的闭合 `}` 位置。
fn enclosing_block_end(clean: &str, pos: usize) -> usize {
    let b = clean.as_bytes();
    let mut stack: Vec<usize> = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'{' => stack.push(i),
            b'}' => {
                if let Some(start) = stack.pop() {
                    if start < pos && pos <= i {
                        return i;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    panic!("position {pos} is not inside any brace block");
}

/// 从 `clean[..idx]` 中取最后一条 `let <ident> =` 绑定的标识符。
fn last_let_binding(prefix: &str) -> Option<String> {
    let mut found = None;
    for (start, _) in prefix.match_indices("let ") {
        let rest = &prefix[start + 4..];
        let ident: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if ident.is_empty() || ident.chars().next().unwrap().is_ascii_digit() {
            continue;
        }
        let after = &rest[ident.len()..];
        if after.trim_start().starts_with('=') {
            found = Some(ident);
        }
    }
    found
}

/// `tail` 中是否在给定位置前显式 `drop(<guard>)`（容忍空白）。
fn has_drop_before(tail: &str, upto: usize, guard: &str) -> bool {
    let prefix = &tail[..upto];
    for (start, _) in prefix.match_indices("drop") {
        let mut i = start + 4;
        while i < prefix.len() && prefix.as_bytes()[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= prefix.len() || prefix.as_bytes()[i] != b'(' {
            continue;
        }
        i += 1;
        while i < prefix.len() && prefix.as_bytes()[i].is_ascii_whitespace() {
            i += 1;
        }
        if !prefix[i..].starts_with(guard) {
            continue;
        }
        i += guard.len();
        while i < prefix.len() && prefix.as_bytes()[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < prefix.len() && prefix.as_bytes()[i] == b')' {
            return true;
        }
    }
    false
}

#[derive(Debug)]
enum SiteVerdict {
    /// 临时 guard 在取锁语句内立即被克隆消费（`.clone()` / `.as_ref()`）。
    CloneOut,
    /// guard 绑定在嵌套块中，块内无 `.await`，出块即放锁。
    ScopedBlock,
    /// 第一个 `.await` 之前显式 `drop(guard)`。
    ExplicitDrop,
    /// guard 跨 `.await` 存活。
    Violation { guard: Option<String>, line: usize },
}

/// 逐次判断函数体里每一处 `.agent.lock().await` 是否让 guard 跨过 `.await`。
fn verdicts(body: &str, base_line: usize) -> Vec<SiteVerdict> {
    let clean = blank_comments_and_literals(body);
    let mut out = Vec::new();
    for (idx, _) in clean.match_indices(LOCK_SITE) {
        let pos = idx + LOCK_SITE.len();
        let after = clean[pos..].trim_start();
        if after.starts_with(".clone()") || after.starts_with(".as_ref()") {
            out.push(SiteVerdict::CloneOut);
            continue;
        }
        let stmt_start = [
            clean.rfind(';').map(|p| p + 1),
            clean.rfind('{').map(|p| p + 1),
            clean.rfind('}').map(|p| p + 1),
        ]
        .into_iter()
        .flatten()
        .filter(|&p| p <= idx)
        .max()
        .unwrap_or(0);
        let guard = last_let_binding(&clean[stmt_start..idx]);
        let block_end = enclosing_block_end(&clean, pos);
        let tail = &clean[pos..block_end];
        let line = base_line + clean[..idx].bytes().filter(|&c| c == b'\n').count();
        match tail.find(".await") {
            None => out.push(SiteVerdict::ScopedBlock),
            Some(aw) => {
                if guard
                    .as_ref()
                    .is_some_and(|g| has_drop_before(tail, aw, g))
                {
                    out.push(SiteVerdict::ExplicitDrop);
                } else {
                    out.push(SiteVerdict::Violation { guard, line });
                }
            }
        }
    }
    out
}

/// 对 `(源文件, 函数)` 断言：每处 `st.agent.lock().await` 都在第一个 `.await` 之前放锁。
/// 同时断言锚点确实抓到至少一处取锁，防止函数改名/锁消失导致空断言。
fn assert_agent_lock_never_spans_await(src: &str, file: &str, name: &str) {
    let (body, line) = fn_body(src, name);
    let verdicts = verdicts(body, line);
    assert!(
        !verdicts.is_empty(),
        "{file}::{name}: 未找到 `{LOCK_SITE}`，源码锚点已失效"
    );
    let bad: Vec<String> = verdicts
        .iter()
        .filter_map(|v| match v {
            SiteVerdict::Violation { guard, line } => Some(format!(
                "{file}:{line} (guard={:?})",
                guard.as_deref().unwrap_or("<anonymous>")
            )),
            _ => None,
        })
        .collect();
    assert!(
        bad.is_empty(),
        "{file}::{name}: 全局 agent guard 跨 .await 存活，违反契约（取锁只为克隆 Arc，慢 await 须在锁外）；违规点：{}",
        bad.join(", ")
    );
}

// ── 本分支改造的取锁点所在函数（基线 cf49aeb 上为红，改完全绿） ──────────────
// 每条测试证明：该函数体内每一次 `.agent.lock().await` 的 guard 都不活到下一个 `.await`。

/// 锚定 `src/handlers/evolve.rs:417`（`handle_meta_evolution_run`）。
#[test]
fn handle_meta_evolution_run_does_not_hold_agent_guard_across_await() {
    assert_agent_lock_never_spans_await(EVOLVE, "src/handlers/evolve.rs", "handle_meta_evolution_run");
}

/// 锚定 `src/handlers/evolve.rs:456`（`handle_meta_evolution_status`）。
#[test]
fn handle_meta_evolution_status_does_not_hold_agent_guard_across_await() {
    assert_agent_lock_never_spans_await(
        EVOLVE,
        "src/handlers/evolve.rs",
        "handle_meta_evolution_status",
    );
}

/// 锚定 `src/state.rs:320`（`hydrate_dream_health_from_memoria`）。
#[test]
fn hydrate_dream_health_from_memoria_does_not_hold_agent_guard_across_await() {
    assert_agent_lock_never_spans_await(
        STATE,
        "src/state.rs",
        "hydrate_dream_health_from_memoria",
    );
}

/// 锚定 `src/handlers/admin.rs:567`（`handle_admin_audit_event`）。
#[test]
fn handle_admin_audit_event_does_not_hold_agent_guard_across_await() {
    assert_agent_lock_never_spans_await(ADMIN, "src/handlers/admin.rs", "handle_admin_audit_event");
}

/// 锚定 `src/handlers/admin.rs:598`（`handle_admin_harness_activate`）。
#[test]
fn handle_admin_harness_activate_does_not_hold_agent_guard_across_await() {
    assert_agent_lock_never_spans_await(
        ADMIN,
        "src/handlers/admin.rs",
        "handle_admin_harness_activate",
    );
}

/// 锚定 `src/handlers/approval.rs:136`、`:152`（`handle_approval_pending` 两处）。
#[test]
fn handle_approval_pending_does_not_hold_agent_guard_across_await() {
    assert_agent_lock_never_spans_await(
        APPROVAL,
        "src/handlers/approval.rs",
        "handle_approval_pending",
    );
}

/// 锚定 `src/handlers/approval.rs:173`（`handle_approval_history`）。
#[test]
fn handle_approval_history_does_not_hold_agent_guard_across_await() {
    assert_agent_lock_never_spans_await(
        APPROVAL,
        "src/handlers/approval.rs",
        "handle_approval_history",
    );
}

/// 锚定 `src/handlers/approval.rs:244`、`:269`（并覆盖同函数 `:289`，共三处）。
#[test]
fn handle_approval_respond_does_not_hold_agent_guard_across_await() {
    assert_agent_lock_never_spans_await(
        APPROVAL,
        "src/handlers/approval.rs",
        "handle_approval_respond",
    );
}

/// 锚定 `src/handlers/collab.rs:357`、`:402`（`handle_collab_inbox` 两处）。
#[test]
fn handle_collab_inbox_does_not_hold_agent_guard_across_await() {
    assert_agent_lock_never_spans_await(COLLAB, "src/handlers/collab.rs", "handle_collab_inbox");
}

/// 锚定 `src/handlers/collab.rs:571`（`handle_memory_feedback`）。
#[test]
fn handle_memory_feedback_does_not_hold_agent_guard_across_await() {
    assert_agent_lock_never_spans_await(COLLAB, "src/handlers/collab.rs", "handle_memory_feedback");
}

/// 锚定 `src/handlers/collab.rs:698`（`handle_collab_send` 投递段：点对点与 fan-out）。
#[test]
fn handle_collab_send_does_not_hold_agent_guard_across_await() {
    assert_agent_lock_never_spans_await(COLLAB, "src/handlers/collab.rs", "handle_collab_send");
}

/// 锚定 `src/handlers/collab.rs:959`（并覆盖同函数 `:849`，共两处）。
#[test]
fn handle_collab_approval_does_not_hold_agent_guard_across_await() {
    assert_agent_lock_never_spans_await(COLLAB, "src/handlers/collab.rs", "handle_collab_approval");
}

/// 锚定 `src/handlers/collab.rs:1023`（`handle_collab_peers`）。
#[test]
fn handle_collab_peers_does_not_hold_agent_guard_across_await() {
    assert_agent_lock_never_spans_await(COLLAB, "src/handlers/collab.rs", "handle_collab_peers");
}

/// 锚定 `src/handlers/collab.rs:1085`（`handle_collab_profile`）。
#[test]
fn handle_collab_profile_does_not_hold_agent_guard_across_await() {
    assert_agent_lock_never_spans_await(COLLAB, "src/handlers/collab.rs", "handle_collab_profile");
}

/// 锚定 `src/handlers/collab.rs:1211`（`handle_collab_delete`）。
#[test]
fn handle_collab_delete_does_not_hold_agent_guard_across_await() {
    assert_agent_lock_never_spans_await(COLLAB, "src/handlers/collab.rs", "handle_collab_delete");
}

// ── #132 / #133 已改好的对照（基线 cf49aeb 上即为绿） ──────────────────────────

/// 锚定 `src/state.rs:424`（`Consciousness::tick_once`）：已改为 `{ state.agent.lock().await.clone() }`。
#[test]
fn tick_once_does_not_hold_agent_guard_across_await() {
    assert_agent_lock_never_spans_await(STATE, "src/state.rs", "tick_once");
}

/// 锚定 `src/handlers/chat.rs:445`（`handle_v1_chat`）：主分支锁内 clone；
/// 流式分支 `chat.rs:591` 为嵌套块 `let g = st.agent.lock().await; g.as_ref().map(...)`，
/// 块内无 `.await`，出块即放锁——逐次判定故简单「紧跟 .clone()」断言不适用。
#[test]
fn handle_v1_chat_does_not_hold_agent_guard_across_await() {
    assert_agent_lock_never_spans_await(CHAT, "src/handlers/chat.rs", "handle_v1_chat");
}
