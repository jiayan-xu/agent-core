//! PII 出口脱敏（车牌/公司/手机/证件 → 「车牌N」占位符）与反掩码。
//!
//! 2026-11-11 P0-5（F5）：agent-core 直连 /v1/chat 链路（pai/演示助手/用户输入）
//! 此前无车牌级脱敏即发外部 LLM（codex 链由 agentcore-mcp 出口掩码覆盖，不受影响）。
//! 本模块在 llm.rs 的 `sanitize_messages`（出站上下文）与响应返回/流式发射点
//! （回复回显）收口。
//!
//! 与 agentcore-mcp / office_proxy 的 Python 实现同规（P0-2 审计修订版）：
//! - 车牌：省份简称 + 字母 + 可选一位分隔符（·•.・）+ 4-6 位（贪婪 6、无结束
//!   边界检查——与 Python 正则行为逐字对齐，含「长数字串部分命中」边界）
//! - 手机：`(?<!\d)(?:\+?86)?1[3-9]\d{9}(?!\d)`
//! - 证件：`(?<!\d)\d{17}[0-9Xx](?!\d)`
//! - 公司：后缀（有限公司/股份公司/集团/合伙企业，前导 CJK/括号 2-24）+
//!   无后缀供应商字典（~/.pfaix_org_dict.json，长度治理归 sync 层）。**字典加载语义与
//!   Python 端有意不同**：Python（mcp_server.py/proxy.py）失败后每次调用重试；
//!   本模块为负缓存 + ORG_DICT_RETRY_SECS=300s 周期重试——代价是字典文件
//!   新建/修复后最迟 5 分钟生效。
//! - 总开关：AGENTCORE_MASK_DISABLE env 或标记文件 ~/.agent-core-mask-off
//!   （与 Python 双通道同款；演示后删文件即恢复）
//!
//! 设计原则（对齐 sanitize_messages 惯例）：只改「发往外部 LLM 的副本」，不改
//! 会话历史存储——历史存原文，每轮出站重掩、回复入库/出站前反掩码。映射表为
//! 进程内全局（token 进程内稳定），写穿 JSON 文件仅供运维观测，进程重启后
//! 重新编号（历史存原文，无跨进程一致性需求）。

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// 车牌省份简称（31 个省级简称）：脱敏识别、参数校验、agent.rs 快速路由与
/// agentcore-mcp `_PLATE_RE` 共用同一口径（含 晋/琼/蒙；跨语言文件同步维护）。
pub(crate) const PROVINCES: &str = "京津沪渝冀豫云辽黑吉苏浙皖闽赣鲁湘鄂粤桂川贵藏陕甘青宁新晋琼蒙";
/// 车牌分隔符（P0-2 审计修订：苏E·1A2B3 等写法此前漏脱敏）
const PLATE_SEPS: &str = "·•.・";
const ORG_SUFFIXES: [&str; 4] = ["有限公司", "股份公司", "集团", "合伙企业"];
/// org 字典加载结果（含空表与失败负缓存）的重试间隔——ocr perf·medium 修复：
/// 无字典部署此前每次 mask_text 持全局锁做阻塞 FS 读，探测/应用双扫再翻倍。
const ORG_DICT_RETRY_SECS: u64 = 300;

/// PII 类别（ocr maint·low 修复：替代裸 usize 下标，非法值不可表示）
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PiiKind {
    Car,
    Org,
    Phone,
    Id,
}
impl PiiKind {
    fn idx(self) -> usize {
        self as usize
    }
    /// 穷举 match（ocr maint·low 修复）：token 标签的正确性不再依赖枚举顺序与
    /// KIND_CN 数组顺序的隐式同步——unmask 侧（含 Python _max_idx）按这些
    /// 精确标签匹配，错位会让「手机」被掩成「证件N」并破坏反掩码。
    fn cn(self) -> &'static str {
        match self {
            PiiKind::Car => "车牌",
            PiiKind::Org => "公司",
            PiiKind::Phone => "手机",
            PiiKind::Id => "证件",
        }
    }
}

fn is_plate_body(c: char) -> bool {
    c.is_ascii_digit() || is_plate_letter(c)
}
fn is_plate_letter(c: char) -> bool {
    ('A'..='H').contains(&c) || ('J'..='N').contains(&c) || ('P'..='Z').contains(&c)
}
fn is_org_lead(c: char) -> bool {
    ('\u{4e00}'..='\u{9fff}').contains(&c) || matches!(c, '（' | '）' | '(' | ')')
}

/// 总开关（与 Python `_mask_disabled` 同款双通道）。
pub fn disabled() -> bool {
    use std::sync::OnceLock;
    static ENV_OFF: OnceLock<bool> = OnceLock::new();
    if *ENV_OFF.get_or_init(|| {
        std::env::var("AGENTCORE_MASK_DISABLE")
            .map(|v| matches!(v.trim(), "1" | "true" | "yes"))
            .unwrap_or(false)
    }) {
        return true;
    }
    marker_exists()
}
fn marker_exists() -> bool {
    // SCM/提权上下文 USERPROFILE 可能指向 systemprofile → 双路径探测（Python 同款）
    if let Ok(home) = std::env::var("USERPROFILE") {
        if !home.is_empty()
            && std::path::Path::new(&format!("{}\\.agent-core-mask-off", home)).exists()
        {
            return true;
        }
    }
    std::path::Path::new(r"C:\Users\user\.agent-core-mask-off").exists()
}

/// 默认 mask 映射路径。判据用 debug_assertions 而非 cfg(test)：`--bin` 测试与
/// `tests/` 集成测试把库 crate 作为依赖编译（不带 cfg(test)）；默认的 dev 与 test
/// profile 都带调试断言，所以 lib 单测、主程序单测、集成测试的默认路径都落临时目录。
/// 生产部署固定用 `cargo build --release --locked`（调试断言关闭，逻辑逐字不变）。
/// 未覆盖的范围：`cargo test --release` 不带调试断言。release profile 的单元测试会因
/// 缺少 `debug_default_mask_path` 编译失败，这是有意的护栏。release profile 的集成测试
/// （如手工启用的 `tests/eval_*.rs`）仍会回落生产默认路径，不得在生产机上运行，除非
/// 显式设置 AGENTCORE_MASK_FILE 与 AGENTCORE_ORG_DICT。带调试断言的非测试构建
/// （`cargo run`）同样落临时目录。AGENTCORE_MASK_FILE 环境变量仍优先。
fn default_mask_map_path() -> std::path::PathBuf {
    #[cfg(debug_assertions)]
    {
        // dev 与 test profile 默认落临时目录（与 init_env 一致），绝不回落生产默认路径。
        return std::env::temp_dir()
            .join("agent_core_privacy_tests")
            .join("mask_map.json");
    }
    #[cfg(not(debug_assertions))]
    {
        let root = std::env::var("PFAIX_AGENTS_ROOT").unwrap_or_else(|_| r"D:\pfaix_agents".into());
        std::path::Path::new(&root)
            .join("agent_core_chat")
            .join("work")
            .join("pfaix_mask_map.json")
    }
}

/// 调试断言构建下暴露“环境变量未设时 mask_map_path 会用的默认路径”，
/// 供测试二进制验证默认路径隔离（直接复用内部默认分支，不复制逻辑）。
/// 只在调试断言下存在：release profile 的单元测试因此编译失败，而不是去碰生产路径。
#[cfg(debug_assertions)]
pub fn debug_default_mask_path() -> std::path::PathBuf {
    default_mask_map_path()
}

fn mask_map_path() -> std::path::PathBuf {
    if let Ok(p) = std::env::var("AGENTCORE_MASK_FILE") {
        if !p.trim().is_empty() {
            return std::path::PathBuf::from(p);
        }
    }
    default_mask_map_path()
}

struct State {
    map: BTreeMap<String, String>, // 原文 → token
    counters: [u32; 4],
    /// 上次字典加载结果（成功/空表/失败负缓存同形）+ 时间戳；
    /// ORG_DICT_RETRY_SECS 内直接复用 Arc，不重试 FS。
    org_dict: Option<(Arc<Vec<String>>, std::time::Instant)>,
}

static STATE: Mutex<State> = Mutex::new(State {
    map: BTreeMap::new(),
    counters: [0; 4],
    org_dict: None,
});

fn token_for(state: &mut State, kind: PiiKind, val: &str) -> String {
    if let Some(tok) = state.map.get(val) {
        return tok.clone();
    }
    state.counters[kind.idx()] += 1;
    let tok = format!("「{}{}」", kind.cn(), state.counters[kind.idx()]);
    state.map.insert(val.to_string(), tok.clone());
    persist_map(&state.map);
    tok
}

/// 写穿映射文件（运维观测用；失败仅告警不影响脱敏主流程）。
fn persist_map(map: &BTreeMap<String, String>) {
    let path = mask_map_path();
    let json: std::collections::BTreeMap<&str, &str> =
        map.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let Ok(body) = serde_json::to_string(&json) else {
        return;
    };
    let res = (|| -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, body)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    })();
    if let Err(e) = res {
        tracing::warn!(target: "agent.privacy", "mask map 写穿失败: {}", e);
    }
}

/// 供应商简称字典（非空、去重、长名优先；短词由 sync「破例」标记治理）。结果 Arc 共享 + 周期门控重试
/// （失败/缺失也负缓存 ORG_DICT_RETRY_SECS，每周期至多一次 FS 读与一条 WARN）。
fn org_dict(state: &mut State) -> Arc<Vec<String>> {
    if let Some((arc, at)) = &state.org_dict {
        if at.elapsed().as_secs() < ORG_DICT_RETRY_SECS {
            return arc.clone();
        }
    }
    let arc = Arc::new(load_org_dict());
    state.org_dict = Some((arc.clone(), std::time::Instant::now()));
    arc
}

/// 默认组织词典路径：判据同 default_mask_map_path 用 debug_assertions，
/// 覆盖 dev 与 test profile 下的主程序单测与集成测试；release profile 不在
/// 保护范围内（见 default_mask_map_path 的说明），release（debug_assertions 关闭）
/// 逻辑逐字不变。AGENTCORE_ORG_DICT 环境变量仍优先。
#[cfg(debug_assertions)]
fn default_org_dict_path() -> std::path::PathBuf {
    std::env::temp_dir()
        .join("agent_core_privacy_tests")
        .join("org_dict.json")
}

#[cfg(not(debug_assertions))]
fn default_org_dict_path() -> std::path::PathBuf {
    let home = std::env::var("USERPROFILE").unwrap_or_default();
    std::path::Path::new(&home).join(".pfaix_org_dict.json")
}

fn load_org_dict() -> Vec<String> {
    let path = std::env::var("AGENTCORE_ORG_DICT")
        .ok()
        .filter(|p| !p.trim().is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(default_org_dict_path);
    let mut names: Vec<String> = Vec::new();
    match std::fs::read_to_string(&path) {
        Ok(body) => match serde_json::from_str::<serde_json::Value>(&body) {
            Ok(serde_json::Value::Array(items)) => {
                for it in items {
                    if let Some(s) = it.as_str() {
                        // 长度治理在 source/sync 层（含「破例」短词标记）；运行侧仅防御空串/1字符（与 sync ≥2 契约对齐）
                        let t = s.trim();
                        if t.chars().count() >= 2 {
                            names.push(t.to_string());
                        }
                    }
                }
            }
            _ => tracing::warn!(target: "agent.privacy", "org dict 形态非数组: {}", path.display()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // 缺省即无字典文件（文档承诺零影响），静默；负缓存由外层周期门控承担
        }
        Err(e) => tracing::warn!(target: "agent.privacy", "org dict 读取失败: {}", e),
    }
    names.sort_by_key(|b| std::cmp::Reverse(b.chars().count()));
    names.dedup();
    names
}

struct OrgSpan {
    start: usize,
    end: usize, // 不含
    text: String,
}

fn org_spans(chars: &[char], dict: &[String]) -> Vec<OrgSpan> {
    let mut spans: Vec<OrgSpan> = Vec::new();
    // ocr perf·low 修复：后缀 char 集合每调用收集一次，不在逐位循环里重分配
    let suffix_sets: Vec<Vec<char>> = ORG_SUFFIXES.iter().map(|s| s.chars().collect()).collect();
    // ① 后缀匹配（前导 CJK/括号 2-24，正则 {2,24} 语义：可用则取满 24，≥2 才成 span）
    for i in 0..chars.len() {
        for sc in &suffix_sets {
            if chars.len() >= i + sc.len() && chars[i..i + sc.len()] == sc[..] {
                let mut run = 0usize;
                while run < 24 && run < i && is_org_lead(chars[i - run - 1]) {
                    run += 1;
                }
                if run >= 2 {
                    let start = i - run;
                    let text: String = chars[start..i + sc.len()].iter().collect();
                    spans.push(OrgSpan { start, end: i + sc.len(), text });
                }
                break; // 同一位置只取第一个命中的后缀
            }
        }
    }
    // ② 字典简称（仅落在既有 span 之外的位置，长名优先）
    for name in dict {
        let nc: Vec<char> = name.chars().collect();
        if nc.is_empty() || nc.len() > chars.len() {
            continue;
        }
        let mut i = 0usize;
        while i + nc.len() <= chars.len() {
            if chars[i..i + nc.len()] == nc[..]
                && !spans.iter().any(|s| i < s.end && i + nc.len() > s.start)
            {
                spans.push(OrgSpan { start: i, end: i + nc.len(), text: name.clone() });
                i += nc.len();
            } else {
                i += 1;
            }
        }
    }
    spans.sort_by_key(|s| s.start);
    spans
}

/// 各匹配器统一返回 (kind, 匹配原文, 消费字符数)。
fn match_plate(chars: &[char], i: usize) -> Option<(PiiKind, String, usize)> {
    let n = chars.len();
    if !PROVINCES.contains(chars[i]) || i + 1 >= n || !is_plate_letter(chars[i + 1]) {
        return None;
    }
    let mut j = i + 2;
    if j < n && PLATE_SEPS.contains(chars[j]) {
        j += 1;
    }
    let body_start = j;
    while j < n && j - body_start < 6 && is_plate_body(chars[j]) {
        j += 1;
    }
    if !(4..=6).contains(&(j - body_start)) {
        return None;
    }
    Some((PiiKind::Car, chars[i..j].iter().collect(), j - i))
}

fn is_plate_letter_ci(c: char) -> bool {
    c.is_ascii_alphabetic() && !matches!(c.to_ascii_uppercase(), 'I' | 'O')
}

fn is_plate_body_char_ci(c: char) -> bool {
    c.is_ascii_digit() || is_plate_letter_ci(c)
}

/// 白名单参数校验用车牌格式：31 省份简称 + 无 I/O 英文字母 + 可选一位分隔符
/// （·•.・）+ 5-6 位字母数字，整串匹配，忽略大小写（仅允许首尾 trim，不做其它
/// 归一化）。注意与识别用的 `match_plate` 口径不同：不误拒真实车牌优先。
pub fn is_plate(s: &str) -> bool {
    let chars: Vec<char> = s.trim().chars().collect();
    let n = chars.len();
    if n == 0 || !PROVINCES.contains(chars[0]) {
        return false;
    }
    if n < 2 || !is_plate_letter_ci(chars[1]) {
        return false;
    }
    let mut i = 2;
    if i < n && PLATE_SEPS.contains(chars[i]) {
        i += 1;
    }
    let body_start = i;
    while i < n {
        if !is_plate_body_char_ci(chars[i]) {
            return false;
        }
        i += 1;
    }
    (5..=6).contains(&(i - body_start))
}

fn match_phone(chars: &[char], i: usize) -> Option<(PiiKind, String, usize)> {
    let n = chars.len();
    // 前缀 +86 / 86（前邻非数字），随后 1[3-9]\d{9}；裸 1 开头 11 位
    let (p, start_check) = if chars[i] == '+' && i + 3 < n && chars[i + 1] == '8' && chars[i + 2] == '6' {
        (i + 3, i)
    } else if chars[i] == '8' && i + 2 < n && chars[i + 1] == '6' {
        (i + 2, i)
    } else {
        (i, i)
    };
    if start_check > 0 && chars[start_check - 1].is_ascii_digit() {
        return None; // (?<!\d)
    }
    if p >= n || chars[p] != '1' || p + 10 >= n {
        return None;
    }
    if !('3'..='9').contains(&chars[p + 1]) {
        return None;
    }
    for k in (p + 2)..=(p + 10) {
        if !chars[k].is_ascii_digit() {
            return None;
        }
    }
    if p + 11 < n && chars[p + 11].is_ascii_digit() {
        return None; // (?!\d)
    }
    Some((PiiKind::Phone, chars[i..p + 11].iter().collect(), p + 11 - i))
}

fn match_idcard(chars: &[char], i: usize) -> Option<(PiiKind, String, usize)> {
    let n = chars.len();
    if i > 0 && chars[i - 1].is_ascii_digit() {
        return None; // (?<!\d)
    }
    if i + 18 > n {
        return None;
    }
    for k in i..i + 17 {
        if !chars[k].is_ascii_digit() {
            return None;
        }
    }
    let last = chars[i + 17];
    if !(last.is_ascii_digit() || last == 'X' || last == 'x') {
        return None;
    }
    if i + 18 < n && chars[i + 18].is_ascii_digit() {
        return None; // (?!\d)
    }
    Some((PiiKind::Id, chars[i..i + 18].iter().collect(), 18))
}

/// 便宜的 org 后缀存在性预判（避免字典为空且无后缀时白建 span 表）。
fn text_may_have_org_suffix(chars: &[char]) -> bool {
    ORG_SUFFIXES.iter().any(|s| {
        let sc: Vec<char> = s.chars().collect();
        chars.windows(sc.len()).any(|w| *w == sc[..])
    })
}

/// 掩码：有改写返回 Some(新串)（零命中/开关关闭返回 None，供调用方零克隆直通）。
pub fn mask_text(text: &str) -> Option<String> {
    if text.is_empty() || disabled() {
        return None;
    }
    let chars: Vec<char> = text.chars().collect();
    let dict = {
        let mut guard = STATE.lock().unwrap_or_else(|p| p.into_inner());
        org_dict(&mut guard)
    };
    let mut spans = if !dict.is_empty() || text_may_have_org_suffix(&chars) {
        org_spans(&chars, &dict)
    } else {
        Vec::new()
    };
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut changed = false;
    let mut guard = STATE.lock().unwrap_or_else(|p| p.into_inner());
    while i < chars.len() {
        // org span：跳过已被此前长匹配越过的陈旧 span（防御：span 理论上不会
        // 与 plate/phone/id 重叠——span 字符集为 CJK/括号，但字典条目可能含数字）
        while matches!(spans.first(), Some(s) if s.start < i) {
            spans.remove(0);
        }
        if matches!(spans.first(), Some(s) if s.start == i) {
            let span = spans.remove(0);
            let tok = token_for(&mut guard, PiiKind::Org, &span.text);
            out.push_str(&tok);
            i = span.end;
            changed = true;
            continue;
        }
        if let Some((kind, val, len)) = match_plate(&chars, i)
            .or_else(|| match_phone(&chars, i))
            .or_else(|| match_idcard(&chars, i))
        {
            let tok = token_for(&mut guard, kind, &val);
            out.push_str(&tok);
            i += len;
            changed = true;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    if changed { Some(out) } else { None }
}

/// 解析 token 括号内文本（如 `「车牌137」` → `车牌137`）；非括号 token 返回 None。
fn token_inner(tok: &str) -> Option<&str> {
    let t = tok.trim();
    if let Some(inner) = t.strip_prefix('「').and_then(|r| r.strip_suffix('」')) {
        return Some(inner);
    }
    t.strip_prefix('[').and_then(|r| r.strip_suffix(']'))
}

/// 识别标准占位符内文（类别 + 1 位以上数字），返回类别名。
fn token_kind(inner: &str) -> Option<&'static str> {
    for kind in ["车牌", "公司", "手机", "证件"] {
        if let Some(rest) = inner.strip_prefix(kind) {
            if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                return Some(kind);
            }
        }
    }
    None
}

/// 车牌类裸写法 `车牌N` 还原：前后紧邻字符都不是 ASCII 数字时才替换，
/// 避免 `车牌13` 误吃 `车牌137` 的一段或吃掉更长数字的一部分。
fn replace_bare_plate(s: &str, bare: &str, real: &str) -> Option<String> {
    if !s.contains(bare) {
        return None;
    }
    let chars: Vec<char> = s.chars().collect();
    let needle: Vec<char> = bare.chars().collect();
    if needle.is_empty() || needle.len() > chars.len() {
        return None;
    }
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let mut changed = false;
    while i < chars.len() {
        if i + needle.len() <= chars.len() && chars[i..i + needle.len()] == needle[..] {
            let prev_ok = i == 0 || !chars[i - 1].is_ascii_digit();
            let next_ok =
                i + needle.len() == chars.len() || !chars[i + needle.len()].is_ascii_digit();
            if prev_ok && next_ok {
                out.push_str(real);
                i += needle.len();
                changed = true;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    if changed { Some(out) } else { None }
}

/// 括号互认替换：`「inner」` 与 `[inner]` 任意位置互认。用 match_indices 定位
/// inner，检查前后字符是否对应括号，命中才分配输出 String（零命中零分配）。
fn replace_bracket_forms(s: &mut String, inner: &str, real: &str) -> bool {
    if inner.is_empty() {
        return false;
    }
    let mut out: Option<String> = None;
    let mut last = 0usize;
    let mut changed = false;
    for (idx, _) in s.match_indices(inner) {
        if idx < last {
            continue;
        }
        let prev = s[..idx].chars().next_back();
        let rest = idx + inner.len();
        let next = s[rest..].chars().next();
        let (open, close) = match (prev, next) {
            (Some('「'), Some('」')) => ('「', '」'),
            (Some('['), Some(']')) => ('[', ']'),
            _ => continue,
        };
        let start = idx - open.len_utf8();
        if out.is_none() {
            out = Some(String::with_capacity(s.len()));
        }
        let buf = out.as_mut().expect("out initialized");
        buf.push_str(&s[last..start]);
        buf.push_str(real);
        last = rest + close.len_utf8();
        changed = true;
    }
    if !changed {
        return false;
    }
    let mut result = out.expect("changed implies out");
    result.push_str(&s[last..]);
    *s = result;
    true
}

/// 纯函数核心：按给定映射表做反掩码（测试可用本地映射表隔离全局 STATE）。
fn unmask_with_map(
    map: &BTreeMap<String, String>,
    text: &str,
    bare: bool,
) -> Option<String> {
    let mut s = text.to_string();
    let mut changed = false;
    // 两种左括号都不在文本中时，整轮跳过括号互认扫描（常见无括号正文）。
    let has_brackets = s.contains('「') || s.contains('[');
    // 长值优先替换（防「车牌1」是「车牌10」的前缀）
    let mut pairs: Vec<(&String, &String)> = map.iter().map(|(k, v)| (k, v)).collect();
    pairs.sort_by_key(|(_, tok)| std::cmp::Reverse(tok.chars().count()));
    for (real, tok) in pairs {
        let Some(inner) = token_inner(tok) else {
            if s.contains(tok.as_str()) {
                s = s.replace(tok.as_str(), real);
                changed = true;
            }
            continue;
        };
        // ① 括号写法互认：「X」与 [X] 任意位置均可还原。
        if has_brackets && replace_bracket_forms(&mut s, inner, real) {
            changed = true;
        }
        // ② 裸写法容错（流式 push 传 bare=false 时完全跳过，避免切段误还原）。
        if bare {
            let Some(kind) = token_kind(inner) else {
                continue;
            };
            if kind == "车牌" {
                if let Some(updated) = replace_bare_plate(&s, inner, real) {
                    s = updated;
                    changed = true;
                }
            } else if s.trim() == inner {
                // 公司/手机/证件裸写法只在整串 trim 后恰好等于它时还原，
                // 避免 `公司1楼`、`手机1个` 这类正文被误改。
                s = s.replacen(inner, real, 1);
                changed = true;
            }
        }
    }
    if changed { Some(s) } else { None }
}

/// 反掩码：有改写返回 Some(新串)。
pub fn unmask_text(text: &str) -> Option<String> {
    if text.is_empty() || disabled() {
        return None;
    }
    let guard = STATE.lock().unwrap_or_else(|p| p.into_inner());
    unmask_with_map(&guard.map, text, true)
}

/// 便宜的启发式门控：文本是否可能含任一类 PII（供 sanitize_messages 零克隆
/// 直通判定；false negative 会漏掩——故保守取向：含数字即视为可能）。
pub fn may_contain(text: &str) -> bool {
    if disabled() || text.is_empty() {
        return false;
    }
    text.chars().any(|c| PROVINCES.contains(c))
        || ORG_SUFFIXES.iter().any(|s| text.contains(s))
        || text.chars().any(|c| c.is_ascii_digit())
}

/// 递归掩码 JSON 值中的字符串（出站 tool 参数掩码用；键不动）。
pub fn mask_value(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::String(s) => {
            if let Some(n) = mask_text(s) {
                *s = n;
            }
        }
        serde_json::Value::Array(a) => a.iter_mut().for_each(mask_value),
        serde_json::Value::Object(o) => o.iter_mut().for_each(|(_, x)| mask_value(x)),
        _ => {}
    }
}

/// LLM 响应工具入参反掩码（历史/执行侧见原文，LLM 侧只见 token）。
pub fn unmask_tool_calls(mut tcs: Vec<crate::llm::ToolCall>) -> Vec<crate::llm::ToolCall> {
    for tc in tcs.iter_mut() {
        unmask_value(&mut tc.arguments);
    }
    tcs
}

/// LLM 响应整体反掩码（文本 + 工具入参）。
pub fn unmask_response(mut r: crate::llm::LlmResponse) -> crate::llm::LlmResponse {
    if let Some(u) = unmask_text(&r.text) {
        r.text = u;
    }
    r.tool_calls = unmask_tool_calls(r.tool_calls);
    r
}

/// 递归反掩码 JSON 值中的字符串（工具入参还原用；键不动）。
pub fn unmask_value(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::String(s) => {
            if let Some(n) = unmask_text(s) {
                *s = n;
            }
        }
        serde_json::Value::Array(a) => a.iter_mut().for_each(unmask_value),
        serde_json::Value::Object(o) => o.iter_mut().for_each(|(_, x)| unmask_value(x)),
        _ => {}
    }
}

/// 流式反掩码：跨 chunk 的 token 可能被切断，保留「是某 token 真前缀」的尾部
/// 待下一轮拼接（office_proxy 同款问题的 Rust 加固版）。
pub struct StreamUnmasker {
    carry: String,
}

impl StreamUnmasker {
    pub fn new() -> Self {
        Self { carry: String::new() }
    }
    /// 测试接缝：与 `push` 同一实现，映射表与 disabled 状态由参数注入
    /// （`push` 在取 STATE 锁之前先探测 disabled 再传入）。
    fn push_with_map(
        &mut self,
        chunk: &str,
        map: &BTreeMap<String, String>,
        disabled: bool,
    ) -> String {
        if chunk.is_empty() {
            return String::new();
        }
        self.carry.push_str(chunk);
        let mut s = std::mem::take(&mut self.carry);
        if !disabled {
            if let Some(u) = unmask_with_map(map, &s, false) {
                s = u;
            }
        }
        // 尾部 holdback：s 的某后缀是已知 token 的真前缀 → 留待下轮
        let hold_chars = {
            let mut best = 0usize;
            for tok in map.values() {
                let tc: Vec<char> = tok.chars().collect();
                for k in (1..tc.len()).rev() {
                    if k <= best {
                        break;
                    }
                    let prefix: String = tc[..k].iter().collect();
                    if s.ends_with(&prefix) {
                        best = k;
                        break;
                    }
                }
            }
            best
        };
        if hold_chars > 0 {
            let total = s.chars().count();
            let cut_byte = s
                .char_indices()
                .nth(total - hold_chars)
                .map(|(b, _)| b)
                .unwrap_or(s.len());
            self.carry = s[cut_byte..].to_string();
            s.truncate(cut_byte);
        }
        s
    }
    pub fn push(&mut self, chunk: &str) -> String {
        if chunk.is_empty() {
            return String::new();
        }
        let disabled = disabled();
        let guard = STATE.lock().unwrap_or_else(|p| p.into_inner());
        self.push_with_map(chunk, &guard.map, disabled)
    }
    /// 测试接缝：与 `flush` 同一实现，映射表与 disabled 状态由参数注入
    /// （`flush` 在取 STATE 锁之前先探测 disabled 再传入）。
    fn flush_with_map(&mut self, map: &BTreeMap<String, String>, disabled: bool) -> String {
        let s = std::mem::take(&mut self.carry);
        if disabled {
            return s;
        }
        unmask_with_map(map, &s, true).unwrap_or(s)
    }
    pub fn flush(&mut self) -> String {
        let disabled = disabled();
        let guard = STATE.lock().unwrap_or_else(|p| p.into_inner());
        self.flush_with_map(&guard.map, disabled)
    }
}

impl Default for StreamUnmasker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Once;

    /// 测试环境隔离（ocr 修复）：映射写穿与临时字典均指向 %TEMP% 专用目录——
    /// 此前 cargo test 会把测试语料写进生产路径 D:\pfaix_agents\...\pfaix_mask_map.json，
    /// 且 roundtrip 用例依赖机器上真实 ~/.pfaix_org_dict.json（非自包含）。
    static ENV_INIT: Once = Once::new();

    fn init_env() {
        ENV_INIT.call_once(|| {
            let dir = std::env::temp_dir().join("agent_core_privacy_tests");
            let _ = std::fs::create_dir_all(&dir);
            let map = dir.join("mask_map.json");
            let _ = std::fs::remove_file(&map);
            std::env::set_var("AGENTCORE_MASK_FILE", &map);
            let dict = dir.join("org_dict.json");
            let _ = std::fs::write(
                &dict,
                "[\"[scrub-hist-4]\",\"[scrub-org-23]\",\"[scrub-hist-5]\",\"[scrub-hist-9]\",\"[scrub-hist-11]\",\"[scrub-hist-6]\"]",
            );
            std::env::set_var("AGENTCORE_ORG_DICT", &dict);
        });
    }

    fn mask(s: &str) -> String {
        init_env();
        mask_text(s).unwrap_or_else(|| s.to_string())
    }

    #[test]
    fn plate_variants() {
        for p in ["苏E12345", "苏ED1234", "苏E123456", "苏E·1A2B3", "苏E·12345", "苏A.D1234", "沪C•2B345", "皖P・D6789"] {
            let out = mask(&format!("前缀{}后缀", p));
            assert!(!out.contains(p), "{} 应被掩码，got {}", p, out);
            assert!(out.contains("「车牌"), "got {}", out);
        }
        // 不误伤：双分隔/超短
        for s in ["苏E··12345", "苏E123"] {
            assert_eq!(mask(s), s, "{} 不应命中", s);
        }
    }

    #[test]
    fn phone_variants() {
        for p in ["[scrub-map-1]", "+86[scrub-map-1]", "86[scrub-map-1]"] {
            let out = mask(&format!("联系{}即可", p));
            assert!(!out.contains(p), "{} 应被掩码，got {}", p, out);
        }
        // 长串不误伤
        assert_eq!(mask("单号1234567890123件"), "单号1234567890123件");
    }

    #[test]
    fn idcard_variants() {
        for p in ["320581199001011234", "32058119900101123X", "32058119900101123x"] {
            let out = mask(p);
            assert!(!out.contains(p), "got {}", out);
            assert!(out.contains("「证件"), "got {}", out);
        }
    }

    #[test]
    fn org_suffix_and_roundtrip() {
        let out = mask("[scrub-hist-2]进场");
        assert!(out.contains("「公司"), "got {}", out);
        // roundtrip：mask 后 unmask 应还原原文
        let src = "苏E·1A2B3 [scrub-hist-4] +86[scrub-map-1] 32058119900101123X [scrub-org-17] 吨位23.5";
        let m = mask(src);
        let back = unmask_text(&m).unwrap_or_else(|| m.clone());
        assert_eq!(back, src, "roundtrip 失败: {}", m);
    }

    #[test]
    fn stream_unmasker_handles_split_token() {
        // 构造已知映射：掩一个车牌得到 token（形如「车牌N」）
        let tok = mask("苏E99999");
        assert!(tok.starts_with('「') && tok.ends_with('」'), "got {}", tok);
        // 按字符边界从中间切断（「车牌 / N」）
        let tc: Vec<char> = tok.chars().collect();
        let half = tc.len() / 2;
        let a: String = tc[..half].iter().collect();
        let b: String = tc[half..].iter().collect();
        let mut u = StreamUnmasker::new();
        let out1 = u.push(&a);
        let out2 = u.push(&b);
        let out3 = u.push("，今日进场。");
        let joined = format!("{}{}{}", out1, out2, out3);
        assert!(joined.contains("苏E99999"), "流式还原失败: {}", joined);
        assert!(!joined.contains(&tok), "token 未被还原: {}", joined);
    }

    #[test]
    fn unmask_value_recursive() {
        let tok = mask("苏E88888");
        let mut v = serde_json::json!({"plate": tok, "nested": {"list": [tok]}});
        unmask_value(&mut v);
        assert_eq!(v["plate"], "苏E88888");
        assert_eq!(v["nested"]["list"][0], "苏E88888");
    }

    fn local_map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(real, tok)| (real.to_string(), tok.to_string()))
            .collect()
    }

    fn unmask_in(map: &BTreeMap<String, String>, s: &str) -> String {
        unmask_with_map(map, s, true).unwrap_or_else(|| s.to_string())
    }

    #[test]
    fn unmask_tolerates_bracket_variants_and_bare_plate_form() {
        let map = local_map(&[("苏B12345", "「车牌137」")]);
        // 既有行为保留：书名号整串还原
        assert_eq!(unmask_in(&map, "「车牌137」"), "苏B12345");
        // 方括号写法互认（任意位置）
        assert_eq!(unmask_in(&map, "[车牌137]"), "苏B12345");
        assert_eq!(
            unmask_in(&map, "车牌：[车牌137] 进场"),
            "车牌：苏B12345 进场"
        );
        // 裸车牌写法在句中还原
        assert_eq!(unmask_in(&map, "车牌：车牌137"), "车牌：苏B12345");
        // 裸车牌前后紧贴 ASCII 数字时不还原
        assert_eq!(unmask_in(&map, "1车牌137"), "1车牌137");
        assert_eq!(unmask_in(&map, "车牌1378"), "车牌1378");
        assert_eq!(unmask_in(&map, "2车牌1379"), "2车牌1379");
    }

    #[test]
    fn unmask_longest_token_wins_and_respects_digit_boundaries() {
        let map = local_map(&[
            ("苏B11111", "「车牌13」"),
            ("苏B22222", "「车牌137」"),
        ]);
        assert_eq!(unmask_in(&map, "车牌137"), "苏B22222");
        assert_eq!(unmask_in(&map, "车牌13"), "苏B11111");
        // 只有短 token 时，不误吃更长数字的前缀
        let map13 = local_map(&[("苏B11111", "「车牌13」")]);
        assert_eq!(unmask_in(&map13, "车牌137"), "车牌137");
    }

    #[test]
    fn unmask_non_plate_bare_only_when_whole_trimmed_string() {
        let map = local_map(&[
            ("示例环境科技有限公司", "「公司1」"),
            ("示例环境", "「公司12」"),
            ("测试手机号", "「手机1」"),
            ("测试证件号", "「证件1」"),
        ]);
        assert_eq!(unmask_in(&map, "公司12点来"), "公司12点来");
        assert_eq!(unmask_in(&map, "手机1个"), "手机1个");
        assert_eq!(unmask_in(&map, "公司1"), "示例环境科技有限公司");
        assert_eq!(unmask_in(&map, "手机1"), "测试手机号");
        assert_eq!(unmask_in(&map, "[公司12]"), "示例环境");
        assert_eq!(unmask_in(&map, "「公司12」"), "示例环境");
    }

    #[test]
    fn unmask_bare_flag_controls_bare_forms_but_not_brackets() {
        let map = local_map(&[
            ("苏B11111", "「车牌13」"),
            ("苏B22222", "「车牌137」"),
            ("示例环境科技有限公司", "「公司1」"),
        ]);
        assert_eq!(unmask_with_map(&map, "车牌13", false), None);
        assert_eq!(
            unmask_with_map(&map, "车牌137", true),
            Some("苏B22222".to_string())
        );
        assert_eq!(
            unmask_with_map(&map, "[车牌137]", false),
            Some("苏B22222".to_string())
        );
        assert_eq!(unmask_with_map(&map, "[车牌13", false), None);
        assert_eq!(unmask_with_map(&map, "公司1", false), None);
        assert_eq!(
            unmask_with_map(&map, "公司1", true),
            Some("示例环境科技有限公司".to_string())
        );
    }

    #[test]
    fn stream_push_skips_bare_rules_while_flush_applies_them() {
        let map = local_map(&[
            ("苏B11111", "「车牌13」"),
            ("苏B22222", "「车牌137」"),
        ]);
        // push 路径半截裸写法不得按「车牌13」误还原成另一辆车
        let mut u = StreamUnmasker::new();
        assert_eq!(u.push_with_map("车牌13", &map, false), "车牌13");
        // 闭合方括号 token 在 push 路径照常还原
        let mut u2 = StreamUnmasker::new();
        assert_eq!(u2.push_with_map("[车牌137]", &map, false), "苏B22222");
        // flush 路径（bare = true）可做裸写法还原
        let mut u3 = StreamUnmasker {
            carry: "车牌137".to_string(),
        };
        assert_eq!(u3.flush_with_map(&map, false), "苏B22222");
        let company_map = local_map(&[("示例环境科技有限公司", "「公司1」")]);
        let mut u4 = StreamUnmasker {
            carry: "公司1".to_string(),
        };
        assert_eq!(
            u4.flush_with_map(&company_map, false),
            "示例环境科技有限公司"
        );
    }

    #[test]
    fn stream_seams_respect_disabled_flag() {
        let map = local_map(&[("苏B22222", "「车牌137」")]);
        // disabled=true：push/flush 都不得做任何还原
        let mut u = StreamUnmasker::new();
        assert_eq!(u.push_with_map("「车牌137」", &map, true), "「车牌137」");
        let mut u2 = StreamUnmasker {
            carry: "「车牌137」".to_string(),
        };
        assert_eq!(u2.flush_with_map(&map, true), "「车牌137」");
        // disabled=false：正常还原
        let mut u3 = StreamUnmasker::new();
        assert_eq!(u3.push_with_map("「车牌137」", &map, false), "苏B22222");
    }

    #[test]
    fn unmask_bracket_forms_multiple_occurrences() {
        let map = local_map(&[("苏B12345", "「车牌137」")]);
        assert_eq!(
            unmask_in(&map, "「车牌137」与[车牌137]"),
            "苏B12345与苏B12345"
        );
    }

    #[test]
    fn is_plate_boundaries() {
        // 31 个省份逐个通过
        assert_eq!(PROVINCES.chars().count(), 31);
        for p in PROVINCES.chars() {
            let s = format!("{p}A12345");
            assert!(is_plate(&s), "{s} 应通过");
        }
        // 字母位含 I/O、全角数字、内部空白、多余字符、4/7 位均不通过
        assert!(!is_plate("苏I12345"));
        assert!(!is_plate("苏O12345"));
        assert!(!is_plate("苏B１２３４５"));
        assert!(is_plate("苏B·12345"));
        assert!(is_plate("苏b12345"));
        assert!(!is_plate("苏B 12345"));
        assert!(!is_plate("x苏B12345"));
        assert!(!is_plate("苏B12345#"));
        assert!(!is_plate("苏B1234"));
        assert!(!is_plate("苏B1234567"));
    }

    #[test]
    fn new_province_plates_mask_unmask_bracket_and_bare_forms() {
        for (province, plate) in [("晋", "晋A12345"), ("琼", "琼B12345"), ("蒙", "蒙C123456")] {
            let src = format!("车辆{}进场签到", plate);
            // 脱敏
            let masked = mask(&src);
            assert!(!masked.contains(plate), "{province} 车牌未脱敏: {masked}");
            assert!(masked.contains("「车牌"), "{province} 缺占位符: {masked}");
            // 反掩码
            let back = unmask_text(&masked).unwrap_or_else(|| masked.clone());
            assert_eq!(back, src, "{province} 反掩码还原失败: {masked}");

            // 括号互认（「」/[  ]）+ 裸写法容错（本地映射隔离）
            let map = local_map(&[(plate, "「车牌137」")]);
            assert_eq!(unmask_in(&map, "「车牌137」"), plate);
            assert_eq!(unmask_in(&map, "[车牌137]"), plate);
            assert_eq!(unmask_in(&map, "车牌：车牌137"), format!("车牌：{}", plate));
        }
    }

    #[test]
    fn recognition_and_validation_province_sets_match() {
        use std::collections::BTreeSet;
        const ALL_31: &str = "京津沪渝冀豫云辽黑吉苏浙皖闽赣鲁湘鄂粤桂川贵藏陕甘青宁新晋琼蒙";
        let recognize: BTreeSet<char> = PROVINCES.chars().collect();
        let validate: BTreeSet<char> = ALL_31
            .chars()
            .filter(|p| is_plate(&format!("{}A12345", p)))
            .collect();
        assert_eq!(recognize, validate, "识别与校验省份集合应完全一致");
        assert_eq!(recognize, ALL_31.chars().collect::<BTreeSet<char>>());
    }

    #[test]
    fn mask_map_default_path_in_test_build_is_temp_not_production() {
        if let Ok(v) = std::env::var("AGENTCORE_MASK_FILE") {
            if !v.trim().is_empty() {
                eprintln!(
                    "skip mask_map_default_path_in_test_build_is_temp_not_production: AGENTCORE_MASK_FILE 已设置"
                );
                return;
            }
        }
        let path = mask_map_path();
        let rendered = path.to_string_lossy().to_string();
        let expected = std::env::temp_dir()
            .join("agent_core_privacy_tests")
            .join("mask_map.json");
        let lower = rendered.to_ascii_lowercase();
        assert_eq!(
            path, expected,
            "测试构建默认 mask_map 路径应为临时目录路径，got: {rendered}"
        );
        assert!(
            path.starts_with(std::env::temp_dir()),
            "默认 mask_map 路径应在临时目录下，got: {rendered}"
        );
        assert!(
            !lower.starts_with("d:\\"),
            "默认 mask_map 路径不应以 D:\\ 开头，got: {rendered}"
        );
        assert!(
            !lower.contains("pfaix_agents"),
            "默认 mask_map 路径不应包含 pfaix_agents，got: {rendered}"
        );
    }

    #[test]
    fn mask_text_without_init_env_writes_default_map_into_temp() {
        // 不调用 init_env：模拟其他模块单元测试直接走默认路径。
        let out = mask_text("苏B12345");
        assert!(out.is_some(), "合成车牌应被脱敏");
        let map_path = std::env::temp_dir()
            .join("agent_core_privacy_tests")
            .join("mask_map.json");
        // 与其他测试并行时 init_env 的 Once 可能恰好重置文件，短暂轮询等落盘稳定。
        let mut last = String::new();
        let mut found = false;
        for _ in 0..100 {
            if let Ok(body) = std::fs::read_to_string(&map_path) {
                last = body;
                if last.contains("苏B12345") {
                    found = true;
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            found,
            "临时目录 mask_map.json 应含合成车牌条目: {}; last={}",
            map_path.display(),
            last
        );
    }

    #[test]
    fn debug_default_mask_path_is_temp_not_production() {
        let path = debug_default_mask_path();
        let rendered = path.to_string_lossy().to_string();
        let lower = rendered.to_ascii_lowercase();
        assert!(
            path.starts_with(std::env::temp_dir()),
            "默认 mask_map 路径应在临时目录下，got: {rendered}"
        );
        assert!(
            !lower.starts_with("d:\\"),
            "默认 mask_map 路径不应以 D:\\ 开头，got: {rendered}"
        );
        assert!(
            !lower.contains("pfaix_agents"),
            "默认 mask_map 路径不应包含 pfaix_agents，got: {rendered}"
        );
    }
}
