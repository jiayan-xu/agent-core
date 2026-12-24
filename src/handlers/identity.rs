//! 身份 handler（从 src/main.rs 拆出，P6 重构）。
//!
//! 承载：register / register_user / login / documents_archive / agent_repair + 清洗辅助。
//! 纯搬移 + `pub(crate)` 可见性，零行为变更。

use std::sync::Arc;

use axum::extract::State;
use axum::response::IntoResponse;
use axum::Json;

use rand::Rng;
use serde::{Deserialize, Serialize};

use agent_core::agent::{AgentConfig, AgentCore, AgentIdentity};
use agent_core::audit::AuditLogger;
use agent_core::boundary::PermissionLevel;
use agent_core::checkpoint::CheckpointStore;
use agent_core::harness::HarnessStore;
use agent_core::llm::{LlmConfig, LlmProvider};
use agent_core::metrics::MetricsRegistry;
use agent_core::resources::SharedResourceSnapshot;
use crate::auth::authenticate;
use crate::config::{env_memoria_admin_key, env_memoria_jarvis_badge, extract_register_badge, memoria_proxy_client, Config};
use crate::state::AppState;


#[derive(Deserialize)]
pub(crate) struct RegisterRequest {
    name: String,
    department: String,
    /// 请求兼容字段：保留反序列化但不再写入注册审计 detail。
    #[allow(dead_code)]
    company: String,
    #[serde(default)]
    project: String,
    #[serde(default)]
    div: String,
    /// 展示用中文姓名；不进 agent_id / namespace / HTTP 头。
    #[serde(default)]
    display_name: String,
    /// 展示用部门名（如「固废」）；技术部门码仍取 `department`。
    #[serde(default)]
    department_display: String,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct RegisterResponse {
    ok: bool,
    agent_id: String,
    badge_token: String,
    namespace: String,
    error: Option<String>,
}

/// 个人账号注册（本地账密）—— user_id + password → 代理转发到 Memoria register_user。
/// 财务机等分发端连不到内网 Memoria，注册/登录必须经 agent-core 代理。
#[derive(Deserialize)]
pub(crate) struct RegisterUserRequest {
    user_id: String,
    password: String,
    #[serde(default)]
    display_name: String,
    /// 管理/HR 预置的命名空间（部门/项目级）。仅当携带合法 admin_key 时才生效，
    /// 否则忽略并回退到默认 org 根——防止普通自助注册自我提权到任意部门/项目。
    #[serde(default)]
    namespace: String,
    #[serde(default)]
    admin_key: String,
}
#[derive(Deserialize)]
pub(crate) struct LoginRequest {
    user_id: String,
    password: String,
}
#[derive(Serialize)]
pub(crate) struct LoginResponse {
    ok: bool,
    user_id: String,
    display_name: String,
    badge_token: String,
    namespace: String,
    error: Option<String>,
}

/// user_id 严格清洗：作为 agent_id 会进入 HTTP 头与 session_id，必须 ASCII 安全。
/// 仅保留字母/数字/下划线/连字符/点，避免破坏头部或命名空间层级。
pub(crate) fn sanitize_user_id(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
        .collect::<String>()
        .trim()
        .to_string()
}

/// 命名空间分段白名单清洗：仅保留字母/数字/中文/下划线/连字符，
/// 防止 '/' 或控制字符破坏 org/.../dept/... 的层级路径（R5）
pub(crate) fn sanitize_ns_segment(s: &str) -> String {
    s.chars()
        .filter(|c| {
            c.is_alphanumeric()
                || *c == '_'
                || *c == '-'
                || ((*c as u32) >= 0x4e00 && (*c as u32) <= 0x9fff)
        })
        .collect::<String>()
        .trim()
        .to_string()
}

/// 部门段规范化：中文部门名（Onboarding 直传）与历史漂移 slug → 唯一 canonical slug。
///
/// 背景（2026-11-16 注册表治理）：客户端三代演变迁移——
///   gufei（项目码误用）→ engineering/yunxing（英文）→ operation（另一英文）
/// 且现行 PFAiX onboarding 直传中文部门名（如「运行部」），服务端无映射时会产生
/// dept/运行部 第三种变体，部门可见性（dept_registry 精确匹配）随之碎裂。
/// 修复：服务端单点收口——handle_register / handle_agent_repair 构造 ns 前统一过本表。
/// 未知值：保持原样回传（fail-open）+ warn 日志，不阻断注册。
pub(crate) fn canonicalize_dept(s: &str) -> String {
    let t = s.trim();
    let mapped = match t {
        // 现行客户端（Onboarding 下拉直传中文）
        "工程部" => Some("engineering"),
        "运行部" => Some("yunxing"),
        "环保部" => Some("huanbao"),
        "检修部" => Some("jianxiu"),
        "采购部" => Some("caigou"),
        "财务部" => Some("caiwu"),
        "综合办" => Some("zongheb"),
        "安办" => Some("anban"),
        // 历史漂移 slug 归一（曾由旧版客户端发出）
        "operation" => Some("yunxing"),
        _ => None,
    };
    match mapped {
        Some(slug) => slug.to_string(),
        None => {
            if !t.is_empty() && !t.is_ascii() {
                tracing::warn!(target: "identity.register", dept = %t, "未知中文部门名，未映射直接使用（dept ns 可能碎裂，请补映射表）");
            }
            t.to_string()
        }
    }
}

/// 协作展示名：纯姓名（2026-09-08 改）。
///
/// 历史：曾拼「{部门展示}部{姓名}」写入 display_name。但通讯录、私信、会议名单等
/// 展示位均已有独立部门字段/列，前缀造成「工程部徐凯 + 工程部」重复，且同一人
/// 新旧身份（徐佳琰 / 工程部徐佳琰）因展示名不同而去重失效。
/// 部门信息仍完整保留在 namespace(dept/) 与 department_display 字段，不再进展示名。
/// 仅用于 display_name，绝不进入 agent_id / namespace / HTTP 头。
pub(crate) fn agent_display_name(_dept_display: &str, name_display: &str, fallback: &str) -> String {
    let name = name_display.trim();
    if name.is_empty() {
        fallback.to_string()
    } else {
        name.to_string()
    }
}

/// 调用者 allowed_ns 是否覆盖目标 ns（与 Memoria check_ns_access 同逻辑）
pub(crate) fn caller_ns_covers(allowed: &[String], target: &str) -> bool {
    if allowed.iter().any(|n| n == "*") {
        return true;
    }
    allowed.iter().any(|ns| {
        ns == target
            || target.starts_with(&format!("{}/", ns))
            || ns.starts_with(&format!("{}/", target))
    })
}

#[derive(Deserialize)]
pub(crate) struct ArchiveDocumentRequest {
    /// 本机绝对路径（PFAiX 对话栏附件）；须位于附件白名单目录内（见 pfaix_attach_dir）
    path: String,
    #[serde(default)]
    filename: String,
    /// 默认固废部门共享 ns
    #[serde(default)]
    namespace: String,
}

/// 附件归档白名单根（P1-2 修复，2026-11-23 全量审查）：PFAiX 对话栏附件先落此目录，
/// /api/documents/archive 仅允许读取其中文件。默认运行目录下 `attach/`，
/// 可用 PFAIX_ATTACH_DIR 覆盖（与 handlers/system.rs PFAIX_PAGES_DIR 同款 env 覆盖模式）。
pub(crate) fn pfaix_attach_dir() -> std::path::PathBuf {
    std::env::var("PFAIX_ATTACH_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| {
            std::env::current_dir()
                .unwrap_or_default()
                .join("attach")
        })
}

/// P1-2 纵深防御（2026-11-23）：敏感路径硬拒——即便白名单根被误配到敏感目录，
/// 也绝不读取密钥目录（.svc-secrets）与脱敏映射目录（pfaix_agents）。
/// 归一化分隔符与小写后子串匹配，覆盖 `\` / `/` 与大小写变体（Windows 路径
/// 大小写不敏感，canonicalize 保留原大小写，故必须归一后比较）。
pub(crate) fn is_sensitive_archive_path(p: &std::path::Path) -> bool {
    let norm = p.to_string_lossy().replace('\\', "/").to_lowercase();
    norm.contains(".svc-secrets") || norm.contains("pfaix_agents")
}

/// P1-2 白名单单点判定（可单测）：绝对路径 → canonicalize 归一（防符号链接 /
/// 8.3 短名 / `..` 绕过）→ 必须落在白名单根内（`Path::starts_with` 按组件比较，
/// 兄弟目录如 `attach_evil` 不会误命中 `attach`）。错误码：
/// - `abs`：非绝对路径
/// - `missing`：白名单根或目标不存在（统一报错，防差异探测）
/// - `outside`：目标在白名单外
pub(crate) fn resolve_archive_path(
    root: &std::path::Path,
    raw: &str,
) -> Result<std::path::PathBuf, &'static str> {
    let p = std::path::Path::new(raw);
    if !p.is_absolute() {
        return Err("abs");
    }
    let (Ok(root_canon), Ok(p_canon)) = (std::fs::canonicalize(root), std::fs::canonicalize(p))
    else {
        return Err("missing");
    };
    if !p_canon.starts_with(&root_canon) {
        return Err("outside");
    }
    Ok(p_canon)
}

/// PFAiX 对话栏 → 部门共享文档归档：读本机文件，转发 Memoria `POST /api/documents`
pub(crate) async fn handle_documents_archive(
    State(st): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<ArchiveDocumentRequest>,
) -> axum::response::Response {
    // allowed_ns（enrich 后）不参与本 handler 的授权判定——写闸用 ns_cache 原始授予
    let (agent_id, _allowed_ns, _) = match authenticate(&headers, &st).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let agent_key = headers
        .get("x-agent-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if agent_key.is_empty() {
        return (
            axum::http::StatusCode::UNAUTHORIZED,
            axum::Json(serde_json::json!({"error": "缺少 X-Agent-Key"})),
        )
            .into_response();
    }

    let path = req.path.trim();
    if path.is_empty() {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({"error": "path 不能为空"})),
        )
            .into_response();
    }
    // P1-2 修复（2026-11-23 全量审查）：此前仅要求「绝对路径存在」且扩展名校验作用在
    // 请求体 filename（客户端任意传），任意认证 agent 可令 SYSTEM 权限服务读取本机
    // 任意文件（如 ~/.svc-secrets 密钥）并转发出去。现改为：
    //   1) 附件白名单目录（PFAIX_ATTACH_DIR，默认运行目录 attach/）内才可读；
    //   2) canonicalize 归一（防符号链接 / 8.3 短名 / .. 绕过，目录不存在与文件不存在
    //      统一报错避免差异探测）；
    //   3) 敏感路径黑名单硬拒（纵深防御，见 is_sensitive_archive_path）；
    //   4) 扩展名以真实文件 p.extension() 为准（不再信任客户端 filename）。
    let root = pfaix_attach_dir();
    let p = match resolve_archive_path(&root, path) {
        Ok(p) => p,
        Err("abs") => {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({"error": "path 须为绝对文件路径"})),
            )
                .into_response();
        }
        Err("missing") => {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({
                    "error": format!(
                        "path 须为附件白名单目录内已存在的文件（白名单目录：{}；目录不存在或文件不存在均会报此错）",
                        root.display()
                    )
                })),
            )
                .into_response();
        }
        Err("outside") => {
            return (
                axum::http::StatusCode::FORBIDDEN,
                axum::Json(serde_json::json!({
                    "error": format!("path 须位于附件白名单目录内（白名单目录：{}）", root.display())
                })),
            )
                .into_response();
        }
        Err(_) => unreachable!("resolve_archive_path 错误码收敛于 abs|missing|outside"),
    };
    if is_sensitive_archive_path(&p) {
        return (
            axum::http::StatusCode::FORBIDDEN,
            axum::Json(serde_json::json!({"error": "path 命中敏感路径黑名单"})),
        )
            .into_response();
    }

    let filename = if req.filename.trim().is_empty() {
        p.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("upload.bin")
            .to_string()
    } else {
        req.filename.trim().to_string()
    };
    // 扩展名以真实文件为准（此前作用在客户端可任意传的 filename 上，形同虚设）
    let ext = p
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !matches!(ext.as_str(), "pdf" | "docx" | "xlsx" | "xls") {
        return (
            axum::http::StatusCode::UNSUPPORTED_MEDIA_TYPE,
            axum::Json(serde_json::json!({"error": "仅支持 .pdf / .docx / .xlsx / .xls"})),
        )
            .into_response();
    }

    let namespace = if req.namespace.trim().is_empty() {
        "org/cs-pufa-2nd-thermal/dept/engineering/proj/gufei".to_string()
    } else {
        req.namespace.trim().to_string()
    };
    // OCR 复审 medium（2026-11-23）：写闸与 feedback / collab_send 同口径（P1-1b）——
    // 取 ns_cache 中 Memoria 原始授予，ns_grants_access 仅放行 ==/子级（无祖先方向）。
    // 此前用 authenticate 返回的 enrich 后 allowed_ns + 对称的 caller_ns_covers：
    // enrich 注入的部门工具包 ns 会让本闸对整个 org/… 子树恒过，与 state.rs
    // 「enrich 后 ns 不得作写授权」的契约矛盾（本端点上传用调用方自己的 key，
    // Memoria 服务端校验仍是最终权威，故影响面有界，但本地闸形同虚设）。
    // 缓存缺失 fail-closed。
    let write_grants = {
        let cache = st.ns_cache.lock().await;
        cache.get(&agent_id).map(|e| e.raw_ns.clone())
    }
    .unwrap_or_default();
    if !agent_core::namespace::ns_grants_access(&write_grants, &namespace) {
        return (
            axum::http::StatusCode::FORBIDDEN,
            axum::Json(serde_json::json!({
                "error": format!("无权限写入命名空间 {namespace}")
            })),
        )
            .into_response();
    }

    // OCR 复审 high（2026-11-23）：TOCTOU——此前 resolve_archive_path 校验 canonical
    // 路径后，又用 std::fs::read / metadata 重新打开；附件目录写者可在校验与读取
    // 之间把文件换成指向 ~/.svc-secrets 的符号链接，SYSTEM 服务即读出白名单外目标
    // （且绕过 is_sensitive_archive_path，它校验的是换链前路径）。改为：以 no-follow
    // 语义打开一次（Windows FILE_FLAG_OPEN_REPARSE_POINT 打开链接本身而非目标，
    // 普通文件不受影响），大小与内容都取自同一句柄——换链发生在打开之后对本次
    // 读取无效；再以重解析点属性兜底硬拒。
    use std::io::Read as _;
    let mut file = {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000 (open the link, do not follow)
            opts.custom_flags(0x0020_0000);
        }
        match opts.open(&p) {
            Ok(f) => f,
            Err(e) => {
                return (
                    axum::http::StatusCode::BAD_REQUEST,
                    axum::Json(serde_json::json!({"error": format!("无法打开文件: {e}")})),
                )
                    .into_response();
            }
        }
    };
    const MAX: u64 = 20 * 1024 * 1024;
    // 大小与读取同源（同一句柄，避免二次打开）
    let meta = match file.metadata() {
        Ok(m) => m,
        Err(e) => {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({"error": format!("无法读取文件: {e}")})),
            )
                .into_response();
        }
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // FILE_ATTRIBUTE_REPARSE_POINT = 0x400：句柄落在链接本身时读取前硬拒——
        // 纵深防御，不依赖单个 open flag 的行为差异
        if meta.file_attributes() & 0x0400 != 0 {
            return (
                axum::http::StatusCode::FORBIDDEN,
                axum::Json(serde_json::json!({"error": "拒绝符号链接 / 重解析点文件"})),
            )
                .into_response();
        }
    }
    if meta.len() > MAX {
        return (
            axum::http::StatusCode::PAYLOAD_TOO_LARGE,
            axum::Json(serde_json::json!({"error": "文件过大（上限 20 MiB）"})),
        )
            .into_response();
    }
    let mut bytes = Vec::new();
    if let Err(e) = std::io::Read::take(&mut file, MAX).read_to_end(&mut bytes) {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({"error": format!("读文件失败: {e}")})),
        )
            .into_response();
    }

    let server = { st.config.lock().await.server.clone() };
    let mime = match ext.as_str() {
        "pdf" => "application/pdf",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        _ => "application/vnd.ms-excel",
    };
    let part = match reqwest::multipart::Part::bytes(bytes)
        .file_name(filename.clone())
        .mime_str(mime)
    {
        Ok(p) => p,
        Err(e) => {
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(serde_json::json!({"error": format!("构造上传部件失败: {e}")})),
            )
                .into_response();
        }
    };
    let form = reqwest::multipart::Form::new()
        .text("namespace", namespace.clone())
        .part("file", part);

    let client = reqwest::Client::new();
    let url = format!("{}/api/documents", server.trim_end_matches('/'));
    match client
        .post(&url)
        .header("X-Agent-Id", &agent_id)
        .header("X-Agent-Key", &agent_key)
        .multipart(form)
        .send()
        .await
    {
        Ok(resp) => {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            let code = axum::http::StatusCode::from_u16(status.as_u16())
                .unwrap_or(axum::http::StatusCode::BAD_GATEWAY);
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                (code, axum::Json(v)).into_response()
            } else {
                (
                    code,
                    axum::Json(serde_json::json!({
                        "error": if body.is_empty() { status.to_string() } else { body }
                    })),
                )
                    .into_response()
            }
        }
        Err(e) => (
            axum::http::StatusCode::BAD_GATEWAY,
            axum::Json(serde_json::json!({
                "error": format!("转发 Memoria 失败: {e}")
            })),
        )
            .into_response(),
    }
}

/// 注册入口的存在性预检：用管理客户端直接调 memoria 的 agent_list，
/// 在返回列表里按 agent_id 精确匹配。
///
/// 不走 `crate::auth::dept_registry` 的缓存：其 TTL 为 300 秒且刷新失败会
/// 退回旧快照，两样都会漏判刚注册的身份。每次预检直接调一次 agent_list。
/// status 不是 ok，或取不到 agents 数组，或任一 agent 行不是对象 /
/// 缺字符串 `agent_id`，一律 Err（解析不了绝不算不存在）。任一行畸形即
/// 整体 Err：代价是他人脏行会让入职通道整体 503，但宁可拦截，不可漏判。
pub(crate) async fn memoria_agent_exists(
    st: &Arc<AppState>,
    agent_id: &str,
    admin_key: &str,
) -> Result<bool, String> {
    let (server, cfg_admin) = {
        let cfg = st.config.lock().await;
        (cfg.server.clone(), cfg.memoria_admin_key.clone())
    };
    let client = memoria_proxy_client(&server, &cfg_admin);
    // 与 register_agent 对齐鉴权面：memoria 侧 agent_list 读 args.admin_key
    // 做 body key 兜底，不传则密钥漂移时预检恒 Err、入职通道整体死亡。
    let v = client
        .call_json("agent_list", &serde_json::json!({"admin_key": admin_key}))
        .await
        .map_err(|e| format!("agent_list 调用失败: {e}"))?;
    if v.get("status").and_then(|s| s.as_str()) != Some("ok") {
        return Err("agent_list 响应 status 非 ok".to_string());
    }
    let agents = v
        .get("agents")
        .and_then(|a| a.as_array())
        .ok_or_else(|| "agent_list 响应缺少 agents 数组".to_string())?;
    // 任一行不是对象、或缺字符串 agent_id，即整体 Err：宁可拦截，不可漏判。
    // 空串 agent_id 仍算字符串，不在此处判空（目标 id 恒非空，永不匹配）。
    if let Some(bad_idx) = agents.iter().position(|a| {
        !a.is_object() || a.get("agent_id").and_then(|x| x.as_str()).is_none()
    }) {
        // 只进审计、不回客户端，带上规模与位置便于运维定位脏行。
        return Err(format!(
            "agent_list 响应含畸形 agent 行：总行数={}，首个不合法下标={}",
            agents.len(),
            bad_idx
        ));
    }
    Ok(agents.iter().any(|a| {
        a.get("agent_id").and_then(|x| x.as_str()) == Some(agent_id)
    }))
}

pub(crate) async fn handle_register(
    State(st): State<Arc<AppState>>,
    // 对端地址：取不到时（未配 ConnectInfo / 单测直调）落「未知来源」桶。
    // 用 Option<Extension<ConnectInfo<_>>>：axum 0.8 的 Option 提取器只认
    // 实现了 OptionalFromRequestParts 的内层类型，ConnectInfo 没有、Extension 有。
    connect: Option<
        axum::extract::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>,
    >,
    Json(req): Json<RegisterRequest>,
) -> axum::response::Response {
    // 公司名为固定常量（部署时确定），禁止客户端篡改，避免命名空间 org/ 前缀漂移。
    // P0 修复：技术命名空间必须使用 ASCII（HTTP 头与 session_id 均不接受非 ASCII），
    // 中文名「常熟浦发第二热电能源有限公司」仅作 Jan UI 展示（OnboardingScreen），不进入 agent_id/namespace。
    // 须与 agent.toml 的 mcp_source namespace org/ 前缀保持一致。
    const COMPANY: &str = "cs-pufa-2nd-thermal";
    // 命名空间分段做字符白名单清洗，避免 '/' 或特殊字符破坏层级路径（R5）
    let department = canonicalize_dept(&sanitize_ns_segment(&req.department));
    let div = sanitize_ns_segment(&req.div);
    let project = sanitize_ns_segment(&req.project);
    let name = sanitize_ns_segment(&req.name);
    if department.is_empty() || name.is_empty() {
        return Json(RegisterResponse {
            ok: false,
            agent_id: String::new(),
            badge_token: String::new(),
            namespace: String::new(),
            error: Some("部门或姓名包含非法字符".to_string()),
        }).into_response();
    }
    let agent_id = format!("{}_{}_{}", COMPANY, department, name);
    let display_name = if req.display_name.trim().is_empty() {
        name.clone()
    } else {
        req.display_name.trim().to_string()
    };
    let department_display = if req.department_display.trim().is_empty() {
        department.clone()
    } else {
        req.department_display.trim().to_string()
    };
    let memoria_display_name = agent_display_name(&department_display, &display_name, &agent_id);
    // B2 双 ns（与 /api/register_user、legacy 自动开户一致）：
    //   1) agent/{agent_id} —— 私人记忆隔离
    //   2) org/.../dept/... —— 部门/组织共享（工具可见 + 部门记忆）
    // 此前本路径只写了 org 树，漏挂私人 ns，属相对 B2 拍板的实现漂移。
    // 层级：org/{company}[/div/{div}]/dept/{department}[/proj/{project}]
    let mut org_ns = if div.is_empty() {
        format!("org/{}/dept/{}", COMPANY, department)
    } else {
        format!("org/{}/div/{}/dept/{}", COMPANY, div, department)
    };
    if !project.is_empty() {
        org_ns = format!("{}/proj/{}", org_ns, project);
    }
    let namespace = format!("agent/{},{}", agent_id, org_ns);
    // 先生成一个本地兜底 token；若 Memoria 注册成功，会用 Memoria 实际返回的 badge 覆盖（P0 修复：必须一致，否则客户端 key 与 Memoria 存值不符导致鉴权失败）
    let mut badge_token = format!("sk-{:x}", rand::thread_rng().gen::<u128>());

    // 注册到 Memoria — admin_key 作参数；MCP 身份用 jarvis/admin 配对客户端
    let cfg_admin = st.config.lock().await.memoria_admin_key.clone();
    let admin_key = env_memoria_admin_key(&cfg_admin);
    let server = {
        let cfg = st.config.lock().await;
        cfg.server.clone()
    };
    // 残余风险 1：预检与注册之间有一个很小的竞态窗口。两个请求同时注册
    // 同一个新身份时，后到的一方可能拿到先到一方的凭据。窗口是毫秒级，且
    // 要求攻击者恰好猜中别人此刻正在注册的部门与姓名。彻底的修法在 memoria
    // 侧，让 register_agent 对已存在身份返回错误。那要动 memoria 的启动
    // 自举，另案。
    //
    // 残余风险 2：预检用的 agent_list 不含归档行，真实 SQL 在
    // C:\services\memoria-open\src\mcp_server.rs 2948-2951。归档行不在
    // agent_list 里，预检看不到，register_agent 会回传库内旧值（旧 badge）。
    // 该值当前因归档被 authenticate 以 agent archived 拒绝，见
    // C:\services\memoria-open\src\auth.rs 336-337；但它是持久化的真实凭据，
    // 身份一旦恢复 active 即可直接使用，无需再取。所以这不是「当前不可用」，
    // 而是延迟生效的凭据交出：恢复归档必须紧接着轮换徽章，规程与理由见
    // docs/design/identity-recovery-runbook.md。不在单元 C 里加注册后复核，
    // 因为新身份注册后 get_allowed_ns 是否必然成功无法对线上验证，注册入口
    // 是同事入网的唯一通道，不能拿它冒险。
    //
    // P2-2：限流先于预检，被限请求不再触碰 Memoria 的 agent_list 全表扫。
    // 取不到对端地址（未配 ConnectInfo / 单测直调）时落进固定的「未知来源」
    // 桶（ip = None），同样计数，绝不放行。
    // Extension 与 ConnectInfo 都是单字段元组，连解两层取 SocketAddr。
    let ip = match connect {
        Some(axum::extract::Extension(axum::extract::ConnectInfo(addr))) => Some(addr.ip()),
        None => None,
    };
    let (allowed, first_denial) = {
        let mut limiter = st.register_limiter.lock().await;
        limiter.allow(std::time::Instant::now(), ip)
    };
    if !allowed {
        // P2-B：被拒流量本身不受限，若每次 429 都写审计（环形缓冲 + 本地
        // SQLite 一次 INSERT），未鉴权入口就成了本地写放大器。只在「该来源
        // 本窗口第一次被拒」时留一条，既能按来源取证，又让写放大与请求量脱钩。
        if first_denial {
            // 来源标识：局域网地址不是密钥，是取证需要（被刷时定位机器）。
            // 取不到对端地址时写 unknown，与限流口径的「未知来源」桶一致。
            let source = ip
                .map(|a| a.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            let audit = st.audit_logger.as_ref();
            audit
                .log_identity(
                    &agent_id,
                    "register_rate_limited",
                    &format!("60 秒窗口内请求过多 source={}", source),
                )
                .await;
        }
        return (
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            axum::Json(serde_json::json!({
                "ok": false,
                "error": "请求过于频繁，请稍后再试"
            })),
        )
            .into_response();
    }

    // 存在性预检：admin_key 为空时不做预检，保持原路径，直接落到原有的
    // 失败响应。预检不走 dept_registry 缓存，每次直接调一次 agent_list。
    let preflight = if admin_key.is_empty() {
        Ok(false)
    } else {
        memoria_agent_exists(&st, &agent_id, &admin_key).await
    };
    match preflight {
        Ok(true) => {
            // 已存在身份：不调 register_agent、不写 auth_cache。
            let audit = st.audit_logger.as_ref();
            audit
                .log_identity(
                    &agent_id,
                    "register_rejected_existing",
                    &format!("name={}, department={}", &name, &department),
                )
                .await;
            return Json(RegisterResponse {
                ok: false,
                agent_id: String::new(),
                badge_token: String::new(),
                namespace: String::new(),
                error: Some("该身份已注册。凭据丢失或重装后无法使用，请联系管理员重新签发凭据。".into()),
            }).into_response();
        }
        Err(e) => {
            // fail-closed：上游错误只进审计（AuditLogger 内部会脱敏），
            // 绝不回给调用方，响应只给固定的用户文案。
            let audit = st.audit_logger.as_ref();
            audit
                .log_identity(&agent_id, "register_failed_preflight", &e)
                .await;
            return Json(RegisterResponse {
                ok: false,
                agent_id: String::new(),
                badge_token: String::new(),
                namespace: String::new(),
                error: Some("Memoria 暂不可用，稍后再试".into()),
            }).into_response();
        }
        Ok(false) => {}
    }
    // P0 修复：以 jarvis（或 admin）配对身份代理注册，
    // 禁止 cfg.agent_id="user" + jarvis badge（Memoria -32001）。
    let mcp = memoria_proxy_client(&server, &cfg_admin);
    // P0 修复：Memoria 的 register_agent 会自行生成 badge 并在响应里返回；
    // 必须用它作为后续鉴权 key，否则客户端拿本地随机 token 与 Memoria 存值对不上 → -32001。
    let memoria_ok = if admin_key.is_empty() {
        false
    } else {
        match mcp
            .call_json(
                "register_agent",
                &serde_json::json!({
                    "agent_id": &agent_id,
                    "display_name": &memoria_display_name,
                    "admin_key": &admin_key,
                    "namespace": &namespace,
                }),
            )
            .await
        {
            Ok(text) => {
                if let Some(b) = extract_register_badge(&text) {
                    badge_token = b;
                    true
                } else {
                    false
                }
            }
            Err(_) => false,
        }
    };

    // 缓存身份（使用 admin key 写入 Memoria 后，auth_cache 也存一份）
    // P2-10: 记录创建时间用于 TTL
    if memoria_ok {
        st.auth_cache.lock().await.insert(
            agent_id.clone(),
            (badge_token.clone(), std::time::Instant::now()),
        );
        // 2026-11-23 P0 修复：删除原「管理员名单提权」块——旧逻辑读名单环境变量，
        // 命中 display_name / name / agent_id 任一即在本端点调 Memoria 档案更新接口
        // 设为 admin 并追加 `*` 命名空间。本端点无鉴权（auth_middleware 豁免）
        // 且挂在局域网监听上，姓名属公开信息，任意局域网用户可自助获得 admin badge。
        // 提权唯一入口收敛到 handle_agent_repair（admin 鉴权）与 Memoria 控制台；
        // 下方 regression 测试护栏防止该逻辑回归。
        // 2026-12-24 起主路由挂了 lan_guard，非回环对端的注册在守卫处即被拒，这里只剩回环对端。
    }

    // 审计日志：记录身份注册（admin + ADMIN_KEY，禁止 admin + jarvis badge）
    let audit = st.audit_logger.as_ref();
    audit
        .log_identity(
            &agent_id,
            "register",
            &format!(
                "name={}, department={}, div={}, project={}",
                req.name, req.department, req.div, req.project
            ),
        )
        .await;

    if !memoria_ok {
        return Json(RegisterResponse {
            ok: false,
            agent_id: String::new(),
            badge_token: String::new(),
            namespace: String::new(),
            error: Some(
                "Memoria 注册失败：请确认 agent-core 已加载 MEMORIA_ADMIN_KEY，且 Memoria(:9003) 可用"
                    .into(),
            ),
        }).into_response();
    }

    Json(RegisterResponse {
        ok: true,
        agent_id,
        badge_token,
        namespace,
        error: None,
    }).into_response()
}

/// 2026-12-24：入网入口已迁移到「会话引导 + 管理员批准」（PFAiX 2.2.97 起），
/// 局域网免鉴权自助注册等于任何人可自助取得正式徽章；非回环对端的注册请求
/// 由 `lan_guard` 改派到本函数，返回升级指引。HTTP 状态保持 200 且复用
/// `RegisterResponse` 形状：旧版客户端会读 `error` 字段并原样显示给用户，
/// 非 200 或非 JSON 它只会显示解析失败。
pub(crate) async fn handle_register_rejected() -> axum::response::Response {
    Json(RegisterResponse {
        ok: false,
        agent_id: String::new(),
        badge_token: String::new(),
        namespace: String::new(),
        error: Some(
            "入网登记方式已变更：请安装 PFAiX 2.2.97 或更高版本后重新登记，安装包请向管理员获取"
                .to_string(),
        ),
    })
    .into_response()
}

#[derive(Deserialize)]
pub(crate) struct AgentRepairRequest {
    agent_id: String,
    /// 技术部门码（如 gufei）；提供时会重建 `agent/{id},org/.../dept/...[/proj/...]`。
    #[serde(default)]
    department: String,
    #[serde(default)]
    project: String,
    /// 展示用中文姓名；与 department_display 组成「固废部张三」。
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    department_display: String,
    #[serde(default)]
    permission: String,
}

/// 修复已注册 Agent 的协作档案（admin）：更新 Memoria display_name / namespace / permission，
/// 不更换 badge_token，避免已分发客户端凭证失效。
pub(crate) async fn handle_agent_repair(
    State(st): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<AgentRepairRequest>,
) -> axum::response::Response {
    let (caller_id, allowed_ns, _) = match authenticate(&headers, &st).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let is_admin = caller_id == "admin" || allowed_ns.iter().any(|n| n == "*");
    if !is_admin {
        return (
            axum::http::StatusCode::FORBIDDEN,
            axum::Json(serde_json::json!({"error": "需要 admin 身份"})),
        )
            .into_response();
    }

    let agent_id = req.agent_id.trim().to_string();
    if agent_id.is_empty() {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({"error": "agent_id 必填"})),
        )
            .into_response();
    }

    const COMPANY: &str = "cs-pufa-2nd-thermal";
    let department = canonicalize_dept(&sanitize_ns_segment(&req.department));
    let project = sanitize_ns_segment(&req.project);
    let namespace = if department.is_empty() {
        String::new()
    } else {
        let mut org_ns = format!("org/{}/dept/{}", COMPANY, department);
        if !project.is_empty() {
            org_ns = format!("{}/proj/{}", org_ns, project);
        }
        format!("agent/{},{}", agent_id, org_ns)
    };

    let fallback_name = agent_id.rsplit('_').next().unwrap_or(agent_id.as_str());
    let display_name = if req.display_name.trim().is_empty() && req.department_display.trim().is_empty() {
        String::new()
    } else {
        agent_display_name(
            req.department_display.trim(),
            if req.display_name.trim().is_empty() {
                fallback_name
            } else {
                req.display_name.trim()
            },
            &agent_id,
        )
    };
    let permission = req.permission.trim();

    if namespace.is_empty() && display_name.is_empty() && permission.is_empty() {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({"error": "至少提供 department / display_name / permission 之一"})),
        )
            .into_response();
    }

    let cfg_admin = st.config.lock().await.memoria_admin_key.clone();
    let admin_key = env_memoria_admin_key(&cfg_admin);
    if admin_key.is_empty() {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"error": "MEMORIA_ADMIN_KEY 未配置"})),
        )
            .into_response();
    }
    let server = {
        let cfg = st.config.lock().await;
        cfg.server.clone()
    };
    let mcp = memoria_proxy_client(&server, &cfg_admin);
    let mut args = serde_json::json!({
        "agent_id": &agent_id,
        "admin_key": &admin_key,
    });
    if !display_name.is_empty() {
        args["display_name"] = serde_json::Value::String(display_name.clone());
    }
    if !namespace.is_empty() {
        args["namespace"] = serde_json::Value::String(namespace.clone());
    }
    if !permission.is_empty() {
        args["permission"] = serde_json::Value::String(permission.to_string());
    }

    match mcp.call_json("agent_update", &args).await {
        Ok(v) => {
            let status = v.get("status").and_then(|s| s.as_str()).unwrap_or("");
            if status == "updated" {
                axum::Json(serde_json::json!({
                    "ok": true,
                    "agent_id": v.get("agent_id").and_then(|x| x.as_str()).unwrap_or(&agent_id),
                    "display_name": v.get("display_name").and_then(|x| x.as_str()).unwrap_or(&display_name),
                    "namespace": v.get("namespace").and_then(|x| x.as_str()).unwrap_or(&namespace),
                    "permission": v.get("permission").and_then(|x| x.as_str()).unwrap_or(permission),
                }))
                .into_response()
            } else {
                let msg = v
                    .get("message")
                    .and_then(|m| m.as_str())
                    .unwrap_or("agent_update 失败");
                (
                    axum::http::StatusCode::BAD_GATEWAY,
                    axum::Json(serde_json::json!({"error": msg})),
                )
                    .into_response()
            }
        }
        Err(e) => (
            axum::http::StatusCode::BAD_GATEWAY,
            axum::Json(serde_json::json!({"error": format!("Memoria agent_update 不可用: {}", e)})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub(crate) struct RotateBadgeRequest {
    agent_id: String,
}

/// 轮换端点 agent_id 的长度上限（P3-B）。
/// 只挡已通过 admin 鉴权的调用方，不是对外攻击面；但超长 id 会整段进审计
/// detail 与上游请求，属健壮性缺口。按字符数算（不是字节数），与
/// `handle_register` 的输入清洗口径对齐。
const MAX_AGENT_ID_CHARS: usize = 200;

/// 轮换 Agent 徽章（admin）：删行重建，返回一次性新凭据。
///
/// 与 `handle_agent_repair` 分工：repair 只改档案不换 badge，避免已分发
/// 客户端凭证失效；本端点只换 badge，用于重装/丢凭据后的重新签发。
/// 流程：agent_list 取现行档案 → agent_revoke 删行 → agent_register 重建
/// （≤3 次，原样重试）→ 按需 agent_update 回补 permission → 删 auth_cache
/// 旧条目。删行不级联，消息等数据不受影响；代价是 created_at 重置、
/// expires_at 回到缺省 180 天。新 badge 只在本次响应里出现，
/// 日志与审计绝不记录。
pub(crate) async fn handle_agent_rotate_badge(
    State(st): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<RotateBadgeRequest>,
) -> axum::response::Response {
    // 鉴权与 handle_agent_repair 相同：直查 authenticate，admin = admin
    // 身份或 allowed_ns 含通配。
    let (caller_id, allowed_ns, _) = match authenticate(&headers, &st).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let is_admin = caller_id == "admin" || allowed_ns.iter().any(|n| n == "*");
    if !is_admin {
        // P2-3：非管理员触达凭据签发端点必须留痕。审计含 operator（调用方
        // 身份）与固定原因；detail 绝不放上游原文。
        st.audit_logger
            .log_identity(&caller_id, "agent_badge_rotate_denied", "reason=not_admin")
            .await;
        return (
            axum::http::StatusCode::FORBIDDEN,
            axum::Json(serde_json::json!({"error": "需要 admin 身份"})),
        )
            .into_response();
    }

    let agent_id = req.agent_id.trim().to_string();
    if agent_id.is_empty() {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({"error": "agent_id 必填"})),
        )
            .into_response();
    }
    // P3-B：长度上限与空串分支并列。超长 agent_id 会整段进审计 detail 与
    // 上游请求，限定 admin 调用方也不该让它通过。200 与 handle_register 的
    // 清洗口径同量级（company + department + name 的实际长度远小于此）。
    if agent_id.chars().count() > MAX_AGENT_ID_CHARS {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({
                "error": format!("agent_id 过长（上限 {} 字符）", MAX_AGENT_ID_CHARS)
            })),
        )
            .into_response();
    }

    // P2-7：并发互斥。两次并发轮换同一身份时，后到者的 agent_revoke 会删掉
    // 先到者刚重建的行，让先返回的徽章变成死凭据。在通过管理员判定之后、
    // 动上游之前 try_lock：拿不到就说明已有轮换在途，直接 409，不排队也不
    // 触碰任何上游状态。守卫绑定到本函数作用域，随函数返回自动释放。
    let _rotate_guard = match st.rotate_lock.try_lock() {
        Ok(g) => g,
        Err(_) => {
            st.audit_logger
                .log_identity(
                    &agent_id,
                    "agent_badge_rotate_denied",
                    &format!("reason=in_progress operator={}", caller_id),
                )
                .await;
            return (
                axum::http::StatusCode::CONFLICT,
                axum::Json(serde_json::json!({"error": "另一个凭据轮换正在进行，请稍后重试"})),
            )
                .into_response();
        }
    };

    let (server, cfg_admin) = {
        let cfg = st.config.lock().await;
        (cfg.server.clone(), cfg.memoria_admin_key.clone())
    };
    let admin_key = env_memoria_admin_key(&cfg_admin);
    if admin_key.is_empty() {
        // P3-A：端点整体不可用必须留痕，否则运维在审计里查不到「为什么轮换全挂」
        // 的原因（503 不是调用方的错）。固定 reason，detail 不放任何密钥值。
        st.audit_logger
            .log_identity(
                &agent_id,
                "agent_badge_rotate_failed",
                "reason=admin_key_unconfigured",
            )
            .await;
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"error": "MEMORIA_ADMIN_KEY 未配置"})),
        )
            .into_response();
    }
    let mcp = memoria_proxy_client(&server, &cfg_admin);

    // 1) 取现行档案。agent_list 固定排除归档行，归档身份在此表现为
    //    「不存在」，按运维手册走恢复 + 紧接轮换。
    let list = match mcp
        .call_json("agent_list", &serde_json::json!({"admin_key": &admin_key}))
        .await
    {
        Ok(v) => v,
        Err(e) => {
            // P2-3：agent_list 传输失败留痕（固定 reason；上游原文不进审计正文）。
            st.audit_logger
                .log_identity(
                    &agent_id,
                    "agent_badge_rotate_failed",
                    "reason=agent_list_transport",
                )
                .await;
            return (
                axum::http::StatusCode::BAD_GATEWAY,
                axum::Json(serde_json::json!({
                    "error": format!("Memoria agent_list 不可用: {e}")
                })),
            )
                .into_response()
        }
    };
    if list.get("status").and_then(|s| s.as_str()) != Some("ok") {
        st.audit_logger
            .log_identity(
                &agent_id,
                "agent_badge_rotate_failed",
                "reason=agent_list_status",
            )
            .await;
        return (
            axum::http::StatusCode::BAD_GATEWAY,
            axum::Json(serde_json::json!({"error": "Memoria agent_list 返回异常"})),
        )
            .into_response();
    }
    let row = list
        .get("agents")
        .and_then(|a| a.as_array())
        .and_then(|arr| {
            arr.iter().find(|a| {
                a.get("agent_id").and_then(|x| x.as_str()) == Some(agent_id.as_str())
            })
        });
    let Some(row) = row else {
        // P2-3：目标不存在/已归档留痕（denied；detail 只放固定原因）。
        st.audit_logger
            .log_identity(
                &agent_id,
                "agent_badge_rotate_denied",
                "reason=target_not_found",
            )
            .await;
        return (
            axum::http::StatusCode::NOT_FOUND,
            axum::Json(serde_json::json!({
                "error": "身份不存在或已归档；恢复归档身份按运维手册执行"
            })),
        )
            .into_response();
    };

    // 2) 拒绝 admin：admin 行的徽章即 MEMORIA_ADMIN_KEY（启动时覆写），
    //    轮换会把库内值换成随机值，破坏全服务鉴权。
    if agent_id == "admin" {
        // P2-3：轮换 admin 目标被拒是最该留痕的信号（denied + operator）。
        st.audit_logger
            .log_identity(
                &agent_id,
                "agent_badge_rotate_denied",
                &format!("reason=admin_target operator={}", caller_id),
            )
            .await;
        return (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({"error": "admin 身份不允许轮换徽章"})),
        )
            .into_response();
    }

    // 真实 agent_list 恒返回这三个字符串字段；缺键视为上游形状异常。
    let Some(display_name) = row.get("display_name").and_then(|x| x.as_str()) else {
        return (
            axum::http::StatusCode::BAD_GATEWAY,
            axum::Json(serde_json::json!({"error": "Memoria agent_list 缺 display_name 字段"})),
        )
            .into_response();
    };
    let Some(namespace) = row.get("namespace").and_then(|x| x.as_str()) else {
        return (
            axum::http::StatusCode::BAD_GATEWAY,
            axum::Json(serde_json::json!({"error": "Memoria agent_list 缺 namespace 字段"})),
        )
            .into_response();
    };
    let Some(permission) = row.get("permission").and_then(|x| x.as_str()) else {
        return (
            axum::http::StatusCode::BAD_GATEWAY,
            axum::Json(serde_json::json!({"error": "Memoria agent_list 缺 permission 字段"})),
        )
            .into_response();
    };

    // 3) 删行。memoria agent_revoke 是物理 DELETE，其它表无外键指向
    //    agent_registry，消息等数据不级联删除。
    let revoked = mcp
        .call_json(
            "agent_revoke",
            &serde_json::json!({
                "agent_id": &agent_id,
                "admin_key": &admin_key,
            }),
        )
        .await;
    match revoked {
        Ok(v) if v.get("status").and_then(|s| s.as_str()) == Some("revoked") => {
            // P1-2：真实 memoria 的 DELETE 把错误吞成 deleted:0（`.unwrap_or(0)`），
            // 且无论删没删都回 status revoked（memoria-open/src/mcp_server.rs
            // 2985-2994）。行没删掉时 register_agent 的 INSERT OR IGNORE + 无条件
            // 回读会交回**旧**徽章——若把 deleted:0 当成功继续，端点会把旧凭据
            // 当新凭据发出、审计记成轮换成功。故 deleted 必须 ≥ 1 才继续。
            let deleted = v.get("deleted").and_then(|d| d.as_u64()).unwrap_or(0);
            if deleted < 1 {
                st.audit_logger
                    .log_identity(
                        &agent_id,
                        "agent_badge_rotate_failed",
                        "reason=revoke_deleted_zero",
                    )
                    .await;
                return (
                    axum::http::StatusCode::BAD_GATEWAY,
                    axum::Json(serde_json::json!({
                        "error": "Memoria agent_revoke 删除未生效（deleted:0），未做任何替换；旧凭据状态未知，请排查上游后重试"
                    })),
                )
                    .into_response();
            }
            // P2-A：revoke 一旦生效（deleted ≥ 1），旧徽章在上游已被物理删除，
            // 本地缓存必须立刻失效，与后续 register 是否成功无关。放在这里而不是
            // 成功分支末尾，是因为 partial / failed 两条失败终态都要 return——留在
            // 末尾会让 ns_cache 条目撑到 60 秒 TTL 到期，旧徽章持有者在此期间发请求
            // 命中 ns_cache_usable（key 指纹一致）直接采用缓存的 allowed_ns，不调
            // get_allowed_ns，agent-core 侧鉴权照常通过。
            // P2-1：ns_cache 同样以 agent_id 为键，两个监听器共用同一 AppState，
            // 一并清才对称。
            st.auth_cache.lock().await.remove(&agent_id);
            st.ns_cache.lock().await.remove(&agent_id);
        }
        Ok(v) => {
            let msg = v
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("agent_revoke 返回异常");
            // P2-3：非 revoked 的异常形状留痕（固定 reason；上游原文不进审计正文）。
            st.audit_logger
                .log_identity(
                    &agent_id,
                    "agent_badge_rotate_failed",
                    "reason=revoke_status_not_revoked",
                )
                .await;
            return (
                axum::http::StatusCode::BAD_GATEWAY,
                axum::Json(serde_json::json!({"error": format!("Memoria agent_revoke: {msg}")})),
            )
                .into_response();
        }
        Err(e) => {
            st.audit_logger
                .log_identity(
                    &agent_id,
                    "agent_badge_rotate_failed",
                    "reason=revoke_transport",
                )
                .await;
            return (
                axum::http::StatusCode::BAD_GATEWAY,
                axum::Json(serde_json::json!({
                    "error": format!("Memoria agent_revoke 不可用: {e}")
                })),
            )
                .into_response();
        }
    }

    // 4) 重建（≤3 次，原样重试）。memoria 的 register_agent 把 namespace
    //    原样存逗号串（mcp_server.rs 2443-2447 读单个字符串传入单元素切片，
    //    auth.rs 73-77 join 后回原串），所以多命名空间无需回补；但其
    //    permission 在 mcp_server.rs 2447 硬编码 "user"，原值非 user 时
    //    必须再调 agent_update 回补，否则 admin 权限身份被静默降级。
    let needs_permission_restore = !permission.is_empty() && permission != "user";
    let mut badge_token = String::new();
    let mut rebuild_err = String::new();
    let mut rotated = false;
    // P1-3：区分两种终态的关键——register_agent 是否**曾经成功过**（拿到徽章）。
    // 成功过但 agent_update 三次失败 → 行已重建（新徽章在库内、permission 可能
    // 被硬编码降级），新徽章从未离开本函数；这与「register 从未成功、行已删」
    // 是两种完全不同的现场，恢复指令也不同。
    let mut registered_ok = false;
    for _ in 0..3u32 {
        match mcp
            .call_json(
                "register_agent",
                &serde_json::json!({
                    "agent_id": &agent_id,
                    "display_name": display_name,
                    "admin_key": &admin_key,
                    "namespace": namespace,
                    "permission": permission,
                }),
            )
            .await
        {
            Ok(v) => {
                let status_ok = v.get("status").and_then(|s| s.as_str()) == Some("registered");
                let badge = extract_register_badge(&v);
                if !status_ok || badge.is_none() {
                    rebuild_err = v
                        .get("message")
                        .and_then(|m| m.as_str())
                        .unwrap_or("register_agent 返回异常")
                        .to_string();
                    continue;
                }
                // 走到这里 register 成功（行已建、徽章已拿到手）。后续即便
                // update 失败，也不能再说「身份已移除」。
                registered_ok = true;
                let mut attempt_ok = true;
                if needs_permission_restore {
                    match mcp
                        .call_json(
                            "agent_update",
                            &serde_json::json!({
                                "agent_id": &agent_id,
                                "namespace": namespace,
                                "permission": permission,
                                "admin_key": &admin_key,
                            }),
                        )
                        .await
                    {
                        Ok(u) if u.get("status").and_then(|s| s.as_str()) == Some("updated") => {}
                        Ok(u) => {
                            attempt_ok = false;
                            rebuild_err = u
                                .get("message")
                                .and_then(|m| m.as_str())
                                .unwrap_or("agent_update 返回异常")
                                .to_string();
                        }
                        Err(e) => {
                            attempt_ok = false;
                            rebuild_err = format!("agent_update 调用失败: {e}");
                        }
                    }
                }
                if attempt_ok {
                    badge_token = badge.expect("badge checked Some above");
                    rotated = true;
                    break;
                }
            }
            Err(e) => {
                rebuild_err = format!("register_agent 调用失败: {e}");
            }
        }
    }
    if !rotated {
        let audit = st.audit_logger.as_ref();
        if registered_ok {
            // P1-3：register 成功过、update 失败 → 部分成功终态。行存在、
            // 新徽章在库内但从未交出、permission 可能已被降级。绝不能指示
            // 用户「重新走注册」——那条路会被预检以「该身份已注册」拒绝。
            // 正确做法是再调本端点（旧凭据已随 revoke 失效）。
            audit
                .log_identity(
                    &agent_id,
                    "agent_badge_rotate_partial",
                    &format!("reason=update_failed operator={}", caller_id),
                )
                .await;
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(serde_json::json!({
                    "error": "身份已重建但权限回补失败，请再次调用本端点（旧凭据已失效，新凭据未签发）"
                })),
            )
                .into_response();
        }
        // register 从未成功：行确已随 revoke 删除，「重新走注册」成立。
        audit
            .log_identity(&agent_id, "agent_badge_rotate_failed", &rebuild_err)
            .await;
        return (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(serde_json::json!({
                "error": "重签失败，身份已移除，请让本人重新走注册"
            })),
        )
            .into_response();
    }

    // 5) 清缓存已在第 3 步 revoke 成功处完成（P2-A）：覆盖成功、partial、failed
    //    三种终态。此处只记成功审计。
    let audit = st.audit_logger.as_ref();
    audit
        .log_identity(
            &agent_id,
            "agent_badge_rotated",
            &format!("operator={}", caller_id),
        )
        .await;

    // 6) 新凭据只显示这一次。
    axum::Json(serde_json::json!({
        "ok": true,
        "agent_id": agent_id,
        "badge_token": badge_token,
        "notice": "新凭据只显示这一次，请通过安全渠道交给本人",
    }))
    .into_response()
}

/// 个人账号注册代理：转发到 Memoria `register_user`（以 admin 身份）。
/// 命名空间在此层追加部署级 org（cs-pufa-2nd-thermal），使登录用户获得 dashboard 等
/// 共享工具可见性，同时保留 agent/{user_id} 作个人记忆隔离。
pub(crate) async fn handle_register_user(
    State(st): State<Arc<AppState>>,
    Json(req): Json<RegisterUserRequest>,
) -> Json<LoginResponse> {
    let user_id = sanitize_user_id(&req.user_id);
    if user_id.is_empty() || user_id != req.user_id.trim() {
        return Json(LoginResponse {
            ok: false,
            user_id: String::new(),
            display_name: String::new(),
            badge_token: String::new(),
            namespace: String::new(),
            error: Some("用户名仅允许字母/数字/下划线/连字符/点".to_string()),
        });
    }
    if req.password.len() < 6 {
        return Json(LoginResponse {
            ok: false,
            user_id: String::new(),
            display_name: String::new(),
            badge_token: String::new(),
            namespace: String::new(),
            error: Some("口令至少 6 位".to_string()),
        });
    }
    let display_name = if req.display_name.trim().is_empty() {
        user_id.clone()
    } else {
        req.display_name.trim().to_string()
    };
    let cfg_admin = st.config.lock().await.memoria_admin_key.clone();
    let admin_key = env_memoria_admin_key(&cfg_admin);
    let jarvis_badge = env_memoria_jarvis_badge(&cfg_admin);
    if admin_key.is_empty() || jarvis_badge.is_empty() {
        return Json(LoginResponse {
            ok: false,
            user_id: String::new(),
            display_name: String::new(),
            badge_token: String::new(),
            namespace: String::new(),
            error: Some("服务未就绪，请稍后重试".to_string()),
        });
    }
    // 默认命名空间：个人 agent + 组织根（可见 org 下全部共享工具）。
    // HR/管理员（持 admin_key）可预置部门/项目命名空间；否则回退默认（个人 agent + 组织根）。
    // 始终携带 effective_ns 作为 register_user 的 `namespace` 参数（与 Memoria dispatch 读取的
    // 键名一致；此前误用 namespace_override 导致覆盖被静默丢弃），使自助注册员工也能获得
    // org 根可见性；权限提升仅限持合法 admin_key 者，杜绝普通用户越权指定命名空间。
    let default_ns = format!("agent/{},org/cs-pufa-2nd-thermal", user_id);
    let effective_ns = if !req.admin_key.is_empty()
        && req.admin_key == admin_key
        && !req.namespace.trim().is_empty()
    {
        req.namespace.trim().to_string()
    } else {
        default_ns.clone()
    };
    // 以 jarvis/admin 配对客户端调 Memoria（permission=admin），
    // 可代理 register_user/login_user；不得与 MEMORIA_ADMIN_KEY 同 token。
    let server = {
        let cfg = st.config.lock().await;
        cfg.server.clone()
    };
    let mcp = memoria_proxy_client(&server, &cfg_admin);
    match mcp
        .call_json(
            "register_user",
            &serde_json::json!({
                "user_id": &user_id,
                "display_name": &display_name,
                "password": &req.password,
                "namespace": effective_ns.clone(),
            }),
        )
        .await
    {
        Ok(v) => {
            let status = v.get("status").and_then(|s| s.as_str()).unwrap_or("");
            if status == "registered" {
                Json(LoginResponse {
                    ok: true,
                    user_id,
                    display_name,
                    badge_token: String::new(),
                    namespace: effective_ns,
                    error: None,
                })
            } else {
                let msg = v
                    .get("message")
                    .and_then(|m| m.as_str())
                    .unwrap_or("注册失败")
                    .to_string();
                Json(LoginResponse {
                    ok: false,
                    user_id: String::new(),
                    display_name: String::new(),
                    badge_token: String::new(),
                    namespace: String::new(),
                    error: Some(msg),
                })
            }
        }
        Err(_) => Json(LoginResponse {
            ok: false,
            user_id: String::new(),
            display_name: String::new(),
            badge_token: String::new(),
            namespace: String::new(),
            error: Some("Memoria 暂时不可用".to_string()),
        }),
    }
}

/// 个人账号登录代理：转发到 Memoria `login_user`（以 admin 身份），
/// 成功回传 badge_token，客户端存储后作为 x-agent-id / x-agent-key 用于聊天鉴权。
pub(crate) async fn handle_login(
    State(st): State<Arc<AppState>>,
    Json(req): Json<LoginRequest>,
) -> Json<LoginResponse> {
    let user_id = sanitize_user_id(&req.user_id);
    if user_id.is_empty() || req.password.is_empty() {
        return Json(LoginResponse {
            ok: false,
            user_id: String::new(),
            display_name: String::new(),
            badge_token: String::new(),
            namespace: String::new(),
            error: Some("用户名或口令错误".to_string()),
        });
    }
    let cfg_admin = st.config.lock().await.memoria_admin_key.clone();
    let admin_key = env_memoria_admin_key(&cfg_admin);
    let jarvis_badge = env_memoria_jarvis_badge(&cfg_admin);
    if admin_key.is_empty() || jarvis_badge.is_empty() {
        return Json(LoginResponse {
            ok: false,
            user_id: String::new(),
            display_name: String::new(),
            badge_token: String::new(),
            namespace: String::new(),
            error: Some("服务未就绪，请稍后重试".to_string()),
        });
    }
    // P0 修复：以 jarvis/admin 配对客户端代理登录，
    // 禁止 cfg.agent_id="user" + jarvis badge。
    let server = {
        let cfg = st.config.lock().await;
        cfg.server.clone()
    };
    let mcp = memoria_proxy_client(&server, &cfg_admin);
    match mcp
        .call_json(
            "login_user",
            &serde_json::json!({
                "user_id": &user_id,
                "password": &req.password,
            }),
        )
        .await
    {
        Ok(v) => {
            let status = v.get("status").and_then(|s| s.as_str()).unwrap_or("");
            if status == "ok" {
                let badge_token = v
                    .get("badge_token")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .to_string();
                let display_name = v
                    .get("display_name")
                    .and_then(|s| s.as_str())
                    .unwrap_or(&user_id)
                    .to_string();
                let namespace = v
                    .get("namespace")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .to_string();
                // 登录成功即写入 auth_cache，减少首条聊天的鉴权往返
                st.auth_cache.lock().await.insert(
                    user_id.clone(),
                    (badge_token.clone(), std::time::Instant::now()),
                );
                Json(LoginResponse {
                    ok: true,
                    user_id,
                    display_name,
                    badge_token,
                    namespace,
                    error: None,
                })
            } else {
                Json(LoginResponse {
                    ok: false,
                    user_id: String::new(),
                    display_name: String::new(),
                    badge_token: String::new(),
                    namespace: String::new(),
                    error: Some("用户名或口令错误".to_string()),
                })
            }
        }
        Err(_) => Json(LoginResponse {
            ok: false,
            user_id: String::new(),
            display_name: String::new(),
            badge_token: String::new(),
            namespace: String::new(),
            error: Some("Memoria 暂时不可用".to_string()),
        }),
    }
}

pub(crate) async fn build_agent(
    config: &Config,
    local_resources: SharedResourceSnapshot,
    metrics: Arc<MetricsRegistry>,
    audit_logger: Arc<AuditLogger>,
) -> Result<AgentCore, String> {
    // 单元 C：进程级注入 `[dept_ops] investigate_keywords`（build_agent 直接收 Config
    // 的调用路径也生效；重复调用为 OnceLock 幂等）。
    agent_core::dept_ops::init_investigate_keywords(&config.dept_ops.investigate_keywords);
    // K3：身份 badge 与 admin 钥匙分钥（badge_token UNIQUE）
    let admin_key = if !config.memoria_admin_key.is_empty() {
        config.memoria_admin_key.clone()
    } else {
        env_memoria_admin_key("")
    };
    let badge_token = env_memoria_jarvis_badge(&admin_key);
    let admin_key = if !admin_key.is_empty() {
        admin_key
    } else if !badge_token.is_empty() {
        // 过渡：未设 admin 时勿把 dashboard badge 当 admin（UNIQUE 风险）；仅兼容空配置联调
        badge_token.clone()
    } else {
        config.api_key.clone()
    };

    // 以 jarvis/admin 配对身份代理注册本机 agent；成功则采用返回的 badge 作为运行时身份。
    // 禁止 agent_id="user" + jarvis badge（Memoria -32001，启动注册会静默失败）。
    let proxy = memoria_proxy_client(&config.server, &admin_key);
    let mut runtime_badge = badge_token.clone();
    if let Ok(text) = proxy
        .call_json(
            "register_agent",
            &serde_json::json!({
                "agent_id": &config.agent_id,
                "display_name": &config.agent_id,
                "admin_key": &admin_key,
                "namespace": format!("agent/{}", config.agent_id),
            }),
        )
        .await
    {
        if let Some(b) = extract_register_badge(&text) {
            runtime_badge = b;
        }
    }

    // P2-C: 从 agent_id 解析多租户命名空间（handle_register 格式：{company}_{department}_{name}）
    let ns_full_path = {
        let parts: Vec<&str> = config.agent_id.splitn(3, '_').collect();
        if parts.len() == 3 {
            Some(format!(
                "/dept/{}/project/{}/user/{}",
                parts[0], parts[1], parts[2]
            ))
        } else {
            None
        }
    };

    let identity = AgentIdentity {
        agent_id: config.agent_id.clone(),
        namespace: format!("agent/{}", config.agent_id),
        badge_token: runtime_badge.clone(),
        ns_full_path,
        persona_id: None,
        owner_user_id: None,
        workspace_dir: None,
        tool_allowlist: Vec::new(),
        memory_namespace: None,
    };
    // P0-1: LLM 池来源优先级：agent.toml 的 [llm] 段（用户显式配置）> 旧硬编码 deepseek 主 + DOUBAO_API_KEY 备用
    // 圆桌多 LLM 自动分配复用此池（llm_pool = 主 + fallbacks）
    let llm_config = if let Some(explicit) = &config.llm {
        // ${ENV} 已在 load_or_create_config().expand_config_llm_env 统一展开
        // （全局池 + 分身池 + code_evolution 池三处一处搞定），此处直接 clone 即可，
        // 不再重复展开，彻底消除「load 展开分身 / build 展开全局」的分裂导致漏字段。
        explicit.clone()
    } else {
        let doubao_key = std::env::var("DOUBAO_API_KEY").unwrap_or_default();
        let fallbacks = if !doubao_key.is_empty() {
            vec![LlmProvider {
                base_url: "https://ark.cn-beijing.volces.com/api/v3".to_string(),
                model: "doubao-lite-32k".to_string(),
                api_key: doubao_key,
                chat_path: "/chat/completions".to_string(),
            }]
        } else {
            Vec::new()
        };
        LlmConfig {
            api_key: config.api_key.clone(),
            fallbacks,
            ..Default::default()
        }
    };
    let mut additional_mcp = Vec::new();
    for src in &config.mcp_source {
        if !src.command.is_empty() {
            additional_mcp.push((
                src.name.clone(),
                src.url.clone(),
                src.token.clone(),
                Some((src.command.clone(), src.args.clone())),
                src.namespace.clone(),
            ));
        } else {
            additional_mcp.push((
                src.name.clone(),
                src.url.clone(),
                src.token.clone(),
                None,
                src.namespace.clone(),
            ));
        }
    }
    // L2：从 [safety] approval_mode 推导人工审批通道。
    // HumanInLoop → 开启 human_approval（危险工具改走 dashboard 审批台，真人兜底），
    // 审批人固定标识 dashboard-admin（由 dashboard 审批台经 HTTP 回执，非 AI agent，避免 AI 批 AI）。
    let safety_cfg = config.safety.clone().unwrap_or_default();
    let human_approval =
        safety_cfg.approval_mode == agent_core::meta_evolve::ApprovalMode::HumanInLoop;
    let approver_id = if human_approval {
        Some("dashboard-admin".to_string())
    } else {
        None
    };
    let agent_config = AgentConfig {
        identity,
        namespace: config.namespace.clone(),
        llm: llm_config,
        memoria_url: config.server.clone(),
        additional_mcp,
        skill_whitelist: None,
        max_tool_rounds: 20, // P0 调优：固废多步推理(进厂调度/称重/企业信息多步查询)需更多轮次，原 3 轮易过早触顶"轮数耗尽"
        parent_permission: PermissionLevel::Write,
        enable_compositional_routing: true,
        compositional_preview: true, // P1-2: 企业默认开启计划预览（HITL）
        strict_schema: false,        // P1-4: 默认回灌 LLM 修正参数（非严格报错）
        system_prompt_template: None, // P2-3: 使用内置默认模板
        approver_id,                 // L2: HumanInLoop → dashboard-admin 审批台
        human_approval,              // L2: 人工审批通道（真人兜底）
        meta_evolution: config.meta_evolution.clone().unwrap_or_default(),
        safety: safety_cfg,
        gateway_approval: config.gateway_approval.clone().unwrap_or_default(),
        direct_fast_tool: config.direct_fast_tool.clone(),
        features: config.features.clone(),
        lats: config.lats.clone(),
        multiagent: config.multiagent.clone(),
        ttc: config.ttc.clone(),
        intake_filter: config.intake_filter.clone().unwrap_or_default(),
        orchestration: config.orchestration.clone().unwrap_or_default(),
        tool_overrides: config
            .boundary
            .as_ref()
            .map(|b| {
                let mut pairs = Vec::new();
                for i in &b.tool_overrides {
                    match agent_core::boundary::ToolClass::parse(&i.level) {
                        Some(level) => pairs.push((i.tool.clone(), level)),
                        None => tracing::error!(
                            target = "boundary",
                            tool = %i.tool,
                            level = %i.level,
                            "agent.toml [boundary.tool_overrides] 非法级别，跳过该条——operator 的收紧被丢弃，工具保持默认启发式级别（仅接受 read/write/dangerous/unknown）"
                        ),
                    }
                }
                pairs
            })
            .unwrap_or_default(),
    };
    // A1 (OpenClaw 吸收): 记录启动并判定是否进入 safe_mode（崩溃循环保护）。
    // 返回 (启动记录 id, 是否需抑制危险/未分类/外发工具自动执行)。
    let (boot_id, boot_safe) = agent_core::boot_lifecycle::enter_phase_a();
    let cwd = std::env::current_dir().unwrap_or_default();
    let harness = HarnessStore::open(&cwd.join("harness.db").to_string_lossy())
        .map_err(|e| format!("创建 Harness 存储失败: {}", e))?;
    let checkpoint = CheckpointStore::open(&cwd.join("checkpoints.db").to_string_lossy())
        .map_err(|e| format!("创建 Checkpoint 存储失败: {}", e))?;
    let agent = AgentCore::new(
        agent_config,
        harness,
        checkpoint,
        local_resources,
        metrics,
        audit_logger,
    );
    // A1: safe_mode 激活时，抑制危险/未分类/外发工具的自动执行（需人工介入解除）。
    {
        let b = agent.boundary.lock().await;
        b.set_safe_mode(boot_safe);
    }
    // A3 (OpenClaw 吸收): 挂载本地耐久审计库（与 harness/checkpoint 同目录）。
    let audit_db = cwd.join("audit_events.db").to_string_lossy().to_string();
    agent.audit_logger.attach_db(&audit_db);
    // P2-C: 同步 Memoria 注册的 namespace 到本地 NamespaceRegistry
    agent.sync_namespace_from_identity();
    // A1: 本次启动健康完成，标记后不再计入「不干净启动」。
    agent_core::boot_lifecycle::mark_healthy(boot_id);
    Ok(agent)
}
#[cfg(test)]
mod dept_canonical_tests {
    use super::canonicalize_dept;

    #[test]
    fn chinese_dept_names_map_to_canonical_slugs() {
        assert_eq!(canonicalize_dept("工程部"), "engineering");
        assert_eq!(canonicalize_dept("运行部"), "yunxing");
        assert_eq!(canonicalize_dept("环保部"), "huanbao");
        assert_eq!(canonicalize_dept("检修部"), "jianxiu");
        assert_eq!(canonicalize_dept("采购部"), "caigou");
        assert_eq!(canonicalize_dept("财务部"), "caiwu");
        assert_eq!(canonicalize_dept("综合办"), "zongheb");
        assert_eq!(canonicalize_dept("安办"), "anban");
    }

    #[test]
    fn legacy_drift_slug_unified() {
        assert_eq!(canonicalize_dept("operation"), "yunxing");
        assert_eq!(canonicalize_dept("engineering"), "engineering");
        assert_eq!(canonicalize_dept("yunxing"), "yunxing");
    }

    #[test]
    fn unknown_values_pass_through() {
        assert_eq!(canonicalize_dept("gufei"), "gufei"); // 项目码误用历史值：不映射不阻断
        assert_eq!(canonicalize_dept(""), "");
        assert_eq!(canonicalize_dept("  运行部  "), "yunxing"); // trim 后命中
    }
}

/// P0 回归护栏（2026-11-23）：注册端点公开无鉴权（auth_middleware 豁免 + LAN 监听），
/// 曾存在「姓名命中名单即自动提权 admin」漏洞——局域网任意人可用公开姓名自助获得
/// admin badge。该块已整体删除；本模块以编译期嵌入源码做静态断言，防止逻辑回归。
/// 注意：include_str! 嵌入本文件全文，断言锚点字符串用 concat! 分段拼接，
/// 避免本模块自身的注释/消息包含连续目标字面量导致误报。
#[cfg(test)]
mod register_escalation_regression_tests {
    /// 本文件源码（编译期嵌入，无运行时文件依赖）。
    const SOURCE: &str = include_str!("identity.rs");
    /// 旧漏洞读取的环境变量名（分段拼接，避免本文件出现连续字面量）。
    const ADMIN_NAMES_ENV: &str = concat!("AGENT_", "ADMIN", "_NAMES");

    /// 定位 handle_register 函数体（从签名起到紧随其后的 AgentRepairRequest 结构体为止）。
    /// 2026-11-23 ocr 审查修复：锚点字符串在本测试模块自身也各出现一次，split().nth(1)
    /// 在定义被改名/移动时不会返回 None 而是提取到测试自身源码碎片——三个断言会全部
    /// 空洞通过。必须先断言锚点命中次数，锚点漂移时以「护栏自身失效」响亮失败。
    fn handle_register_body() -> String {
        const START_ANCHOR: &str = "pub(crate) async fn handle_register(";
        const END_ANCHOR: &str = "struct AgentRepairRequest";
        // 各应命中 2 次：定义处 + 本测试模块内的字面量。
        assert_eq!(
            SOURCE.matches(START_ANCHOR).count(),
            2,
            "回归护栏锚点失效：handle_register 定义缺失或被改名，请同步更新锚点字符串"
        );
        assert!(
            SOURCE.matches(END_ANCHOR).count() >= 2,
            "回归护栏锚点失效：AgentRepairRequest 锚点缺失/改名/移动，扫描范围将失控扩大（会误伤 handle_agent_repair 的合法 agent_update）"
        );
        SOURCE
            .split(START_ANCHOR)
            .nth(1)
            .and_then(|s| s.split(END_ANCHOR).next())
            .unwrap_or("")
            .to_string()
    }

    #[test]
    fn handle_register_must_not_reference_admin_names_env() {
        // 限定到 handle_register 函数体（与其余两个护栏同作用域）：handle_agent_repair
        // 是合法提权入口，未来若其引入名单类配置不应被本护栏误报为 P0 回归。
        let body = handle_register_body();
        assert!(
            !body.is_empty(),
            "未能定位 handle_register 函数体（测试护栏自身失效，请检查锚点字符串）"
        );
        assert!(
            !body.contains(ADMIN_NAMES_ENV),
            "handle_register 不应引用管理员名单环境变量：公开注册端点禁止姓名匹配自动提权（P0，2026-11-23 已修复）"
        );
    }

    #[test]
    fn handle_register_must_not_call_agent_update() {
        let body = handle_register_body();
        assert!(
            !body.is_empty(),
            "未能定位 handle_register 函数体（测试护栏自身失效，请检查锚点字符串）"
        );
        assert!(
            !body.contains("agent_update"),
            "handle_register 内不应出现 agent_update：注册流程禁止任何提权调用（P0 回归护栏）"
        );
    }

    #[test]
    fn handle_register_must_not_grant_wildcard_namespace() {
        let body = handle_register_body();
        assert!(
            !body.is_empty(),
            "未能定位 handle_register 函数体（测试护栏自身失效，请检查锚点字符串）"
        );
        assert!(
            !body.contains("\"{},*\""),
            "handle_register 内不应出现通配命名空间追加：原提权块遗留（P0 回归护栏）"
        );
    }
}

/// P1-2 回归护栏（2026-11-23）：/api/documents/archive 任意绝对路径读封堵——
/// 白名单目录判定 + 敏感路径硬拒 + 扩展名以真实文件为准。
#[cfg(test)]
mod documents_archive_whitelist_tests {
    use super::{is_sensitive_archive_path, resolve_archive_path};

    /// 敏感路径黑名单：.svc-secrets 密钥目录与 pfaix_agents 脱敏映射目录，
    /// 含 `\` / `/` 与大小写变体一律拒绝；普通附件路径放行。
    #[test]
    fn sensitive_paths_are_hard_denied() {
        assert!(is_sensitive_archive_path(std::path::Path::new(
            "C:\\Users\\user\\.svc-secrets\\agent-core.env"
        )));
        assert!(is_sensitive_archive_path(std::path::Path::new(
            "C:/Users/user/.SVC-SECRETS/memoria.env"
        )));
        assert!(is_sensitive_archive_path(std::path::Path::new(
            "D:\\pfaix_agents\\mapping.json"
        )));
        assert!(is_sensitive_archive_path(std::path::Path::new(
            "D:/PFAIX_Agents/sub/x.pdf"
        )));
        // 白名单内的普通路径放行
        assert!(!is_sensitive_archive_path(std::path::Path::new(
            "C:\\attach\\report.pdf"
        )));
    }

    /// 白名单判定：白名单内文件放行；兄弟目录（attach_evil 非 attach 子级）、
    /// 白名单外路径、相对路径一律拒绝。
    #[test]
    fn whitelist_scopes_reads_to_attach_root() {
        let base = std::env::temp_dir().join(format!("acore-attach-test-{}", std::process::id()));
        let root = base.join("attach");
        let sibling = base.join("attach_evil");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();
        std::fs::write(root.join("report.pdf"), b"pdf").unwrap();
        std::fs::write(sibling.join("secret.env"), b"x").unwrap();
        let outside = base.join("outside.txt");
        std::fs::write(&outside, b"x").unwrap();

        // 白名单内：放行并返回归一化路径
        let inside = resolve_archive_path(&root, &root.join("report.pdf").to_string_lossy());
        assert_eq!(
            inside.unwrap(),
            std::fs::canonicalize(root.join("report.pdf")).unwrap()
        );
        // 兄弟目录（attach_evil）：Path::starts_with 按组件比较，不得误命中 attach
        let sib = resolve_archive_path(&root, &sibling.join("secret.env").to_string_lossy());
        assert_eq!(sib.unwrap_err(), "outside");
        // 白名单外任意绝对路径：拒绝（修复前这里会被放行读取）
        let out = resolve_archive_path(&root, &outside.to_string_lossy());
        assert_eq!(out.unwrap_err(), "outside");
        // 相对路径：拒绝
        assert_eq!(resolve_archive_path(&root, "report.pdf").unwrap_err(), "abs");
        // 不存在的目标：missing（与目录不存在统一，防差异探测）
        let gone = resolve_archive_path(&root, &root.join("nope.pdf").to_string_lossy());
        assert_eq!(gone.unwrap_err(), "missing");

        let _ = std::fs::remove_dir_all(&base);
    }

    /// Windows 大小写不敏感：canonicalize 归一后大小写变体应命中白名单内目标
    /// （canonicalize 返回磁盘真实大小写，starts_with 组件比较自动归一）。
    #[cfg(windows)]
    #[test]
    fn whitelist_matches_case_insensitive_on_windows() {
        let base =
            std::env::temp_dir().join(format!("acore-attach-case-{}", std::process::id()));
        let root = base.join("attach");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("Report.PDF"), b"pdf").unwrap();
        let via_upper =
            resolve_archive_path(&root, &root.join("REPORT.pdf").to_string_lossy());
        assert!(via_upper.is_ok(), "大小写变体应经 canonicalize 归一后命中");
        let _ = std::fs::remove_dir_all(&base);
    }
}

/// 单元 C 失败用例：/api/register 不得回传已存在身份的凭据
/// （SPEC_auth_xtag.md 第 5b 节，测试先行部分）。
///
/// 测试设施取自 crate::test_support（由 src/auth.rs 的 xtag_gate_tests
/// 原样搬出）。安全闸（硬要求）：构造完 AppState 之后、调用 handle_register
/// 之前必须立刻调用 assert_safe_server，Config.server 绝不许落回
/// 缺省的生产 memoria。假 memoria 只记录方法名与布尔判定，
/// 断言消息不放任何 key 的值、缓存值或请求体。
#[cfg(test)]
mod register_preflight_tests {
    use axum::extract::State;
    use axum::Json;

    use crate::test_support::{assert_safe_server, build_state, FakeMemoria};

    use super::{handle_register, RegisterRequest, RegisterResponse};

    /// handle_register 拼出的既有身份名（COMPANY_department_name）。
    const EXISTING_AGENT_ID: &str = "cs-pufa-2nd-thermal_engineering_zhangsan";
    /// 假 memoria 对既有身份回传的假 badge（模拟库内真实凭据）。
    const EXISTING_BADGE: &str = "test-badge-existing";
    /// 假 memoria 对新身份回传的假 badge（FakeMemoria register_agent 默认分支）。
    const NEW_BADGE: &str = "test-badge-minted-other";
    /// 用例 5 的目标身份名（COMPANY_department_name；与假服务畸形载荷首行 decoy 一致）。
    const TARGET_AGENT_ID: &str = "cs-pufa-2nd-thermal_engineering_zhaoliu";
    /// 用例 6 的请求姓名；agent_id 由 handle_register 按
    /// `{COMPANY}_engineering_{name}` 派生，派生结果见下一条常量。
    const MALFORMED_CASE_NAME: &str = "sunqi";
    /// 用例 6 派生出的身份名，必须与 `register_req("engineering", MALFORMED_CASE_NAME)` 一致。
    const MALFORMED_CASE_AGENT_ID: &str = "cs-pufa-2nd-thermal_engineering_sunqi";

    /// 最小 RegisterRequest：handle_register 只消费 department / name 等清洗字段。
    fn register_req(department: &str, name: &str) -> RegisterRequest {
        RegisterRequest {
            name: name.to_string(),
            department: department.to_string(),
            company: "cs-pufa-2nd-thermal".to_string(),
            project: String::new(),
            div: String::new(),
            display_name: String::new(),
            department_display: String::new(),
        }
    }

    /// P2-4：断言每次 agent_list 都以 admin 身份发出。假服务只存布尔，
    /// 这里看的不是请求头的值，而是配对判定；真实 memoria 下非 admin 恒
    /// admin required，预检整体不可用。
    fn assert_agent_list_used_admin(fake: &FakeMemoria) {
        let flags = fake.shared.agent_list_admin_id.lock().unwrap().clone();
        assert!(
            !flags.is_empty(),
            "agent_list must have been called at least once"
        );
        assert!(
            flags.iter().all(|ok| *ok),
            "every agent_list must be sent with X-Agent-Id=admin (flags={flags:?})"
        );
    }

    /// 调 handle_register 并读回 (HTTP 状态码, 载荷)。
    /// `ip` 为 None 等价于无 ConnectInfo（未知来源桶）。
    async fn call_register(
        st: &std::sync::Arc<crate::state::AppState>,
        req: RegisterRequest,
        ip: Option<std::net::IpAddr>,
    ) -> (u16, RegisterResponse) {
        let connect = ip.map(|ip| {
            axum::extract::Extension(axum::extract::ConnectInfo(
                std::net::SocketAddr::new(ip, 0),
            ))
        });
        let resp = handle_register(State(st.clone()), connect, Json(req)).await;
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("register response body");
        let body: RegisterResponse =
            serde_json::from_slice(&bytes).expect("register response JSON");
        (status, body)
    }

    /// 用例 1（先红后绿）：已存在身份不得经 /api/register 领到凭据。
    /// badge_token 断言排在 ok 之前：修之前这条红在 badge_token 不为空上。
    #[tokio::test]
    async fn register_existing_identity_returns_no_badge() {
        let fake = FakeMemoria::spawn_with_agents(&[EXISTING_AGENT_ID]);
        fake.set_register_badge_override(EXISTING_BADGE);
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let (_status, resp) =
            call_register(&env.st, register_req("engineering", "zhangsan"), None).await;

        let badge_empty = resp.badge_token.is_empty();
        assert!(
            badge_empty,
            "existing identity must not receive a badge (badge_empty={badge_empty})"
        );
        let ok = resp.ok;
        assert!(!ok, "existing identity registration must be rejected (ok={ok})");

        let saw_register = fake
            .shared
            .methods
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.as_str() == "register_agent");
        assert!(
            !saw_register,
            "fake memoria must not receive register_agent (saw={saw_register})"
        );

        assert_agent_list_used_admin(&fake);

        let cached = env
            .st
            .auth_cache
            .lock()
            .await
            .contains_key(EXISTING_AGENT_ID);
        assert!(
            !cached,
            "auth_cache must not contain the existing identity (contains={cached})"
        );
    }

    /// 用例 2（回归守护）：新身份仍应拿到假服务发的假 badge。改前改后都绿。
    #[tokio::test]
    async fn register_new_identity_still_returns_badge() {
        let fake = FakeMemoria::spawn();
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let (_status, resp) =
            call_register(&env.st, register_req("engineering", "lisi"), None).await;
        let ok = resp.ok;
        assert!(ok, "new identity registration must succeed (ok={ok})");
        let badge_ok = resp.badge_token == NEW_BADGE;
        assert!(
            badge_ok,
            "new identity must receive the minted badge (badge_ok={badge_ok})"
        );
    }

    /// 用例 3：预检不可达时 fail-closed（ok 假、badge 空）。
    /// 改前改后都绿（改前 register_agent 同样打不通），如实申报无独立红灯。
    #[tokio::test]
    async fn register_fails_closed_when_preflight_unreachable() {
        let env = build_state("http://127.0.0.1:1").await;
        assert_safe_server(&env.st).await;
        let (_status, resp) =
            call_register(&env.st, register_req("engineering", "wangwu"), None).await;
        let ok = resp.ok;
        assert!(!ok, "unreachable preflight must fail closed (ok={ok})");
        let badge_empty = resp.badge_token.is_empty();
        assert!(
            badge_empty,
            "unreachable preflight must not return a badge (badge_empty={badge_empty})"
        );
    }

    /// 用例 4（源码锚定）：handle_register 里预检 memoria_agent_exists 必须
    /// 早于 register_agent。锚点与目标字面量均用 concat! 分段拼接，
    /// 避免本测试自身字面量自匹配（同时不破坏同文件
    /// register_escalation_regression_tests 的锚点命中次数断言）。
    #[test]
    fn register_preflight_calls_agent_exists_before_register_agent() {
        const SOURCE: &str = include_str!("identity.rs");
        let start_anchor: &str = concat!("pub(crate) async fn ", "handle_register(");
        let end_anchor: &str = concat!("struct Agent", "RepairRequest");
        // 取调用处带引号的工具名字面量，绕开函数体注释里先出现的无引号字样。
        let register_needle: &str = concat!("\"", "register_agent", "\"");
        let exists_needle: &str = concat!("memoria_agent_exists", "(");
        let body: &str = SOURCE
            .split(start_anchor)
            .nth(1)
            .expect("handle_register definition")
            .split(end_anchor)
            .next()
            .expect("handle_register body end anchor");
        assert!(
            !body.is_empty(),
            "未能定位 handle_register 函数体（测试护栏自身失效，请检查锚点字符串）"
        );
        let register_pos = body
            .find(register_needle)
            .expect("register_agent call site in handle_register");
        let exists_pos = body
            .find(exists_needle)
            .expect("handle_register must call memoria_agent_exists before register_agent");
        assert!(
            exists_pos < register_pos,
            "memoria_agent_exists must be called before register_agent (exists_pos={exists_pos}, register_pos={register_pos})"
        );
    }

    /// 用例 5：agent_list 返回非 ok 时必须 fail-closed——不调 register_agent、
    /// 不回凭据、不写 auth_cache。本用例让字面 M5（Err 分支删掉早退、落空
    /// 继续走注册）变红：注册分支在本用例里是可达且会发假 badge 的。
    #[tokio::test]
    async fn register_fails_closed_when_agent_list_errors() {
        let fake = FakeMemoria::spawn();
        fake.set_agent_list_fail(true);
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let (_status, resp) =
            call_register(&env.st, register_req("engineering", "zhaoliu"), None).await;

        let ok = resp.ok;
        assert!(!ok, "agent_list error must fail closed (ok={ok})");
        let badge_empty = resp.badge_token.is_empty();
        assert!(
            badge_empty,
            "agent_list error must not return a badge (badge_empty={badge_empty})"
        );

        let saw_register = fake
            .shared
            .methods
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.as_str() == "register_agent");
        assert!(
            !saw_register,
            "fake memoria must not receive register_agent (saw={saw_register})"
        );

        assert_agent_list_used_admin(&fake);

        let cached = env
            .st
            .auth_cache
            .lock()
            .await
            .contains_key(TARGET_AGENT_ID);
        assert!(
            !cached,
            "auth_cache must not contain the identity (contains={cached})"
        );
    }

    /// 用例 6：agent_list 含畸形 agent 行时必须 fail-closed。任一行不是对象、
    /// 或缺字符串 agent_id，形状校验即失败——绝不允许把「解析不了」当成
    /// 「不存在」并放行 register_agent。
    #[tokio::test]
    async fn register_fails_closed_on_malformed_agent_list() {
        let fake = FakeMemoria::spawn();
        fake.set_agent_list_malformed(true);
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let (_status, resp) =
            call_register(&env.st, register_req("engineering", MALFORMED_CASE_NAME), None).await;

        let ok = resp.ok;
        assert!(!ok, "malformed agent_list must fail closed (ok={ok})");
        let badge_empty = resp.badge_token.is_empty();
        assert!(
            badge_empty,
            "malformed agent_list must not return a badge (badge_empty={badge_empty})"
        );

        let saw_register = fake
            .shared
            .methods
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.as_str() == "register_agent");
        assert!(
            !saw_register,
            "fake memoria must not receive register_agent (saw={saw_register})"
        );

        // P3-D：本端点只缓存**本次请求**的 agent_id（handle_register 只在
        // memoria_ok 时写 auth_cache，键取自本地拼出的 agent_id）。所以 decoy
        // 与本身份都不可能在缓存里。这是对「缓存写入范围」的正面断言：把
        // insert 挪到预检之前、或改成按 agent_list 行写入，这里即红。
        let (cached_decoy, cached_new) = {
            let cache = env.st.auth_cache.lock().await;
            (
                cache.contains_key(TARGET_AGENT_ID),
                cache.contains_key(MALFORMED_CASE_AGENT_ID),
            )
        };
        assert!(
            !cached_decoy,
            "auth_cache must not contain the decoy identity — 本端点不按 agent_list 行写缓存 (contains={cached_decoy})"
        );
        assert!(
            !cached_new,
            "auth_cache must not contain the identity (contains={cached_new})"
        );
    }

    /// P2-5 拒绝文案：公司身份无口令登录、repair 不换 badge，
    /// 文案必须指向真实的「管理员重新签发」路径。
    #[tokio::test]
    async fn existing_identity_rejection_points_to_badge_rereissue() {
        let fake = FakeMemoria::spawn_with_agents(&[EXISTING_AGENT_ID]);
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let (_status, resp) =
            call_register(&env.st, register_req("engineering", "zhangsan"), None).await;
        assert_eq!(
            resp.error.as_deref(),
            Some("该身份已注册。凭据丢失或重装后无法使用，请联系管理员重新签发凭据。"),
            "拒绝文案必须指向管理员重新签发凭据"
        );
    }
}

#[cfg(test)]
mod register_rate_limit_tests {
    use axum::extract::State;
    use axum::Json;

    use crate::state::AppState;
    use crate::test_support::{
        assert_safe_server, build_state, identity_audit_action_seen, identity_audit_events,
        FakeMemoria,
    };

    use super::{handle_register, RegisterRequest};

    /// 超限响应的固定文案。
    const LIMITED_ERROR: &str = "请求过于频繁，请稍后再试";

    fn register_req(name: &str) -> RegisterRequest {
        RegisterRequest {
            name: name.to_string(),
            department: "engineering".to_string(),
            company: "cs-pufa-2nd-thermal".to_string(),
            project: String::new(),
            div: String::new(),
            display_name: String::new(),
            department_display: String::new(),
        }
    }

    fn ip(a: u8, b: u8) -> std::net::IpAddr {
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, a, b))
    }

    /// 调 handler 并读回 (状态码, 原始 JSON 载荷)。429 载荷不是
    /// RegisterResponse 形状，保留原始体以便逐键断言。
    async fn call_raw(
        st: &std::sync::Arc<AppState>,
        req: RegisterRequest,
        src: Option<std::net::IpAddr>,
    ) -> (u16, serde_json::Value) {
        let connect = src.map(|ip| {
            axum::extract::Extension(axum::extract::ConnectInfo(
                std::net::SocketAddr::new(ip, 0),
            ))
        });
        let resp = handle_register(State(st.clone()), connect, Json(req)).await;
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("register response body");
        let body: serde_json::Value =
            serde_json::from_slice(&bytes).expect("register response JSON");
        (status, body)
    }

    fn method_count(fake: &FakeMemoria, name: &str) -> usize {
        fake.shared
            .methods
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.as_str() == name)
            .count()
    }

    /// 同一 IP 第 11 次：429，且不得新增预检/注册调用；审计有 register_rate_limited。
    #[tokio::test]
    async fn same_ip_eleventh_request_is_limited_before_preflight() {
        let fake = FakeMemoria::spawn();
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        for i in 0..10 {
            let (status, body) =
                call_raw(&env.st, register_req(&format!("u{i}")), Some(ip(1, 10))).await;
            assert_eq!(status, 200, "窗口内第 {} 次应正常处理", i + 1);
            assert_eq!(
                body["ok"].as_bool(),
                Some(true),
                "窗口内第 {} 次应成功注册",
                i + 1
            );
        }
        let before = method_count(&fake, "agent_list");
        assert_eq!(before, 10, "前 10 次各应触发一次预检 agent_list");
        let (status, body) =
            call_raw(&env.st, register_req("u10"), Some(ip(1, 10))).await;
        assert_eq!(status, 429, "同 IP 第 11 次应被限");
        assert_eq!(
            body,
            serde_json::json!({"ok": false, "error": LIMITED_ERROR}),
            "超限响应体必须是固定形状与文案"
        );
        assert_eq!(
            method_count(&fake, "agent_list"),
            before,
            "被限请求不得再触发 agent_list 预检"
        );
        assert_eq!(
            method_count(&fake, "register_agent"),
            10,
            "被限请求不得再调 register_agent"
        );
        assert!(
            identity_audit_action_seen(&env.st, "register_rate_limited"),
            "超限必须写审计事件 register_rate_limited"
        );
    }

    /// 不同 IP 各有独立窗口：A 被限后 B 仍可注册。
    #[tokio::test]
    async fn different_ips_have_independent_windows() {
        let fake = FakeMemoria::spawn();
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        for i in 0..10 {
            let (status, _) =
                call_raw(&env.st, register_req(&format!("a{i}")), Some(ip(1, 10))).await;
            assert_eq!(status, 200, "IP A 窗口内第 {} 次应放行", i + 1);
        }
        let (status, _) =
            call_raw(&env.st, register_req("a10"), Some(ip(1, 10))).await;
        assert_eq!(status, 429, "IP A 第 11 次应被限");
        let (status, body) =
            call_raw(&env.st, register_req("b0"), Some(ip(2, 20))).await;
        assert_eq!(status, 200, "IP B 首次请求不应受 IP A 影响");
        assert_eq!(body["ok"].as_bool(), Some(true), "IP B 首次应成功");
    }

    /// 未知来源（单测直调 handler，无 ConnectInfo）同样落固定桶并被限。
    #[tokio::test]
    async fn unknown_source_bucket_is_also_limited() {
        let fake = FakeMemoria::spawn();
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        for i in 0..10 {
            let (status, _) =
                call_raw(&env.st, register_req(&format!("n{i}")), None).await;
            assert_eq!(status, 200, "未知来源窗口内第 {} 次应放行", i + 1);
        }
        let (status, body) =
            call_raw(&env.st, register_req("n10"), None).await;
        assert_eq!(status, 429, "未知来源第 11 次应被限，不得放行");
        assert_eq!(
            body,
            serde_json::json!({"ok": false, "error": LIMITED_ERROR}),
            "未知来源超限响应体必须是固定形状"
        );
    }

    /// 超限响应体与审计事件独立钉住，单列便于对账。
    #[tokio::test]
    async fn rate_limited_response_body_and_audit_event() {
        let fake = FakeMemoria::spawn();
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        for i in 0..10 {
            let _ =
                call_raw(&env.st, register_req(&format!("r{i}")), Some(ip(3, 30))).await;
        }
        let (status, body) =
            call_raw(&env.st, register_req("r10"), Some(ip(3, 30))).await;
        assert_eq!(status, 429);
        assert_eq!(body["ok"].as_bool(), Some(false), "超限 ok 必须为 false");
        assert_eq!(
            body["error"].as_str(),
            Some(LIMITED_ERROR),
            "超限文案必须固定"
        );
        assert_eq!(
            body.as_object().map(|o| o.len()),
            Some(2),
            "超限响应体应只有 ok/error 两键"
        );
        assert!(
            identity_audit_action_seen(&env.st, "register_rate_limited"),
            "必须写审计事件 register_rate_limited"
        );
    }

    /// P1-1（行为面红灯）：单 IP 洪水不得把全局窗口打满、连累另一个来源的
    /// 首次入职。同一来源刷 120 次（其中 110 次被 per-IP 拒）后，全新来源
    /// 的首次注册必须仍是 200。修前被拒流量也计入全局 → 全局很快饱和 →
    /// 本用例的红就落在另一来源收到 429 上。
    #[tokio::test]
    async fn single_ip_flood_does_not_429_other_source() {
        let fake = FakeMemoria::spawn();
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        for i in 0..120 {
            let _ =
                call_raw(&env.st, register_req(&format!("f{i}")), Some(ip(1, 10))).await;
        }
        let (status, body) =
            call_raw(&env.st, register_req("victim"), Some(ip(9, 99))).await;
        assert_eq!(
            status, 200,
            "单 IP 洪水后，另一来源的首次注册不得被全局窗口拒绝 (body={body})"
        );
        assert_eq!(
            body["ok"].as_bool(),
            Some(true),
            "另一来源首次注册应成功 (body={body})"
        );
    }

    /// P2-B（红灯）：同一来源同一窗口内，第 2 次及以后的被拒不得再写审计。
    ///
    /// 修前每次 429 都 `audit.log_identity(...)`，未鉴权入口成了无上限写
    /// 放大器（现在每次都落共享持久 logger 的环形缓冲 + SQLite）。修后
    /// RegisterLimiter 只在「该来源本窗口首次被拒」时返回首次标记，handler
    /// 据此只审计一次。
    #[tokio::test]
    async fn repeated_denials_from_same_source_audit_once_per_window() {
        let fake = FakeMemoria::spawn();
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        // 打满单 IP 窗口（10 次），此后每次都是拒绝。
        for i in 0..10 {
            let (status, _) =
                call_raw(&env.st, register_req(&format!("d{i}")), Some(ip(4, 40))).await;
            assert_eq!(status, 200, "窗口内第 {} 次应放行", i + 1);
        }
        for n in 0..5 {
            let (status, _) =
                call_raw(&env.st, register_req("burst"), Some(ip(4, 40))).await;
            assert_eq!(status, 429, "第 {} 次连发仍应 429", n + 1);
        }
        assert_eq!(
            identity_audit_events(&env.st, "register_rate_limited").len(),
            1,
            "同一来源同一窗口内 5 次被拒只应写 1 条 register_rate_limited 审计"
        );
    }

    /// P2-B：被拒审计的明细必须带来源标识，被刷时才能定位机器。
    /// 取不到对端地址时写 unknown，与限流口径的「未知来源」桶一致。
    #[tokio::test]
    async fn rate_limited_audit_detail_carries_source_and_unknown_marker() {
        let fake = FakeMemoria::spawn();
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        // 已知来源：打满窗口后连发，取第一条（也是唯一一条）被拒审计的 detail。
        for i in 0..10 {
            let _ =
                call_raw(&env.st, register_req(&format!("s{i}")), Some(ip(6, 60))).await;
        }
        let _ = call_raw(&env.st, register_req("over"), Some(ip(6, 60))).await;
        let events = identity_audit_events(&env.st, "register_rate_limited");
        assert_eq!(events.len(), 1, "已知来源被拒应恰好写一条审计");
        assert!(
            events[0].detail.contains("source=192.168.6.60"),
            "被拒审计必须带来源 IP（实际 detail={}）",
            events[0].detail
        );
        // 未知来源桶：同一套路，detail 必须写 unknown。
        let _ = call_raw(&env.st, register_req("x"), None).await;
        for i in 0..9 {
            let _ = call_raw(&env.st, register_req(&format!("y{i}")), None).await;
        }
        let _ = call_raw(&env.st, register_req("z"), None).await;
        let events = identity_audit_events(&env.st, "register_rate_limited");
        let unknown = events
            .iter()
            .find(|e| e.detail.contains("source=unknown"))
            .expect("未知来源被拒也必须有审计");
        assert!(
            unknown.detail.contains("source=unknown"),
            "取不到来源时必须写 source=unknown（实际 detail={}）",
            unknown.detail
        );
    }
}

#[cfg(test)]
mod rotate_badge_tests {
    use axum::extract::State;
    use axum::http::HeaderMap;
    use axum::Json;

    use crate::state::{AppState, NsCacheEntry};
    use crate::test_support::{
        assert_safe_server, assert_safe_server_without_admin_key, build_state,
        build_state_with_admin_key, identity_audit_action_seen, identity_audit_reason_seen,
        FakeMemoria, ADMIN_TAG, TEST_KEY,
    };

    use super::{handle_agent_rotate_badge, RotateBadgeRequest};

    /// 轮换目标身份（COMPANY_department_name）。
    const TARGET: &str = "cs-pufa-2nd-thermal_engineering_zhangsan";
    /// 预置档案 display_name。
    const DISPLAY: &str = "固废部张三";
    /// 预置档案 namespace（逗号分隔两个 ns，验原样带回）。
    const NAMESPACE: &str = "agent/cs-pufa-2nd-thermal_engineering_zhangsan,org/cs-pufa-2nd-thermal/dept/engineering";
    /// 预置档案 permission。
    const PERMISSION: &str = "user";
    /// FakeMemoria 对新身份回传的假 badge。
    const NEW_BADGE: &str = "test-badge-minted-other";
    /// 轮换响应的固定提示。
    const NOTICE: &str = "新凭据只显示这一次，请通过安全渠道交给本人";

    /// admin 鉴权头：caller_id=admin 使 repair/rotate 口径判为管理员。
    fn admin_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("x-agent-id", axum::http::HeaderValue::from_static(ADMIN_TAG));
        h.insert("x-agent-key", axum::http::HeaderValue::from_static(TEST_KEY));
        h
    }

    /// P2-C：`caller_id == "admin"` 这个半边**只有**本用例在守。
    ///
    /// 线上线格式与 admin_headers() 必须逐字相同（身份就是字面 admin）——判别力
    /// 不来自请求头，而来自假服务侧：用例先调 `clear_admin_tag_star()`，让
    /// get_allowed_ns 对 admin 回普通 ns，于是 `|| allowed_ns.iter().any(|n| n == "*")`
    /// 半边必然为假，`is_admin` 只剩 caller_id 半边能成立。删掉那半边本用例即 403 红。
    ///
    /// 单独成一个命名夹具而不是直接复用 admin_headers()：让「只靠 caller_id 放行」
    /// 这件事在读测试时一眼可见，也挡住日后有人把两条用例合并回同一套头。
    fn admin_caller_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("x-agent-id", axum::http::HeaderValue::from_static(ADMIN_TAG));
        h.insert("x-agent-key", axum::http::HeaderValue::from_static(TEST_KEY));
        h
    }

    /// 普通同事鉴权头：无 admin 身份也无通配 ns。
    fn caller_headers(agent_id: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            "x-agent-id",
            axum::http::HeaderValue::from_str(agent_id).expect("agent_id header"),
        );
        h.insert("x-agent-key", axum::http::HeaderValue::from_static(TEST_KEY));
        h
    }

    fn req(agent_id: &str) -> RotateBadgeRequest {
        RotateBadgeRequest {
            agent_id: agent_id.to_string(),
        }
    }

    /// 调 handler 并读回 (状态码, JSON 载荷)。
    async fn call(
        st: &std::sync::Arc<AppState>,
        headers: HeaderMap,
        agent_id: &str,
    ) -> (u16, serde_json::Value) {
        let resp =
            handle_agent_rotate_badge(State(st.clone()), headers, Json(req(agent_id))).await;
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("rotate response body");
        let body: serde_json::Value =
            serde_json::from_slice(&bytes).expect("rotate response JSON");
        (status, body)
    }

    /// 只取档案相关工具的调用序列（initialize/get_allowed_ns 等不计）。
    fn tool_sequence(fake: &FakeMemoria) -> Vec<String> {
        fake.shared
            .methods
            .lock()
            .unwrap()
            .iter()
            .filter(|m| {
                matches!(
                    m.as_str(),
                    "agent_list" | "agent_revoke" | "register_agent" | "agent_update"
                )
            })
            .cloned()
            .collect()
    }

    /// P3-C：agent_id 超过 200 字符 → 400，且绝不调 agent_list。
    ///
    /// 长度上限只挡已通过 admin 鉴权的调用方，不是对外攻击面；但超长 id 会
    /// 整段进审计 detail 与上游请求，属健壮性缺口。空串分支已经存在，
    /// 这里把长度分支紧挨着它放，读代码时两条输入清洗口径在一起。
    #[tokio::test]
    async fn rotate_rejects_oversized_agent_id_with_400_without_list() {
        let fake = FakeMemoria::spawn();
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let oversized = "z".repeat(201);
        let (status, body) = call(&env.st, admin_headers(), &oversized).await;
        assert_eq!(status, 400, "超过 200 字符的 agent_id 应 400 (body={body})");
        assert_eq!(
            body["error"].as_str(),
            Some("agent_id 过长（上限 200 字符）"),
            "400 文案固定"
        );
        assert_eq!(
            tool_sequence(&fake),
            Vec::<String>::new(),
            "超长 agent_id 不得触发任何上游调用（含 agent_list）"
        );
    }

    /// P2-7（红灯）：轮换进行中时，第二个并发请求必须 409，且不得触发
    /// 任何 revoke / register。
    ///
    /// 时序靠假服务的确定性阻塞点，不靠 sleep 猜：第一个请求被钉在
    /// agent_revoke 上（此时 rotate_lock 已被它持有），测试确认 `blocked_waiting`
    /// 真的到 1 之后才发第二个请求。第二个请求必须在 try_lock 上失败并 409，
    /// 否则本用例在修前会看到第二次 agent_revoke（红）。
    #[tokio::test]
    async fn concurrent_rotate_while_in_progress_returns_409_without_upstream_writes() {
        let fake = FakeMemoria::spawn();
        fake.set_rotate_agent(TARGET, DISPLAY, NAMESPACE, PERMISSION);
        fake.set_block_tool("agent_revoke");
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;

        let st1 = env.st.clone();
        let first = tokio::spawn(async move { call(&st1, admin_headers(), TARGET).await });
        // 确定性地等第一个请求真的停住（停在 revoke 里 = 锁已持有）。
        let fake_for_wait = fake.clone_handle();
        let arrived = tokio::task::spawn_blocking(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                if fake_for_wait.blocked_waiting() >= 1 {
                    return true;
                }
                if std::time::Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        })
        .await
        .expect("join blocked-arrival watcher");
        assert!(
            arrived,
            "第一个轮换请求没有停在 agent_revoke 阻塞点上，并发窗口不成立"
        );
        // 此刻第一个请求持有 rotate_lock 并停在 revoke 里。
        let seq_before_second = tool_sequence(&fake);
        let (status, body) = call(&env.st, admin_headers(), TARGET).await;
        assert_eq!(
            status, 409,
            "轮换进行中第二个请求应 409 (body={body})"
        );
        assert!(
            body.get("badge_token").is_none(),
            "409 不得携带任何徽章 (body={body})"
        );
        assert_eq!(
            tool_sequence(&fake),
            seq_before_second,
            "第二个请求被锁挡住后不得再触发任何上游工具调用（revoke/register）"
        );
        // 放行第一个请求，收尾避免任务泄漏。
        fake.release_block();
        let (first_status, first_body) = first.await.expect("first rotate task");
        assert_eq!(first_status, 200, "第一个请求放行后应成功 (body={first_body})");
    }

    /// P2-7（红灯）：轮换结束后锁已释放，新的轮换正常成功。
    ///
    /// 防守卫被意外持有过久或泄漏——如果守卫没随函数返回释放，第二次调用
    /// 会永远 409。这里不做并发，只验证顺序两次调用都成功。
    #[tokio::test]
    async fn rotate_lock_is_released_after_previous_rotation_returns() {
        let fake = FakeMemoria::spawn();
        fake.set_rotate_agent(TARGET, DISPLAY, NAMESPACE, PERMISSION);
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let (s1, b1) = call(&env.st, admin_headers(), TARGET).await;
        assert_eq!(s1, 200, "第一次轮换应成功 (body={b1})");
        let (s2, b2) = call(&env.st, admin_headers(), TARGET).await;
        assert_eq!(
            s2, 200,
            "第一次轮换返回后锁必须已释放，第二次轮换应成功 (body={b2})"
        );
        assert_eq!(b2["ok"].as_bool(), Some(true), "第二次响应 ok 必须为 true");
    }

    /// 调用顺序恰为 agent_list → agent_revoke → agent_register，
    /// 且重建参数带回原 display_name / namespace / permission。
    #[tokio::test]
    async fn rotate_calls_list_revoke_register_in_order_and_restores_fields() {
        let fake = FakeMemoria::spawn();
        fake.set_rotate_agent(TARGET, DISPLAY, NAMESPACE, PERMISSION);
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let (status, body) = call(&env.st, admin_headers(), TARGET).await;
        assert_eq!(status, 200, "轮换应成功 (body={body})");
        assert_eq!(body["ok"].as_bool(), Some(true), "响应 ok 必须为 true");
        assert_eq!(
            body["badge_token"].as_str(),
            Some(NEW_BADGE),
            "应返回新徽章"
        );
        assert_eq!(body["agent_id"].as_str(), Some(TARGET), "agent_id 应回显");
        assert_eq!(body["notice"].as_str(), Some(NOTICE), "notice 文案固定");
        assert_eq!(
            body.as_object().map(|o| o.len()),
            Some(4),
            "响应应只有 ok/agent_id/badge_token/notice 四键"
        );
        assert_eq!(
            tool_sequence(&fake),
            vec!["agent_list", "agent_revoke", "register_agent"],
            "调用顺序必须恰为 list → revoke → register"
        );
        let args = fake.shared.rotate_register_args.lock().unwrap().clone();
        assert_eq!(args.len(), 1, "register_agent 应只调用一次");
        assert_eq!(
            args[0],
            (
                DISPLAY.to_string(),
                NAMESPACE.to_string(),
                PERMISSION.to_string()
            ),
            "重建参数必须带回原档案字段"
        );
        // P2-6：成功审计必须有断言守护。把成功审计整段删掉，本用例应红。
        assert!(
            identity_audit_action_seen(&env.st, "agent_badge_rotated"),
            "成功路径必须写审计 agent_badge_rotated"
        );
        assert!(
            !identity_audit_action_seen(&env.st, "agent_badge_rotate_failed"),
            "成功路径不得写 agent_badge_rotate_failed"
        );
        assert!(
            !identity_audit_action_seen(&env.st, "agent_badge_rotate_partial"),
            "成功路径不得写 agent_badge_rotate_partial"
        );
    }

    /// 身份不存在（或已归档）：404，且绝不调 revoke。
    #[tokio::test]
    async fn rotate_missing_identity_returns_404_without_revoke() {
        let fake = FakeMemoria::spawn();
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let (status, body) = call(&env.st, admin_headers(), TARGET).await;
        assert_eq!(status, 404, "不存在的身份应 404 (body={body})");
        assert_eq!(
            body["error"].as_str(),
            Some("身份不存在或已归档；恢复归档身份按运维手册执行"),
            "404 文案固定"
        );
        assert_eq!(
            tool_sequence(&fake),
            vec!["agent_list"],
            "只应调 agent_list，不得 revoke/register"
        );
        // P2-3：404 必须留痕（denied + reason=target_not_found）。
        assert!(
            identity_audit_action_seen(&env.st, "agent_badge_rotate_denied"),
            "404 必须写审计 agent_badge_rotate_denied"
        );
        assert!(
            identity_audit_reason_seen(&env.st, "agent_badge_rotate_denied", "target_not_found"),
            "404 审计必须带 reason=target_not_found"
        );
    }

    /// admin 目标被拒：400，不删行。
    #[tokio::test]
    async fn rotate_rejects_admin_target() {
        let fake = FakeMemoria::spawn();
        // agent_list 需先能看到 admin 行，才能走到 admin 拒绝分支。
        fake.set_rotate_agent(
            ADMIN_TAG,
            "admin",
            "org/cs-pufa-2nd-thermal",
            "admin",
        );
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let (status, body) = call(&env.st, admin_headers(), ADMIN_TAG).await;
        assert_eq!(status, 400, "admin 不允许轮换 (body={body})");
        assert_eq!(
            body["error"].as_str(),
            Some("admin 身份不允许轮换徽章")
        );
        assert_eq!(
            tool_sequence(&fake),
            vec!["agent_list"],
            "拒绝 admin 时不得删行"
        );
        // P2-3：轮换 admin 目标被拒必须留痕（denied + reason=admin_target）。
        assert!(
            identity_audit_action_seen(&env.st, "agent_badge_rotate_denied"),
            "admin 目标拒绝必须写审计 agent_badge_rotate_denied"
        );
        assert!(
            identity_audit_reason_seen(&env.st, "agent_badge_rotate_denied", "admin_target"),
            "admin 目标拒绝审计必须带 reason=admin_target"
        );
    }

    /// 重建失败两次，第三次成功。
    #[tokio::test]
    async fn rotate_succeeds_on_third_rebuild_attempt() {
        let fake = FakeMemoria::spawn();
        fake.set_rotate_agent(TARGET, DISPLAY, NAMESPACE, PERMISSION);
        fake.set_register_fail_remaining(2);
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let (status, body) = call(&env.st, admin_headers(), TARGET).await;
        assert_eq!(status, 200, "第三次应成功 (body={body})");
        assert_eq!(body["badge_token"].as_str(), Some(NEW_BADGE));
        let register_attempts = tool_sequence(&fake)
            .iter()
            .filter(|m| *m == "register_agent")
            .count();
        assert_eq!(register_attempts, 3, "应重试到第三次");
        assert!(
            !identity_audit_action_seen(&env.st, "agent_badge_rotate_failed"),
            "最终成功不得写失败审计"
        );
    }

    /// 三次全失败：500 + 失败审计，身份已删。
    #[tokio::test]
    async fn rotate_all_rebuild_failures_returns_500_and_audits() {
        let fake = FakeMemoria::spawn();
        fake.set_rotate_agent(TARGET, DISPLAY, NAMESPACE, PERMISSION);
        fake.set_register_fail_remaining(3);
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let (status, body) = call(&env.st, admin_headers(), TARGET).await;
        assert_eq!(status, 500, "三次失败应 500 (body={body})");
        assert_eq!(
            body["error"].as_str(),
            Some("重签失败，身份已移除，请让本人重新走注册")
        );
        assert!(
            identity_audit_action_seen(&env.st, "agent_badge_rotate_failed"),
            "必须写审计 agent_badge_rotate_failed"
        );
        assert!(
            !identity_audit_action_seen(&env.st, "agent_badge_rotate_partial"),
            "register 从未成功不得记 agent_badge_rotate_partial（两种终态互斥）"
        );
        assert_eq!(
            tool_sequence(&fake),
            vec![
                "agent_list",
                "agent_revoke",
                "register_agent",
                "register_agent",
                "register_agent"
            ],
            "应先 revoke 再重试 register 三次"
        );
    }

    /// 成功后 auth_cache 里该身份的旧条目必须消失。
    #[tokio::test]
    async fn rotate_success_evicts_old_auth_cache_entry() {
        let fake = FakeMemoria::spawn();
        fake.set_rotate_agent(TARGET, DISPLAY, NAMESPACE, PERMISSION);
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        env.st.auth_cache.lock().await.insert(
            TARGET.to_string(),
            ("old-badge-value".to_string(), std::time::Instant::now()),
        );
        let (status, _) = call(&env.st, admin_headers(), TARGET).await;
        assert_eq!(status, 200);
        let still_cached = env.st.auth_cache.lock().await.contains_key(TARGET);
        assert!(!still_cached, "旧凭据条目必须从 auth_cache 删除");
    }

    /// 非管理员：403，不得触碰 memoria 档案。
    #[tokio::test]
    async fn rotate_forbidden_for_non_admin() {
        let fake = FakeMemoria::spawn();
        fake.set_rotate_agent(TARGET, DISPLAY, NAMESPACE, PERMISSION);
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let headers = caller_headers("cs-pufa-2nd-thermal_engineering_lisi");
        let (status, body) = call(&env.st, headers, TARGET).await;
        assert_eq!(status, 403, "非 admin 应 403 (body={body})");
        assert_eq!(body["error"].as_str(), Some("需要 admin 身份"));
        assert_eq!(
            tool_sequence(&fake),
            Vec::<String>::new(),
            "403 不得调 agent_list/revoke/register"
        );
        // P2-3：403 必须留痕（denied + reason=not_admin）。
        assert!(
            identity_audit_action_seen(&env.st, "agent_badge_rotate_denied"),
            "403 必须写审计 agent_badge_rotate_denied"
        );
        assert!(
            identity_audit_reason_seen(&env.st, "agent_badge_rotate_denied", "not_admin"),
            "403 审计必须带 reason=not_admin"
        );
    }

    /// permission 非 user 时必须 agent_update 回补，否则 admin 被降级。
    #[tokio::test]
    async fn rotate_restores_non_user_permission_via_agent_update() {
        let fake = FakeMemoria::spawn();
        fake.set_rotate_agent(TARGET, DISPLAY, NAMESPACE, "admin");
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let (status, body) = call(&env.st, admin_headers(), TARGET).await;
        assert_eq!(status, 200, "轮换应成功 (body={body})");
        assert_eq!(
            tool_sequence(&fake),
            vec![
                "agent_list",
                "agent_revoke",
                "register_agent",
                "agent_update"
            ],
            "permission 回补必须紧跟 register"
        );
        let updates = fake.shared.rotate_update_args.lock().unwrap().clone();
        assert_eq!(
            updates.last(),
            Some(&(NAMESPACE.to_string(), "admin".to_string())),
            "agent_update 必须带回原 namespace 与 permission"
        );
    }

    /// P1-2（红灯）：agent_revoke 回 deleted:0（DELETE 被吞错 / 行没删掉）时，
    /// 端点必须 502、不得交出任何徽章、不得继续 register，并写失败审计。
    #[tokio::test]
    async fn rotate_revoke_deleted_zero_returns_502_without_badge() {
        let fake = FakeMemoria::spawn();
        fake.set_rotate_agent(TARGET, DISPLAY, NAMESPACE, PERMISSION);
        // 行状态：目标在库内持有旧徽章；revoke 删除未生效（deleted:0）。
        fake.set_live_badge(TARGET, "test-badge-stale-existing");
        fake.set_revoke_deleted_zero_remaining(1);
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let (status, body) = call(&env.st, admin_headers(), TARGET).await;
        assert_eq!(status, 502, "deleted:0 应 502 (body={body})");
        assert!(
            body.get("badge_token").is_none(),
            "deleted:0 的响应不得携带任何徽章 (body={body})"
        );
        assert_eq!(
            tool_sequence(&fake),
            vec!["agent_list", "agent_revoke"],
            "deleted:0 后不得继续 register_agent"
        );
        assert!(
            identity_audit_action_seen(&env.st, "agent_badge_rotate_failed"),
            "deleted:0 必须写 agent_badge_rotate_failed 审计"
        );
        assert!(
            identity_audit_reason_seen(&env.st, "agent_badge_rotate_failed", "revoke_deleted_zero"),
            "失败审计必须带 reason=revoke_deleted_zero"
        );
    }

    /// P1-2 配套（P2-5 行状态建模）：正常删行后返回的徽章必须与轮换前不同，
    /// 钉住「新凭据确实取代旧凭据」这条核心保证。
    #[tokio::test]
    async fn rotate_success_returns_badge_different_from_pre_rotation() {
        let fake = FakeMemoria::spawn();
        fake.set_rotate_agent(TARGET, DISPLAY, NAMESPACE, PERMISSION);
        fake.set_live_badge(TARGET, "test-badge-stale-existing");
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let (status, body) = call(&env.st, admin_headers(), TARGET).await;
        assert_eq!(status, 200, "轮换应成功 (body={body})");
        let new_badge = body["badge_token"].as_str().unwrap_or("");
        assert!(!new_badge.is_empty(), "成功必须返回新徽章 (body={body})");
        assert_ne!(
            new_badge, "test-badge-stale-existing",
            "返回的徽章必须与轮换前不同（旧凭据已随删行失效）"
        );
    }

    /// P1-3（红灯）：register 成功而 agent_update 三次失败时，终态是「部分成功」——
    /// 文案必须指示再调本端点（重新注册会被预检拒绝），审计记 partial。
    #[tokio::test]
    async fn rotate_partial_update_failure_returns_500_with_retry_hint_and_audit() {
        let fake = FakeMemoria::spawn();
        fake.set_rotate_agent(TARGET, DISPLAY, NAMESPACE, "read_write");
        fake.set_update_fail_remaining(3);
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        // P3-E：partial 文案向运维承诺「旧凭据已失效」。该承诺由第 3 步 revoke
        // 生效处的清缓存兑现（P2-A），此处预置两份旧缓存并断言终态已清，
        // 使文案与实际行为在同一用例里对上。
        env.st.auth_cache.lock().await.insert(
            TARGET.to_string(),
            ("old-badge-value".to_string(), std::time::Instant::now()),
        );
        env.st.ns_cache.lock().await.insert(
            TARGET.to_string(),
            NsCacheEntry {
                key_fp: 1,
                raw_ns: vec!["agent/office-agent".to_string()],
                enriched_ns: vec!["agent/office-agent".to_string()],
                ts: std::time::Instant::now(),
            },
        );
        let (status, body) = call(&env.st, admin_headers(), TARGET).await;
        assert_eq!(status, 500, "部分成功终态应 500 (body={body})");
        assert_eq!(
            body["error"].as_str(),
            Some("身份已重建但权限回补失败，请再次调用本端点（旧凭据已失效，新凭据未签发）"),
            "文案必须指向再调本端点，而非重新注册"
        );
        let (auth_cached, ns_cached) = {
            let auth = env.st.auth_cache.lock().await;
            let ns = env.st.ns_cache.lock().await;
            (auth.contains_key(TARGET), ns.contains_key(TARGET))
        };
        assert!(
            !auth_cached && !ns_cached,
            "partial 终态也必须清缓存，文案「旧凭据已失效」才成立 \
             (auth_cached={auth_cached}, ns_cached={ns_cached})"
        );
        assert!(
            identity_audit_action_seen(&env.st, "agent_badge_rotate_partial"),
            "必须写审计 agent_badge_rotate_partial"
        );
        assert!(
            identity_audit_reason_seen(&env.st, "agent_badge_rotate_partial", "update_failed"),
            "partial 审计必须带 reason=update_failed"
        );
        assert!(
            !identity_audit_action_seen(&env.st, "agent_badge_rotated"),
            "未轮换成功不得写 agent_badge_rotated"
        );
    }

    /// P1-3 配套：register 从未成功时保留「身份已移除、重新走注册」文案，
    /// 且不得记 partial 审计（两种终态互斥）。该分支由既有用例
    /// `rotate_all_rebuild_failures_returns_500_and_audits` 钉住（本轮已给
    /// 它补上 partial 反向断言），此处不重复建用例。
    /// P2-1：成功轮换必须同时清 ns_cache 里该身份的条目。
    #[tokio::test]
    async fn rotate_success_evicts_ns_cache_entry() {
        let fake = FakeMemoria::spawn();
        fake.set_rotate_agent(TARGET, DISPLAY, NAMESPACE, PERMISSION);
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        env.st.ns_cache.lock().await.insert(
            TARGET.to_string(),
            NsCacheEntry {
                key_fp: 1,
                raw_ns: vec!["agent/office-agent".to_string()],
                enriched_ns: vec!["agent/office-agent".to_string()],
                ts: std::time::Instant::now(),
            },
        );
        let (status, _) = call(&env.st, admin_headers(), TARGET).await;
        assert_eq!(status, 200);
        let still_cached = env.st.ns_cache.lock().await.contains_key(TARGET);
        assert!(!still_cached, "旧凭据条目必须从 ns_cache 删除");
    }

    /// P2-4：agent_id 不是字面 admin、但 allowed_ns 含 "*" 的调用方可以轮换
    /// （生产里 permission=admin 的真实身份就是这一类）。
    #[tokio::test]
    async fn rotate_star_ns_identity_can_rotate() {
        let fake = FakeMemoria::spawn();
        fake.set_rotate_agent(TARGET, DISPLAY, NAMESPACE, PERMISSION);
        let star_caller = "cs-pufa-2nd-thermal_engineering_lisi";
        fake.mark_star_identity(star_caller);
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let (status, body) = call(&env.st, caller_headers(star_caller), TARGET).await;
        assert_eq!(status, 200, "通配 ns 调用方应可轮换 (body={body})");
        assert_eq!(body["ok"].as_bool(), Some(true), "轮换应成功 (body={body})");
    }

    /// P2-C：只命中 `caller_id == "admin"` 这半条闸门也必须能轮换。
    ///
    /// 关掉假服务对字面 admin 的 ["*"] 后，allowed_ns 只剩普通 ns，
    /// `is_admin` 的 `|| allowed_ns.iter().any(|n| n == "*")` 半边不成立。
    /// 删掉 `caller_id == "admin" ||` 这半边，本用例即 403 红——这正是上一轮
    /// 假服务改造后净丢失的那份守护。
    #[tokio::test]
    async fn rotate_admin_caller_without_star_ns_can_rotate() {
        let fake = FakeMemoria::spawn();
        fake.set_rotate_agent(TARGET, DISPLAY, NAMESPACE, PERMISSION);
        // 关键：admin 不再拿 "*"，allowed_ns 不含通配。
        fake.clear_admin_tag_star();
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let (status, body) = call(&env.st, admin_caller_headers(), TARGET).await;
        assert_eq!(
            status, 200,
            "caller_id=admin 且 allowed_ns 不含 * 的调用方应可轮换 (body={body})"
        );
        assert_eq!(body["ok"].as_bool(), Some(true), "轮换应成功 (body={body})");
        assert_eq!(
            body["badge_token"].as_str(),
            Some(NEW_BADGE),
            "应返回新徽章 (body={body})"
        );
    }

    /// P2-A：revoke 已生效（deleted ≥ 1）后 register 三次全失败，端点回 500，
    /// 但本地两份缓存必须已清空——旧徽章在上游已物理删除，本地不能再凭
    /// 60 秒 TTL 内的 ns_cache 条目通过 agent-core 鉴权。
    /// 修前清缓存只在成功分支：本用例两条断言都会红。
    #[tokio::test]
    async fn rotate_all_rebuild_failures_evicts_caches() {
        let fake = FakeMemoria::spawn();
        fake.set_rotate_agent(TARGET, DISPLAY, NAMESPACE, PERMISSION);
        fake.set_register_fail_remaining(3);
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        env.st.auth_cache.lock().await.insert(
            TARGET.to_string(),
            ("old-badge-value".to_string(), std::time::Instant::now()),
        );
        env.st.ns_cache.lock().await.insert(
            TARGET.to_string(),
            NsCacheEntry {
                key_fp: 1,
                raw_ns: vec!["agent/office-agent".to_string()],
                enriched_ns: vec!["agent/office-agent".to_string()],
                ts: std::time::Instant::now(),
            },
        );
        let (status, body) = call(&env.st, admin_headers(), TARGET).await;
        assert_eq!(status, 500, "三次重建失败应 500 (body={body})");
        let (auth_cached, ns_cached) = {
            let auth = env.st.auth_cache.lock().await;
            let ns = env.st.ns_cache.lock().await;
            (auth.contains_key(TARGET), ns.contains_key(TARGET))
        };
        assert!(
            !auth_cached,
            "revoke 已生效时 auth_cache 必须已清（contains={auth_cached}）"
        );
        assert!(
            !ns_cached,
            "revoke 已生效时 ns_cache 必须已清（否则旧徽章还能凭缓存通过鉴权）(contains={ns_cached})"
        );
    }

    /// P3-A：MEMORIA_ADMIN_KEY 未配置 → 503，且必须留痕
    /// （agent_badge_rotate_failed, reason=admin_key_unconfigured）。
    #[tokio::test]
    async fn rotate_missing_admin_key_returns_503_and_audits() {
        let fake = FakeMemoria::spawn();
        let env = build_state_with_admin_key(&fake.addr, "").await;
        assert_safe_server_without_admin_key(&env.st).await;
        let (status, body) = call(&env.st, admin_headers(), TARGET).await;
        assert_eq!(status, 503, "未配置管理密钥应 503 (body={body})");
        assert_eq!(
            body["error"].as_str(),
            Some("MEMORIA_ADMIN_KEY 未配置"),
            "503 文案固定"
        );
        assert_eq!(
            tool_sequence(&fake),
            Vec::<String>::new(),
            "503 不得调 agent_list/revoke/register"
        );
        assert!(
            identity_audit_action_seen(&env.st, "agent_badge_rotate_failed"),
            "503 必须写 agent_badge_rotate_failed 审计"
        );
        assert!(
            identity_audit_reason_seen(&env.st, "agent_badge_rotate_failed", "admin_key_unconfigured"),
            "审计必须带 reason=admin_key_unconfigured"
        );
    }

    /// P2-3：agent_list 传输失败 → 502 且留痕。
    #[tokio::test]
    async fn rotate_agent_list_transport_failure_returns_502_and_audits() {
        let fake = FakeMemoria::spawn();
        fake.set_transport_fail("agent_list");
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let (status, body) = call(&env.st, admin_headers(), TARGET).await;
        assert_eq!(status, 502, "agent_list 不可用应 502 (body={body})");
        assert!(
            identity_audit_action_seen(&env.st, "agent_badge_rotate_failed"),
            "agent_list 传输失败必须写 agent_badge_rotate_failed"
        );
        assert!(
            identity_audit_reason_seen(&env.st, "agent_badge_rotate_failed", "agent_list_transport"),
            "审计必须带 reason=agent_list_transport"
        );
    }

    /// P2-3：agent_list 回非 ok 状态 → 502 且留痕。
    #[tokio::test]
    async fn rotate_agent_list_status_error_returns_502_and_audits() {
        let fake = FakeMemoria::spawn();
        fake.set_agent_list_fail(true);
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let (status, body) = call(&env.st, admin_headers(), TARGET).await;
        assert_eq!(status, 502, "agent_list 异常应 502 (body={body})");
        assert!(
            identity_audit_action_seen(&env.st, "agent_badge_rotate_failed"),
            "agent_list 状态异常必须写 agent_badge_rotate_failed"
        );
        assert!(
            identity_audit_reason_seen(&env.st, "agent_badge_rotate_failed", "agent_list_status"),
            "审计必须带 reason=agent_list_status"
        );
    }

    /// P2-3：agent_revoke 传输失败 → 502 且留痕。
    #[tokio::test]
    async fn rotate_revoke_transport_failure_returns_502_and_audits() {
        let fake = FakeMemoria::spawn();
        fake.set_rotate_agent(TARGET, DISPLAY, NAMESPACE, PERMISSION);
        fake.set_transport_fail("agent_revoke");
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let (status, body) = call(&env.st, admin_headers(), TARGET).await;
        assert_eq!(status, 502, "agent_revoke 不可用应 502 (body={body})");
        assert!(
            identity_audit_action_seen(&env.st, "agent_badge_rotate_failed"),
            "agent_revoke 传输失败必须写 agent_badge_rotate_failed"
        );
        assert!(
            identity_audit_reason_seen(&env.st, "agent_badge_rotate_failed", "revoke_transport"),
            "审计必须带 reason=revoke_transport"
        );
    }

    /// P2-3：agent_revoke 回非 revoked 状态 → 502 且留痕。
    #[tokio::test]
    async fn rotate_revoke_status_not_revoked_returns_502_and_audits() {
        let fake = FakeMemoria::spawn();
        fake.set_rotate_agent(TARGET, DISPLAY, NAMESPACE, PERMISSION);
        // P3-C：先让目标身份在假服务库里持有真实行，才能断言「异常形状下不删行」。
        fake.set_live_badge(TARGET, "test-badge-pre-rotate-stand-in");
        fake.set_revoke_status_override("error");
        let env = build_state(&fake.addr).await;
        assert_safe_server(&env.st).await;
        let (status, body) = call(&env.st, admin_headers(), TARGET).await;
        assert_eq!(status, 502, "非 revoked 形状应 502 (body={body})");
        assert!(
            body.get("badge_token").is_none(),
            "异常形状不得携带徽章 (body={body})"
        );
        assert!(
            fake.has_live_badge(TARGET),
            "非 revoked 形状下库内行必须仍在（P3-C：假服务只在 status=revoked 时删行）"
        );
        assert!(
            identity_audit_action_seen(&env.st, "agent_badge_rotate_failed"),
            "非 revoked 形状必须写 agent_badge_rotate_failed"
        );
        assert!(
            identity_audit_reason_seen(&env.st, "agent_badge_rotate_failed", "revoke_status_not_revoked"),
            "审计必须带 reason=revoke_status_not_revoked"
        );
    }
}

/// 2026-12-24：局域网注册关闭后的拒绝响应护栏。
/// 源码锚点用 concat! 分段拼接，避免测试模块自身字面量自匹配；
/// 锚点命中次数必须校验，定义被改名时以护栏自身失效响亮失败。
#[cfg(test)]
mod lan_guard_register_rejected_tests {
    use super::handle_register_rejected;
    use super::RegisterResponse;

    const SOURCE: &str = include_str!("identity.rs");

    #[tokio::test]
    async fn rejected_register_returns_200_with_upgrade_guidance() {
        let resp = handle_register_rejected().await;
        assert_eq!(
            resp.status().as_u16(),
            200,
            "旧版客户端需要 200 才能读到 error 字段"
        );
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("rejected register response body");
        let body: RegisterResponse =
            serde_json::from_slice(&bytes).expect("rejected register response JSON");
        assert!(!body.ok, "拒绝响应 ok 必须为 false");
        assert!(body.agent_id.is_empty(), "拒绝响应不得带 agent_id");
        assert!(body.badge_token.is_empty(), "拒绝响应不得带 badge_token");
        assert!(body.namespace.is_empty(), "拒绝响应不得带 namespace");
        let err = body.error.expect("拒绝响应必须带 error 指引");
        assert!(
            err.contains("2.2.97"),
            "error 应含升级版本号 2.2.97，实际为 {err}"
        );
    }

    fn handler_body() -> String {
        const START_ANCHOR: &str = concat!("pub(crate) async fn ", "handle_register_rejected(");
        const END_ANCHOR: &str = concat!("struct Agent", "RepairRequest");
        assert_eq!(
            SOURCE.matches(START_ANCHOR).count(),
            1,
            "护栏锚点失效：handle_register_rejected 定义缺失或被改名，请同步更新锚点字符串"
        );
        assert!(
            SOURCE.matches(END_ANCHOR).count() >= 1,
            "护栏锚点失效：{} 在文件中不存在（定义与旧测试里本来至少各有一处）",
            END_ANCHOR
        );
        SOURCE
            .split(START_ANCHOR)
            .nth(1)
            .and_then(|s| s.split(END_ANCHOR).next())
            .unwrap_or("")
            .to_string()
    }

    #[test]
    fn rejected_register_does_not_touch_registration_backend() {
        let body = handler_body();
        assert!(
            !body.is_empty(),
            "未能定位 handle_register_rejected 函数体（测试护栏自身失效，请检查锚点字符串）"
        );
        for needle in [
            concat!("register", "_agent"),
            concat!("agent", "_list"),
            concat!("admin", "_key"),
        ] {
            assert!(
                !body.contains(needle),
                "handle_register_rejected 不应出现 {needle}：拒绝响应不得触达注册后端或管理密钥"
            );
        }
    }
}
