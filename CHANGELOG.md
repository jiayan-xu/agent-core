# 演进日志 / CHANGELOG

## 2026-12-24

### 管理接口加管理员校验与 /health 瘦身（feat/admin-gate-health）
- **改动**：`src/auth.rs` 从托盘本地引导通道抽出 `is_tray_identity`（`x-agent-id` 为 `tray-local` 且 `x-agent-key` 与 `TRAY_AGENT_KEY` 常量时间相等）；`src/handlers/approval.rs` 新增 `is_admin_or_tray`；`/api/save-config` 与 `/api/services/detail|tick|{key}/start|stop|restart` 在既有鉴权之后加管理员校验（admin 密钥或托盘本地身份，普通徽章 403）；`/health` 改用共享 HTTP 客户端并把上游 memoria 探测结果缓存 5 秒，对非回环对端（含取不到对端地址）只回 `service`/`status`/`version`；插件 `plugins/agentcore-mcp/mcp_server.py` 的 `agentcore_save_config` 改用 admin 身份头（`admin=True`，描述标注仅 admin）。
- **效果**：上述管理接口现在只放行 admin 密钥（`x-agent-key` 等于管理密钥）或托盘本地身份，托盘脚本调用不受影响，`/api/save-config` 未配置时的首次保存仍免鉴权（仅回环可达），`/api/services` 公开摘要不变；`/health` 对回环对端响应字段不变（上游探测结果最多滞后 5 秒），非回环对端拿不到 `memoria` 与 `dream` 细节，连续请求不再每次外呼 memoria。
- **动机**：回环上这些管理接口此前只挂任意有效徽章即可调用，缺一层管理员校验；`/health` 每次请求都新建客户端外呼上游并回内部细节。

### 主路由对端地址守卫与局域网注册关闭（feat/loopback-guard）
- **改动**：新增 `src/lan_guard.rs`：`lan_decision` 纯判定（回环对端放行全部；取不到对端地址按非回环处理；非回环只放行 `GET`/`HEAD` 的 `/health`、`/api/registry`、`/updates/pfaix/`、`/v1/updates/pfaix/`、`/pages/`；`/api/register` 归为拒绝；其余 403）与 `lan_guard` 中间件。被拒请求的告警按对端每分钟限频（同一对端窗口内只记第一行，其余计数，窗口结束后的下一行带上上一窗口被抑制的条数；路径进日志前截断到 200 个字符；取不到对端地址时逐条记；注册拒绝同口径；表满后新对端并入溢出桶，同样每窗口一行）。`src/handlers/platform.rs` 的导航注册表对非回环对端只下发导航所需的七个字段（`id`、`name`、`type`、`url`、`port`、`nav`、`appearance`）。`src/routes.rs` 的 `build_router` 在 `public.merge(protected)` 之后、CORS 层之前挂守卫，`build_updates_only_router` 的 `/api/register` 改挂 `handle_register_rejected`；`src/handlers/identity.rs` 新增该处理函数（200 + `RegisterResponse`，`ok=false`，`error` 为含 2.2.97 的升级指引）；`src/bootstrap.rs` 启动打印去掉「(+NS注册)」，主监听 `ConnectInfo` 注释与两处路由注释按生产事实改写。
- **效果**：不论监听地址怎么配，管理接口只接受对端地址为回环的请求（经本机端口转发或本机其他进程发出的请求同样是回环对端，守卫不是身份认证）；非回环对端只能访问放行清单里的只读路径，其余 403（浏览器预检由 CORS 层先答）纯文本 `loopback-only endpoint`，`auth` 目标 warn 按对端每分钟限频；导航注册表对非回环对端只下发导航所需的七个字段（`id`、`name`、`type`、`url`、`port`、`nav`、`appearance`）；局域网注册自 2026-12-24 起关闭，旧版客户端仍收到 200 与可读 `error`，入网改走 office_proxy 会话引导加管理员批准。本机回环注册行为不变。
- **动机**：生产监听地址是通配地址，主路由在本机所有网卡地址上可达；`POST /api/register` 不鉴权，任何能连到主端口的人可自助取得正式徽章，进而通过 `auth_middleware` 调到保存配置与启停服务；注册接口在业务上已无局域网用途。被拒请求若条条记告警，局域网上的机器可借此把日志刷大，故按对端限频；导航注册表条目里有平台凭据、端点清单与责任人姓名，非回环对端只需要导航字段，故裁剪后下发。

## 2026-12-17

- 二轮审查修正（r16 v3）：
  - 公司名单归一后判空：`normalized_companies` 做 trim、丢空、去重（`matched_company_names`、`extract_final_answer` 与启动告警共用）；`extract_final_answer` 先归一后判空，空则 fail-closed 返回 None，仅含空白项的名单不再绕过 `comp_hits` 多公司与排除公司门禁；`config.rs` 启动一次性告警按 `companies_unconfigured`（归一后为空）触发。
  - 工具级失败不记为已执行：`execute_auto_approved` 的 `Ok(text)` 先过 `auto_write_result_indicates_failure`（JSON 对象 `isError == true` 或 `success == false` 为失败，其他含非 JSON 文本为非失败）；失败只打 `warn`（approval_id、tool、错误码或消息前 200 字符，不记整段正文），不写 `response_json` 与 `executed_at`，记录保持无 response 的 `AutoApproved`、`executed=false`；非失败走既有回填/标记路径。工具级失败时通知按失败发出、不带撤销路径；HTTP 仍为 200 `status=executed`，网关执行状态仍为 `Executed`，工具失败原文在 `result` 字段。工具报失败但可能已产生部分副作用时，记录保持未执行、撤销接口返回 409 `not-executed`，需凭 approval_id 按记录里的 `before_state` 人工对账。
  - `mark_undone` 失败后重读记录三分类：`undone_by` 已有值（并发请求已先完成）→ 409 `already-undone`；记录不存在 → 404 `not-found`；其余 → 500 `undo-mark-failed`。重读本身失败（存储、锁、SQL）时返回 500 `undo-mark-failed`，不返回 404。`UndoFailed` 审计 detail 与 `error` 日志补逆操作结果摘要（截 300 字符）与重读状态/原因。
  - `set_auto_response` 校验受影响行数为 1（与 `mark_auto_executed` 对齐），无匹配行返回错误。
- 审批单持久化执行号与命名空间：`approvals` 表新增 `execution_id` / `allowed_ns_json`（幂等 ALTER），`ApprovalRecord` 与 `pending_to_record` / `hydrate_from_record` 同步读写，批准恢复执行判据改为 `execution_id` 存在或 `gateway/` 前缀，聊天入口 `/api/chat`（含 `/api/chat/stream`）拒绝 `gateway/` 前缀并返回 400 `reserved-session-prefix`。
- 撤销接口（r16 v2）：`get_auto_approval` / `list_auto_approvals` 返回 `executed` 布尔与 `executed_at`，`executed = executed_at IS NOT NULL OR response_json 非空串`（旧记录以非空 `response_json` 作执行成功兼容证据；升级前该判据只到 JSON-RPC 成功，可能含工具级失败文本）；`check_auto_write_undo` 改用 `executed` 判据（未执行 409 `not-executed`）、已撤销 409 `already-undone`、在途 409 `undo-in-progress`，拿到在途守卫后重读记录再校验（修先读后拿守卫竞态）。逆操作成功后 `mark_undone` 失败或存储/锁不可用原为 500 `undo-mark-failed`（`error` 日志 + `UndoFailed` 审计，detail 写明逆操作已执行但标记失败，需人工对账；r16 v3 起按重读记录分类为 409 `already-undone` / 404 `not-found` / 500 `undo-mark-failed`，detail 补逆操作结果摘要，见上条），成功才记 `UndoExecuted` 并返回 200；逆操作失败仍记 `UndoFailed` 并返回 502 `undo-failed`。`mark_auto_executed` 与 `set_auto_response` 要求受影响行数=1；`execute_auto_approved` 的 `insert_auto_approval` / `set_auto_response` / `mark_auto_executed` 失败日志提升到 `error`。在途集合为进程内 `Mutex<HashSet<String>>` + RAII 守卫；进程重启落在「逆操作成功」与「标记撤销」之间仍可能重复撤销（已知边界，见 ADR-018）。
- `agent.toml.example` 修复 `[namespace]` 的 `write_deny_ns` 与 `identity_mapping` 两行（拆成合法 TOML 数组与字符串），tomllib 解析通过；新增 `[dept_ops] investigate_keywords` 注释说明（示例值为合成词）。
- 企业简称名单外置到配置 `[direct_fast_tool].companies`：名单统一 trim、丢空、去重、按长度降序最长匹配（已被更长命中项包含的更短项不计），`direct_fast_tool` 与 `extract_final_answer` 共用；归一后为空时 `direct_fast_tool` 回退 `nl_query`，`extract_final_answer` fail-closed 直接返回 None，启动时一次性 `tracing::warn!` 提示配置。`dept_ops` 运维取证附加关键词从 `[dept_ops] investigate_keywords` 进程级注入（`is_ops_investigate_intent` 匹配内置通用关键词 + 配置词），`composer_ops_rules` 改为通用措辞不再写具体企业名。模板与源码注释/提示词/测试夹具里的 13 个简称换为合成值，本轮再清理 `plugins/agentcore-mcp/mcp_server.py` 注释、`plugins/agentcore-mcp/tests/test_mask_audit.py` 语料、`src/llm.rs` 与 `src/privacy.rs` 测试夹具本轮 4 个文件共 11 行残余真实供应商/企业名（残留扫描限定本轮 4 个文件 11 行，`lines=0`；不代表全仓零残留），`direct_fast_tool_routing` 车牌改用 苏B 合成样例。

## 2026-12-16

### 托盘本地引导鉴权（Memoria 不可达时服务编排可用）
- **改动**：
  - `src/mcp_client.rs`：新增 `McpCallError`（`Transport` / `Rpc`）与
    `call_typed` / `call_json_typed`，`call` / `call_json` 委托后映射回原字符串
    （错误文案逐字一致），现有调用方零改动。
  - `src/auth.rs`：鉴权失败透出 `AuthFailure`（`NoIdentity` / `Denied` /
    `Unavailable`），`get_allowed_ns` 传输失败归 `Unavailable`，JSON-RPC 错误 /
    4xx / 畸形响应归 `Denied`。新增 `authorize_request`：当且仅当 `Unavailable`
    且身份来自 HTTP 头（query 注入身份拒绝引导）、对端回环、`x-agent-id=tray-local`、
    `x-agent-key` 与 `TRAY_AGENT_KEY` 常量时间相等、路径为服务编排受保护路由
    （`/api/services/detail`、`/api/services/tick`、
    `/api/services/{key}/start|stop|restart`）时放行，allowed_ns 为空且不写
    `ns_cache`；`TRAY_AGENT_KEY` 未配置/为空时通道停用。放行打 WARN（path、
    agent_id、原因 memoria 不可达）并记 `auth_bootstrap` 审计；`Unavailable`
    的 `auth_fail` 审计文案改为「Memoria 不可达，未能校验身份」。引导候选
    请求等待 Memoria 鉴权结论有时间预算 `TRAY_BOOTSTRAP_LOOKUP_BUDGET`（5s，
    `authenticate_with` 参数 `lookup_budget: Option<Duration>`，`None` 不限时）：
    预算只对 `get_allowed_ns` 查询本身套超时，预算内答复则以其结论为准（明确
    拒绝仍 401），超预算未答复按不可达处理并走引导分支；有预算的候选查询只尝试
    一次（`McpClient::call_json_typed_once`，无重试与退避，慢 4xx / 畸形响应不会
    耗尽预算被改写成不可达）；查询之后的审计、缓存
    与返回逻辑都在超时外执行，不会被取消改写；候选路径（有预算）上的审计写入
    含 `Denied` 的 `auth_fail` 一律走 `auth_fail_detached` 不等待远程
    `memory_observe`，非候选请求不加超时（仍走
    `call_json_typed` 三次重试）且 `Denied` 审计保持同步等待远程上报。回环判定改用 `to_canonical()` 兼容
    IPv4 映射地址 `::ffff:127.0.0.1`。
  - `src/audit.rs`：新增 `auth_bootstrap` 记录构造器；`AuditLogger` 拆出本地落盘与远程上报，新增 `record_event_detached` 把远程上报放入后台任务（失败丢弃），`auth_bootstrap` 与不可达分支的 `auth_fail_detached` 使用该路径不阻塞调用方；后台任务在飞数上限 8（`AtomicUsize` + RAII 归还，panic 也归还），超限只保留本地落盘、远程上报丢弃并打 60 秒节流 WARN。`src/auth.rs` 的无身份 / 鉴权失败 / 引导放行三处审计均先 clone `st.agent` 锁内 Option 再在锁外执行，不跨 await 持有全局锁。
  - `docs/decisions/ADR-003-unified-auth-localhost.md`：补「本地引导通道」说明。
- **效果**：Memoria 挂掉时托盘可经 agent-core 重启/编排本机服务
  （`POST /api/services/mem/restart` 不再 401）；Memoria 明确拒绝仍 401。
- **动机**：2026-12-16 09:16 托盘重启 Memoria 401 事故（旧 `Err(_)` 把传输
  不可达与明确拒绝混为一谈，一律 401）。

### 白名单写操作快速通道（ADR-018，feat/whitelist-fastlane）
- **改动**：`[gateway_approval]` 新增 `whitelist_fastlane`（默认 false）/ `fastlane_callers`（默认空）/ `fastlane_notify`（默认 true）；`src/gateway_approval.rs` 新增纯规则 `fastlane_caller_allowed` 与 `decide_whitelist_fastlane`；`src/handlers/gateway.rs` 在 judge 之前按确定性规则放行名单内调用方的单牌四动作（`add` / `update_company` / `update_waste_type` / `remove`），红线/配额满/人工回落转人工，执行失败原样返回不转审批单；执行成功/失败后经 `tokio::spawn` 通知调用方收件箱；`src/handlers/approval.rs` 对网关会话的 `manage_whitelist` 审批（批准执行完/驳回）回发结果通知；通知正文只含请求原始参数与结果摘要，标题/正文过 `privacy::mask_text` 脱敏。
- **效果**：名单内调用方的白名单单车增删改不再经 LLM judge 或人工等待，直接执行并保留审计与撤销；名单外调用方与总开关关闭时行为零变化。
- **动机**：历史 6 次 judge 判定 0 次放行、5 单人工等待中位数 45 秒；名单内固定调用方的确定性可逆单牌操作无需 LLM 判定。
- **追加修正**：名单匹配收紧为「不含 `*` 精确相等 / 以 `*` 开头后缀通配（空与只有 `*` 忽略）」；通知信封 `type` 改为 `message`（保留 `kind=whitelist-write-result`）；`execute_auto_approved` 改用显式 `bool` 控制快速通道通知；真实脱敏专门用例启用并通过。
- **R3 修正（OCR 审查）**：审批判据拆分——恢复执行恢复基线 `session_id.starts_with("gateway/")`（`execution_id` 不落库、hydrate 后置回 None），驳回通知单独用「会话前缀或 `execution_id` 存在」（`execution_id`/`allowed_ns` 不落库的既有缺口本分支不修，另案处理）；失败通知去掉内部错误原文（`NoticeOutcome::Failure` 无 reason 字段，通用文案 + approval_id/undo 路径，原始错误 `tracing::error!` 带 approval_id/execution_id 记服务端日志）；通知后台任务加 `NoticeLimiter` 在途上限（生产 16，RAII Drop 归还）；源码断言改用红线门禁上下文锚点并锁定两个调用点 `true`/`false` 与 `in_auto_zone` 守卫；补纵深防御与网关可达路径用例；模板写明 `whitelist_fastlane` 仅在 `mode = "llm_auto"` 生效、`fastlane_notify` 默认 true；真实脱敏用例按 `privacy::disabled()` 断言脱敏或回退原文。
- **R4 修正（OCR 复审）**：人工审批结果通知统一走 `should_notify_approval_result` 五条件谓词（总开关 + mode=llm_auto + requester_id 在名单 + 白名单工具 + 网关审批单），批准分支进恢复执行任务前算好带入、驳回分支共用；失败通知去掉 undo 路径改带 `execution_id`（正文「失败：执行未完成」+ approval_id + 可选执行号行 + 「如数据状态存疑，请联系管理员凭 approval_id 核对或撤销」），撤销接口不校验执行状态/先标记后执行的既有缺口另案；失败 `tracing::error!` 在功能开启时记录（门控是总开关加路径条件，不受 `fastlane_notify` 子开关控制）且先脱敏截断 500 字符；删除 5 个脆弱字符串契约测试并改行为断言/结构断言，hydrate 用例先释放 sqlite 连接再清理临时目录；ADR/模板/CHANGELOG 同步（含重启 hydrate 后 allowed_ns/execution_id 丢失与重启后自定义 session 驳回通知缺失的缺口描述）。

## 2026-08-30

### v0.10.1 · MCP 中文身份修复 + 审批台迭代收尾（fix 发版锚点）
- **改动**：
  - `plugins/agentcore-mcp/mcp_server.py` agent_headers()：含中文的
    AGENTCORE_AGENT_ID 自动 percent-encode（服务端 auth.rs
    percent_decode_agent_id 还原）——修复同事侧 codex 经 MCP 调 agent-core
    全部 401（HTTP 头不允非 ASCII，原始中文头必败）。
  - approval_console_new.html：审批台安全与健壮性修复——内联 onclick 改
    data-* 事件委托（堵 JS-string 上下文 XSS）、运维简报全字段 esc 转义、
    loadOps 补 r.ok/d.error 检查与 el 作用域修正、startAuto/loadOps 移出
    try 早退路径、审批历史死代码修复（补 #history 容器）、死 CSS 清理。
  - bootstrap.rs / approval.rs / routes.rs：审批台与引导页此前迭代的收尾。
- **效果**：同事对话业务查询/写操作全链路（query_entrance/query_whitelist
  免审批；manage_whitelist 走审批）实测打通；审批台审查意见清零。
- **动机**：PFAiX 分发版同事对话 401 事故根因修复；审批台多轮审查意见收尾。

## 2026-08-13

### v0.10.0 · P2 收尾（usage 真值记账 + 会话→根 ns 沉淀任务，新能力发版锚点）
- **改动**：
  - P2-D estimate_tokens 精度：`LlmResponse` +usage（OpenAI 兼容解析，兼容
    整数/字符串 token 编码）；`BudgetTracker::record_turn_accurate`（total 真值
    记账，替代 chars/4 估算——估算对中文任务系统性偏低）；接线 meta_evolve
    optimize_prompt + code_evolve propose_fn→handlers/evolve 真值优先、估算回落；
    `LlmUsage::effective_total`（total 权威、回落 prompt+completion saturating）。
  - P2-E 会话→根 ns 沉淀：`record_experience_memo` 双写改**单写**（热路径省一次
    写）+ RECORDED_NS 登记集（落盘持久化跨重启、原子写、成功才置位 restore、
    按 root_ns 节流 600s + collect 前全量兜底、跨 agent 前缀隔离）；record 路径
    顺带节流沉淀保证根 ns 及时性。
- **效果**：预算记账不再被中文任务低估（护栏真值化）；第二样本源写入成本减半
  且根 ns 全局经验不依赖 meta-evolution 触发；ocr-review 11 轮 40+ 条意见全修
  （含 bug·high×5/security 与维护性项）。
- **动机**：对照文档 §3 P2 剩余两项收尾，借鉴系列（P0→P1→P2）全部落地。

## 2026-08-13

### v0.9.0 · P2-2 黑板持久化（SharedState → blackboard_<hash>.json 断线协作续跑，新能力发版锚点）
- **改动**：
  - `SharedState::save`：受控写三件套（快照一致性写锁内 clone + tmp 唯一后缀
    pid+seq+随机段 + fsync+rename），unix 下 0600 权限；错误路径清理 tmp（Windows
    句柄先 drop 再删）。
  - `SharedState::load` + LoadStatus（Loaded/Missing/Corrupted/Unreadable）：版本号
    恢复（乐观锁不回退）；逐值 value_allowed + 键数/总量双上限恢复；根级/version/
    data 类型严格校验；InvalidData→Corrupted；大小预检防整读巨文件；TTL 24h 过期
    清理（mtime 不可得跳过防误删）。
  - `dispatch_with_timeout` +save_path：每 stage 完成后落盘（stage 间恢复点）。
  - maybe_compose：黑板身份 = user_id+session_id 双维度 FNV-1a 哈希文件名（不嵌
    可读会话信息，长度前缀保单射）；current_dir 失败显式降级仅内存；损坏/不可读
    文件备份（.corrupted/.unreadable.<ms>.<pid>.<seq>）。
- **效果**：多 agent 协作黑板断线/崩溃后同会话可续跑（stage 级恢复点），不丢中间
  产物；ocr-review 18 轮 40+ 条意见全修（含 bug·high×2/security·medium×4）。
- **动机**：对照文档 §3 P2-2 剩余增量（SharedState 纯内存进程重启即丢），复用
  P1-B 已验证的持久化三件套模式。

## 2026-08-13

### v0.8.0 · P1 三项落地（/refine 样本池 + 持久子 agent + RLM 上下文外置，新能力发版锚点）
- **改动**：
  - P1-A（/refine 合成点）：新增 `src/experience_memo.rs`，工具失败教训结构化沉淀
    memoria（`record_experience_memo` 双写会话 ns + 根 ns）；`collect_negative_samples`
    双源合并（evolution_log + experience_memo）解 min_samples=20 冷启动；baseline 分母
    只计回滚类样本 + 证据门槛 ≥3。
  - P1-C（RLM 上下文外置）：`externalize_plan_step`/`recall_plan_step` 大步骤结果外置
    memoria（head+tail 截断），execute_plan 续跑召回兜底——长任务抗 context rot。
  - P1-B（递归持久子 agent）：新增 `src/persistent_subagent.rs`（PersistentSubAgent
    句柄 + SubAgentRegistry + save/load 断线续跑 + schema_version）；AgentCore 接线
    sub_agent_spawn/send/list/take_inbox（收件箱全链路落盘 + 事务化回滚）。
- **效果**：meta_evolution 冷启动门槛解除（运行经验也能喂样本池）；组合计划大结果
  跨会话可恢复；子 agent 具备 spawn 后脱离终端、断线续跑、彼此消息能力（A2A Bridge
  强化）；ocr-review 11 轮 60+ 条意见全修（含 bug·high×5/security·medium×2）。
- **动机**：对照文档 §3 P1 借鉴裁决（/refine memo、rlm() 持久子 agent、RLM 上下文外置）。

## 2026-08-12

### v0.7.0 · 四预算自治封套落地（P0，借鉴 Prime Agent，新能力发版锚点）
- **改动**：新增 `src/autonomy_budget.rs`（`AutonomyBudget` 六维预算 + `BudgetTracker` + `BudgetBreach` + 过渡期 token 估算）；注入点 A `handle_code_evolve`（循环顶部墙钟/提议后记账/gate_command 通过后整体否决）、注入点 B `run_meta_evolution`（continuations 窗口限流 + `run_once` 内记账）；`CodeEvolutionConfig`/`MetaEvolutionConfig` 各 +budget 字段（serde 全 default 向后兼容）；agent.toml 增补 `[*.budget]` 段。
- **效果**：code/meta 进化引擎获得统一运行时封套（turns/tokens/wall-clock/continuations + 可选 pass/fail gate），违约即停 + 回退 + 审计；预算为**加法护栏**，不削弱 x-evolve-key/隔离仓库/dry_run 双闸门任一既有门禁；ocr-review 14 轮 30+ 条意见全修（含 security·high×4/bug·high×3/security·medium×5）。
- **动机**：借鉴 Prime Agent 四独立预算自治封套（对照文档 §3-P0），补「长时自主 agent 统一 4 维封顶」；与「定时自动化必须带超时」硬规矩一脉相承。

- **关联**：`src/autonomy_budget.rs` / `src/handlers/evolve.rs` / `src/meta_evolve.rs` / `src/agent.rs` / `src/config.rs` / `agent.toml`。

### v0.6.0 · main.rs 拆分重构（6720→100 行）+ Phase B 传输层脱敏三件套（新能力发版锚点）
- **改动**：
  - `src/main.rs` 6720 行单体按领域拆分为 15 个模块文件（config/state/auth/handlers×6/routes/bootstrap），main.rs 瘦身至 100 行仅保留入口；**零行为变更**（49 条路由表与拆分前逐条 diff 一致，cargo test 全绿）。
  - Phase B 传输层三件套（对齐 GenOffice）：`sanitize.rs` 外发消息凭证脱敏（API key 前缀/URL userinfo/密钥赋值三类规则，字节版零分配检测器 + 不变量测试）；`llm.rs` 外发前 user 消息脱敏（Cow 零克隆快速路径）；`agent.rs` 字节预算 tool 输出截断（256KB 显式收敛循环）+ 变更前快照（按 session|trace 复合键，供回滚 UI/自进化 dry_run 复用）。
  - ocr-review 门禁共修复 13 轮 40+ 条意见（含多个 security·high/bug·high：快照并发/Unicode 截断/JSON 键名脱敏/sk-proj_ 下划线/snake_case 判定等）；gitleaks 豁免 + GitHub Push Protection 适配。
- **效果**：main.rs 从 6720 行可维护性重构为模块化结构，四预算自治封套落点（handlers/evolve.rs）就位；凭证在到达 LLM provider 前被脱敏，降低密钥误粘贴泄露面；变更前快照为回滚能力奠基。
- **动机**：Phase B 属新能力+安全边界改动，按 `docs/RELEASING.md` 作为 `0.5.0 -> 0.6.0` 的 minor 发版锚点（v0.5.0 后积 42 commit）；版本号与 tag、CHANGELOG 三件套绑定同一次合并。
- **关联**：`src/main.rs` / `src/{config,state,auth,bootstrap,routes}.rs` / `src/handlers/*` / `src/sanitize.rs` / `src/llm.rs` / `src/agent.rs` / `.gitleaks.toml` / `.github/workflows/ocr-review.yml`。

## 2026-08-10

### v0.5.0 · OfficeCLI 文档引擎接入 + office 源收窄为 fsutil 底座（安全边界发版锚点）
- **改动**：接入 OfficeCLI（iOfficeAI/OfficeCLI v1.0.143）作为新 MCP 源，形成完整文档引擎（read / validate / issues / merge / render / pdf / create / query，350+ 公式引擎）；本地 `office` 源改名 `fsutil` 收窄为文件系统 + URL + 分析底座，职责彻底分离；新增 `tests/eval_officecli.rs` 集成测试（6 用例）。
- **效果**：文档读写/转换/创建/查询统一走 OfficeCLI 引擎，fsutil 只负责文件系统与 URL 分析；boundary.rs 白名单同步收紧，读/写权限分级清晰。
- **动机**：此迁移属安全边界改动，按 `docs/RELEASING.md` 作为 `0.4.0 -> 0.5.0` 的 minor 发版锚点；版本号与 tag、CHANGELOG 三件套绑定同一次合并。
- **关联**：`src/boundary.rs` / `src/agent.rs` / `src/dept_ops.rs` / `tests/eval_officecli.rs` / `office-tools/officecli_mcp_bridge.py` / `office-tools/plugins/exporter/pdf/plugin.exe`。

### 版本管理补齐（发版纪律落地）
- **改动**：新增 `docs/RELEASING.md` 发版纪律，明确「bump 版本号 + 打 tag + 写 CHANGELOG」三步绑定同一合并。
- **动机**：`v0.4.0`（2026-07-12）后版本号近一个月零 bump（360+ commit），CHANGELOG 停在 07-15，无可回溯稳定点。
- **说明**：本条目合入时**不 bump 版本**——`0.4.0 -> 0.5.0` 留给 office 迁移（源改名 `fsutil` + officecli 接入）作安全边界发版锚点，避免撞车。

### 会议实时同步（meeting-realtime-sync，PR #16）
- **改动**：会议 Step3 实时同步链路，多轮（round-21~26）修复 ocr-review 发现的 data 静态性 / 伪事件 / 格式问题。
- **关键修复**：修复 SSE 空 `data` 伪事件致步骤 4 误报 FAIL（bug·high）；`ocr-review` 门禁共修复 30+ findings。
- **效果**：会议记录实时同步到目标端，门禁全绿合入。

### 会议域范围收敛（meeting-scope-step1，PR #12）
- **改动**：会议功能 Step1 作用域收敛，明确会议仅限授权范围，避免越权。

### 门禁 / CI 基础设施（PR #5~#13 系列）
- **改动**：ocr 门禁迁移火山方舟 AgentPlan + 显式 legacy commit status（与标准看齐）；`ci-gate-doc` / `ci-status-doc` / `ci-statuses` 补齐门禁与状态文档；`eval-fix` 修复评估链路。
- **效果**：PR 门禁（ocr-review / gitleaks / 构建）全链路可观测、可审计。

### 审批与回复体验（2026-07-31 ~ 08-02 批）
- **改动**：审批历史 API + 控制台历史 tab（audit trail）；审批提示展示 args 摘要（车牌/公司/固废种类/动作）；审批历史 auth 绑定注册 agent（badge）而非 admin key；回复风格改为纯中文、结论前置、不吐原始 JSON/代码块。
- **效果**：非技术用户可直接点按提问（quick-action cards，后 Revert 保留为待定）；审批链路可回溯。

### PFAiX 局域网更新服务（2026-07-31）
- **改动**：新增 `/updates/pfaix` 局域网更新服务 + agent 修复与显示名注册。

### 领域能力吸收（2026-07-18 白龙马 Batch）
- **改动**：白龙马吸收 Phase A（A1 请求前预取 / A2 TICK 心跳+抢占+watchdog / A3 Focus Stack→Thread）与 Phase C（条件式本地资源门控，只读元数据 + 消息命中才注入）。
- **效果**：本地资源按需注入，命中才加载，降低常驻开销。

### 兼容性与工具可见性（2026-07-26 ~ 07-28 批）
- **改动**：跨 agent 偏好/决策落盘 + Memoria 工具分级（隔离提交）；private personas + owner-visible 圆桌会议 + auth guard；`/v1/chat/completions` 兼容 OpenAI 多段 content 数组；工具名纠错中间件 + 工具可见性全量暴露；audit logger 用 admin 身份 + 收紧 is_test_namespace。

---

## 2026-07-15

### agent-core（PFAiX 后端）安全与健壮性修复

#### 1. 只读咨询不再弹审批闸
- **改动**：`src/boundary.rs` 新增 `is_read_only_tool(name)` —— 基于工具名前缀（`query_`/`search_`/`get_`/`check_`/`read_`/`list_`/`explain_`/`validate_`/`fuzzy_match_`/`*_sql` 等）判定纯只读，写/危险前缀（`delete_`/`update_`/`insert_`/`create_`/`shutdown_`）一律非只读；配套单元测试锁定行为。
- **改动**：`src/agent.rs` 新增 `plan_requires_confirmation(plan)`，将 `compositional_preview` 的「执行 / 取消」确认闸由「多步即弹」改为「**多步且含写/危险步骤才弹**」。
- **效果**：如 `query_system_status` / `query_today` / `query_yesterday` / `explain_anomaly` 这类全只读多步计划**直接执行并返回结论**，不再回「回复执行开始」；含写/删步骤的多步计划仍保留审批闸（安全不降级）。
- **动机**：此前对「这两天 DB 有没有问题」类只读提问也弹确认，属过度摩擦，消耗用户信任。

#### 2. 修复 inbox 中文消息字符边界 panic（P0）
- **根因**：`src/agent.rs:580` 拼接「其他 Agent 转发消息」前缀时按**字节**切片 `&content[..content.len().min(200)]`，遇 Memoria inbox 中一条中文长消息（>200 字节）切在字符中间 → panic，tokio worker 挂死，agent-core 不再接受连接，PFAiX 报 `Couldn't reach the provider`。
- **修复**：改为 `content.chars().take(200).collect()` 安全字符切片（同文件仅此一处字节切片）。
- **验证**：以真实 PFAIX 身份 `cs-pufa-2nd-thermal_gufei_pfaixfix` 发「你是谁」→ HTTP 200，日志无 panic，返回正常身份应答。

### 关联组件（dashboard，gitee 私有仓，本次未推 GitHub）
- `skills/media_check_skill.py`：照片按日期排序的 lambda 对匹配不到 `X月X日` 的文件（`未知` 桶）未保护 `.group()` 崩溃 → 改为保护函数，`未知` 沉到末尾。
- `services/固废日志填写系统_v6.py:2251`：链式 `re.search(r'(\d+)月$', ...).group(1)` 未判空 → 加 `if _dir_month_m:` 保护，解析失败保守不跳过填写。
- 说明：此前「commander.py / executor.py / diagnose_skill.py:55 / snmis_db_monitor.py:431 / nl_query.py 存在未保护 `.group()` 雷」为误报——经全量核查，这些文件的 `.group()` 调用**均已用 `if m:` 判空**，或来自 `re.sub` 回调（保证非 None），无未保护风险。
