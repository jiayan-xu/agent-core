# ADR-018: 白名单写操作快速通道（规则判定，不经 LLM judge）

## Status
Accepted（2026-12-16 实现；默认关闭，按 `[gateway_approval]` 配置启停）

## Date
2026-12-16

## Context

ADR-016 把 `manage_whitelist` 放进 `[gateway_approval]` 的 `llm_auto` 自动判定区后，
单牌增删改（`add` / `update_company` / `update_waste_type` / `remove`）仍要经过一次
LLM judge；judge 不通过或配额满则落人工审批。实际运行中：

- 历史 6 次 judge 判定，0 次放行；
- 5 单人工审批等待中位数 45 秒；
- 名单内的固定调用方（按安装标签识别）执行的是**单条、可逆、可撤销、可审计**的白名单
  行级写操作，判定属于确定性规则，LLM judge 没有带来额外安全收益，只增加延迟与不确定性。

同时，`manage_whitelist` 的硬人工红线（红线工具、硬人工名单）、参数预检、写门、
边界检查、审计、审批权威表与撤销路径都必须保持不变；名单外调用方（以及客户端自报的
部门/角色）不得因本功能改变行为。

## Decision

1. **配置**（`[gateway_approval]` 新增三个键，serde 默认值保证老配置零行为变化）：
   - `whitelist_fastlane`（bool，默认 `false`）：总开关；关闭时本功能不存在。
     快速通道直通判定与人工审批结果通知都要求总开关开启且 `mode = "llm_auto"`，
     否则静默走原流程（不产生任何通知）。
   - `fastlane_callers`（Vec<String>，默认空）：允许走快速通道并接收人工审批结果通知的
     调用方身份名单（对 `p.requester_id` 判，网关审批单的 `requester_id` 即调用方
     `agent_id`）；默认填完整 id（与调用方 id 完全相等），只给确认过命名规则的场景用
     `*` 开头通配后缀；空条目与只有 `*` 的条目忽略；为空等于无人生效；名单外调用方
     行为零变化（不直通、不通知）。
   - `fastlane_notify`（bool，默认 `true`）：结果通知子开关（仅总开关且 `mode="llm_auto"`
     时生效）；`false` 时静音通知但保留直通执行。
2. **纯规则函数**（`src/gateway_approval.rs`）：
   - `fastlane_caller_allowed(caller, allow)`：大小写敏感；空调用方、空条目、只有 `*`
     的条目一律忽略（永不为真）。条目不含 `*` 时只认调用方 id 与条目完全相等（取消
     自动下划线后缀匹配，`xu_u_admin01` 对条目 `u_admin01` 为假）；条目以 `*` 开头时
     为后缀通配，调用方 id 以 `*` 之后的部分结尾即命中（`*_u_admin01` 命中
     `管理员_u_admin01`，也命中 `xu_u_admin01`——通配的固有代价）；其余含 `*` 的非法
     条目 fail-closed 永不命中。
   - `decide_whitelist_fastlane(tool, args, caller, cfg, in_auto_zone, quota_used, red)`
     返回 `FastlaneDecision::{NotApplicable, Auto(reason), Human(reason)}`。
   - 判定顺序（每一步都有明确归属）：
     1. 总开关关闭 → `NotApplicable`；
     2. 非白名单工具（共享谓词 `is_whitelist_tool_name`）→ `NotApplicable`；
     3. `action` 经 `norm_str_value` 归一化（trim + 小写）后不在 `add` /
        `update_company` / `update_waste_type` / `remove`（query 等）→ `NotApplicable`；
     4. 调用方不在允许名单（只认服务端鉴权得到的 `auth.agent_id`，不认客户端自报的
        部门/角色）→ `NotApplicable`；
     5. 红线（`red`）→ `Human("红线工具不进快速通道")`（纵深防御：网关接线中红线
        已在外层门禁 `check.level != Red` 拦下，red 恒为 false；纯函数保留红线分支是
        自保，防外层门禁调整或其他调用方误用）；
     6. 不在自动区（`in_auto_zone=false`，硬人工名单照旧由原流程处理）→ `NotApplicable`；
     7. 配额满（`quota_used >= daily_quota`）→ `Human("每日自动批准配额已满")`；
     8. 其余 → `Auto("fastlane: allowlisted caller action=<action>")`。
   - 纯函数归一化契约与网关可达路径：`fastlane_action_and_tool_normalization_variants`
     只验证纯函数契约（纵深防御）；网关真实路径还要先过 `precheck_tool_args` 与
     `AutoPolicy::in_auto_zone`：数组 action 在 `in_auto_zone` 因 `as_str` 读不到而假，
     大写/空白大写 action 被 precheck 拒，空白小写 action 被 `in_auto_zone` 拒，均到不了
     `Auto`（见 `handlers::gateway` 的可达路径用例）。
3. **接线**（`src/handlers/gateway.rs::handle_tool_execute`）：
   - 仅在 `check.level != Some(BlockLevel::Red)` 且
     `agent.config.gateway_approval.llm_auto_enabled()` 的既有入口分支内、judge 之前判定；
     复用 `count_auto_today(&auth.agent_id)` 与 `AutoPolicy::in_auto_zone`。
   - `Auto(reason)`：构造 `RiskVerdict { auto: true, reason, model:
     "rule:whitelist-fastlane", elapsed_ms: 0 }`，直接进入既有 `execute_auto_approved`
     （改前状态采集 → 审批权威表 `AutoApproved` 记录 → 审计 → `confirmed=true` 注入 →
     `call_tool_routed` → 200 带 undo 路径），不走 LLM judge。`execute_auto_approved`
     是否发快速通道通知由**显式 bool 参数** `fastlane_notice` 控制（快速通道传 `true`，
     既有 judge 自动批准传 `false`），不用展示用的 `verdict.model` 字符串做控制流。
   - `Human(reason)`：`check_reason_auto = "<原原因> | 快速通道转人工: <reason>"` 并跳过
     judge，直接落既有 `create_request_for_session("dashboard-admin")` 人工审批单（202）。
   - `NotApplicable`：进入原有 judge 代码，行为一字不改。
   - 执行失败（`execute_auto_approved` 返回 500）：不转人工审批单，失败原因原样同步返回
     调用方修正后重试。
4. **结果通知**（尽力而为，失败只 `tracing::warn`，不改变 HTTP 响应）：
   - 快速通道**执行完成后**（成功与失败都算），向调用方（`auth.agent_id`）收件箱发一条
     `type=message` 消息（PFAiX 私信页与通讯录聊天浮层只拉 `types=message`，`notify`
     在界面看不到；保留 `"kind": "whitelist-write-result"` 供程序过滤）；经
     `tokio::spawn` 脱离响应，不在持锁时 await 网络，发送超时 10s。
   - **人工回落结果通知**（批准执行完与驳回共用同一谓词）：
     `should_notify_approval_result(p, cfg)` 五条件全真才通知：`cfg.whitelist_fastlane` 开；
     `cfg.llm_auto_enabled()`；`fastlane_caller_allowed(&p.requester_id, &cfg.fastlane_callers)`
     （网关审批单的 `requester_id` 即调用方 `agent_id`）；`is_whitelist_tool_name(&p.tool_name)`；
     `is_gateway_approval_notice(p)`。批准分支只在 `should_resume_gateway_approval(p)` 为真
     进入恢复执行时，在 `tokio::spawn` 任务之前算好该布尔值并带入任务；驳回分支直接用它；
     `spawn_whitelist_result_notice` 入口的 `fastlane_notify_enabled()` 再控制
     `fastlane_notify` 子开关。
     网关审批判据拆成两个分开命名的小函数（避免有人拿通知判据去做恢复执行）：
     - 恢复执行判据 `should_resume_gateway_approval(p)`：`p.execution_id.is_some() ||
       p.session_id.starts_with("gateway/")`。`execution_id` 与 `allowed_ns` 已落审批
       权威表（`approvals` 新增 `execution_id` / `allowed_ns_json` 列，重启 hydrate
       还原），带执行号的网关单（含调用方自定义会话号）批准后都恢复执行；`gateway/`
       前缀作为补列前旧单的回退判据保留。批准恢复执行分支使用此判据。
     - 通知判据 `is_gateway_approval_notice(p)`：`session_id` 以 `gateway/` 开头，
       或 `execution_id` 存在，二者满足其一即为真（批准与驳回通知均经
       `should_notify_approval_result` 间接使用）。
     - 2026-12-17 修复（`feat/approval-execution-trail`）：
       1. 调用方自定义会话号且带 `execution_id` 的网关审批单批准后恢复执行
          （此前只看 `gateway/` 前缀，自定义会话号永不恢复）。
       2. 重启 hydrate 还原 `allowed_ns` 与 `execution_id`，执行期命名空间门控与
          执行记录终态回写不再丢失。
       3. 重启后自定义会话号的网关单驳回通知谓词为真。
       4. 撤销接口：`get_auto_approval` / `list_auto_approvals` 返回 `executed`
          布尔与 `executed_at`（`executed = executed_at IS NOT NULL OR response_json
          非空串`；`executed_at` 列沿用上一轮迁移，非本轮新增。升级前旧记录以非空
          `response_json` 判为执行成功过，但升级前判据只到 JSON-RPC 成功，可能含
          工具级失败文本；r16 v3 起 `execute_auto_approved` 的 `Ok(text)` 先判
          `auto_write_result_indicates_failure`：JSON `isError == true` 或
          `success == false` 视为工具级失败，只打 `warn`（approval_id、tool、错误码
          或消息前 200 字符，不记整段正文），不写 `response_json` 与 `executed_at`，
          记录保持无 response 的 `AutoApproved`、`executed=false`）；工具级失败时通知
          按失败发出、不带撤销路径；HTTP 仍为 200 `status=executed`，网关执行状态仍为
          `Executed`，工具失败原文在 `result` 字段。工具报失败但可能已产生部分副作用时，
          记录保持未执行、撤销接口返回 409 `not-executed`，需凭 approval_id 按记录里的
          `before_state` 人工对账。
          前置校验用 `executed`（未执行返回 409 `not-executed`）、在途（409
          `undo-in-progress`）与已撤销（409 `already-undone`），拿到在途守卫后重读
          记录再校验；先执行逆操作，成功且 `mark_undone` 成功才记 `UndoExecuted`
          并返回 200；`mark_undone` 失败后重读记录按 `classify_undo_mark_failure`
          分类：`undone_by` 已有值（并发请求已先完成）返回 409 `already-undone`，
          记录不存在返回 404 `not-found`，其余（含存储/锁不可用）返回 500
          `undo-mark-failed`（`error` 日志 + `UndoFailed` 审计，detail 写明逆操作
          已执行但标记失败并补逆操作结果摘要截 300 字符与重读状态/原因，需人工对账）；
          重读本身失败（存储、锁、SQL）时返回 500 `undo-mark-failed`，不返回 404；
          逆操作失败
          记 `UndoFailed` 审计并返回 502 `undo-failed`，记录保持可撤销。
       5. 弱标记封口：聊天入口 `/api/chat`（与 `/api/chat/stream`）拒绝以 `gateway/`
          开头的 `session_id`，返回 400 + 错误码 `reserved-session-prefix`。
   - 通知构造与发送分离：`build_whitelist_notice_with(to, args, outcome, mask)` 的正文只来自
     调用方请求的原始参数（动作、车牌，通常为占位符形态）+ 结果摘要 + 参考信息，
     **禁止加入工具返回文本**。失败结果（`NoticeOutcome::Failure { approval_id, execution_id }`）
     不带 undo 路径（撤销接口不校验执行状态，失败时通常会误引导反向写），结构上也不带
     内部错误原文；正文为「失败：执行未完成」+ `approval_id` + 有执行号时一行
     「执行号：<execution_id>」+ 结尾「如数据状态存疑，请联系管理员凭 approval_id 核对或
     撤销」。原始 `call_tool_routed` 错误在功能开启时记服务端日志 `tracing::error!`
     （快速通道失败在 `fastlane_notice=true` 时、审批恢复失败在
     `should_notify_approval_result` 为真时）。日志的门控是总开关加路径条件，
     不受 `fastlane_notify` 子开关控制，静音通知时失败日志照记。错误文本先过
     `mask_notice_text` 再截断到 500 字符，不整段落盘。同步 500 响应里的错误保持原样。驳回原因来自审批人手输，
     保留（截断 200 字符 + 脱敏）。标题与正文各自过注入的脱敏函数：生产路径传
     `crate::privacy::mask_text`（与发给模型前同一函数），单测传假脱敏器；发送经可注入
     异步闭包，单测用假发送器，不调 `collab_send_raw`、不访问网络/Memoria/生产路径。
     真实脱敏专门用例按 `privacy::disabled()` 分支断言：开关正常时脱敏，被关闭时回退原文
     （ADR 已披露，不静默跳过）。
   - 并发上限：通知后台任务走 `NoticeLimiter`（计数器 + limit，静态实例生产上限 16）；
     `try_acquire` 失败时 `tracing::warn` 并丢弃本次通知（尽力而为），任务结束经 RAII
     `Drop` 归还许可；单测使用独立 limiter 实例，不依赖全局静态计数。
   - 通知只对规则快速通道与人工回落路径生效；既有 judge 自动批准（其他模型）不触发。
5. **文档**：本 ADR、`agent.toml.example` 的 `[gateway_approval]` 注释、`CHANGELOG.md`。

## Design

### 判定流程

```text
handle_tool_execute
  └─ check.level != Red && llm_auto_enabled()   （既有入口，未放宽）
       ├─ decide_whitelist_fastlane(...)
       │    ├─ Auto(reason) ──▶ execute_auto_approved（审计/撤销/undo 路径照旧）
       │    │                      └─ 成功/失败 ──▶ spawn 调用方结果通知（best-effort）
       │    ├─ Human(reason) ──▶ 跳过 judge，落人工审批单（202）
       │    │                      └─ 批准执行完/驳回 ──▶ 网关会话回发结果通知
       │    └─ NotApplicable ──▶ 原 judge 代码（逐字保持）
```

### 关键安全不变式

- 不直接控制门岗：快速通道只替换「自动判定」这一步，仍走 `precheck_tool_args`、
  写门、`check_tool` 边界、`call_tool_routed`、审计与审批权威表；`confirmed=true`
  注入与改前状态/撤销沿用 `execute_auto_approved`。
- 红线与硬人工名单优先：Red 不进入该分支；`in_auto_zone` 仍受 `AutoPolicy` 硬人工名单
  与动作白名单约束；配额按调用方每日计数并照旧落审计。
- 客户端自报身份不作为依据：名单匹配只作用于服务端鉴权得到的 `auth.agent_id`。
- 失败不制造不可执行审批单：执行失败原样 500 返回，由调用方修正重试。
- 外发通知只改外发副本：标题/正文经脱敏后发送，不回写历史/存储/审计副本。

### 通知通道与局限

收件箱投递走既有 `AgentCore::collab_send_raw`（Memoria A2A `agent/{to}`），属**拉取式**
通道：调用方下次读取收件箱才能看到通知，不做桌面弹窗/实时推送；发送失败只留 warn，
不影响主响应。`fastlane_notify=false` 可静音通知但保留执行。

## Alternatives Considered

| 方案 | 结论 |
|---|---|
| A. 规则快速通道（本 ADR）：名单调用方 + 四个单牌动作 + 红线/配额/自动区兜底 | **采纳**（默认关闭，按配置开启） |
| B. 维持现状（全量 judge / 人工等待） | 否决：6 次判定 0 放行、人工等待中位数 45 秒，单牌可逆操作成本过高 |
| C. 把 `manage_whitelist` 直接移出审批区（所有调用方直接执行） | 否决：放开面过大，绕开配额、红线与人工回落，违背最小权限 |
| D. 信任客户端自报部门/角色或名单参数 | 否决：客户端身份可伪造，只认服务端鉴权 `agent_id` |
| E. 快速通道失败也转人工审批单 | 否决：注定无法执行的审批单徒增审批噪音，失败原因同步返回更有效 |

## Consequences

- **正面**：名单内调用方的单牌增删改确定性放行，不再等待 LLM judge / 人工审批；行为可
  预测、可审计、可撤销；名单外调用方与总开关关闭时行为零变化（直通判定与人工审批结果
  通知均不触发）。
- **代价**：新增 3 个配置键与名单维护成本；通知多一次后台收件箱投递；需要 tests 锁定
  判定顺序与脱敏（真实脱敏专门用例在 privacy 测试隔离合并后已启用并通过）。
- **风险**：
  1. 规则放宽：仅限四个单牌动作与 `in_auto_zone`，新增动作或工具需另行评审。
  2. 配置误填：名单大小写敏感；默认必须填完整 id 才能精确命中（旧的自动下划线后缀已
     取消）；`*_<后缀>` 通配会命中任意前缀加该后缀的调用方 id（如 `*_u_admin01` 同时
     命中 `管理员_u_admin01` 与 `xu_u_admin01`），只应给确认过命名规则的场景使用；
     空条目与只有 `*` 的条目忽略，为空时无人生效（fail-closed）。
  3. 通知内容泄漏：标题/正文依赖 `privacy::mask_text`；若全局 `AGENTCORE_MASK_DISABLE`
     或关闭标记开启，脱敏会被显式停用（与现有出站脱敏同语义）。失败日志走同一个
     脱敏入口，全局脱敏关闭时日志里是错误原文的前 500 字符。
  4. 收件箱为拉取式，非实时触达；失败仅 warn，可观测需查日志/审计。
  5. 会话号前缀是弱标记。2026-12-17 起聊天入口（`/api/chat` 与 `/api/chat/stream`）
     拒绝 `gateway/` 前缀的会话号（400 `reserved-session-prefix`）；恢复执行判据已改为
     看持久化的 `execution_id`，`gateway/` 前缀只作为补列前旧单的回退判据保留。
     通知路径仍要求总开关开启、mode 为 llm_auto、白名单工具，并且 agent-core 自身的
     身份被 `fastlane_callers` 命中，通配条目也算命中。名单里不要有任何条目匹配到
     agent-core 自身的身份。

## Non-Goals

1. 不修改红线工具、硬人工名单、审批闸门、权限判定模型与审批权威表。
2. 不把快速通道扩展到其他工具或其他动作（如批量同步、删除记录）。
3. 不绕过 `precheck_tool_args`、写门、边界检查、配额或审计。
4. 不做实时推送/弹窗通知，不在通知里携带工具返回全文。
5. 不改 judge 配置与既有 judge 自动批准路径的行为。
6. 不改变人工审批流程本身（仅在其终态回发结果通知）。
7. 不把通知构造与脱敏移进超时保护：同步文件 IO 不受 tokio 超时中断；在途上限（16）
   已把任务堆积封顶，故本轮不动构造/脱敏的位置。
8. ~~不修改 `approvals` 表结构补 `execution_id` / `allowed_ns`~~：2026-12-17 分支
   `feat/approval-execution-trail` 已补列并落库（另案处理完成）。
9. ~~不修改撤销接口“不校验操作是否执行过、先标记后执行”的既有行为~~：2026-12-17
   分支已改为校验 `executed`（`executed_at` 或非空 `response_json`）/ 在途 / 已撤销，
   先执行后标记，`mark_undone` 失败返回 500 `undo-mark-failed`（另案处理完成）。

## Rollback

- 配置回滚：`[gateway_approval].whitelist_fastlane = false`（或删除新增键）立即回到
  原 judge / 人工流程；`fastlane_notify = false` 单独静音通知。
- 代码回滚：回退本分支即可；2026-12-17 分支为 `approvals` 表新增 `execution_id` /
  `allowed_ns_json` / `executed_at` 三列（幂等 ALTER，旧库自动补列），回退代码后多出的
  列不影响旧代码运行；`execute_auto_approved` 的 `approvals` 记录与 `auto-writes`
  撤销接口保持通用。
- 回退前置：相关规则函数单测、网关接线源码断言与通知用例全绿。
- 升级注意（2026-12-17 v2）：`executed_at` 为可空新增列；`executed` 判据兼容
  `executed_at` 为空但 `response_json` 非空的旧记录（升级前已执行成功的自动批准仍可撤销）。
  补列前已存在的网关待审批单（`PendingApproval`）缺少 `allowed_ns`（hydrate 后为 `None`），
  批准后若走恢复执行可能被命名空间门控拒绝；升级前应清空或重新提交这些旧待审网关单。
- 升级注意（2026-12-17 v3，二轮审查修正）：**必须**配置 `[dept_ops] investigate_keywords`——
  `dept_ops` 内置通用关键词已不含任何供应商/企业名，未配置时只提该供应商名（不含
  联单/整理/归档等通用词）的请求不再被识别为运维取证意图（`is_ops_investigate_intent`
  为假，相关性门禁不生效）。该注入与 `domain_mode` 一样是进程级 set-once（`OnceLock`），
  `agent.toml` 热重载不覆盖，修改配置需重启进程才生效（`build_agent` 的重复注入在首次
  之后为 no-op）。工具级失败不再记为已执行：`execute_auto_approved` 的 `Ok(text)` 若
  JSON 为 `isError == true` 或 `success == false`，只告警、不写 `response_json` /
  `executed_at`，记录保持 `AutoApproved` 且 `executed=false`（撤销前置校验 409
  `not-executed`）；工具级失败时通知按失败发出、不带撤销路径；HTTP 仍为 200
  `status=executed`，网关执行状态仍为 `Executed`，工具失败原文在 `result` 字段。
  工具报失败但可能已产生部分副作用时，记录保持未执行、撤销接口返回 409
  `not-executed`，需凭 approval_id 按记录里的 `before_state` 人工对账。旧记录仍以
  非空 `response_json` 判定执行成功过，但升级前判据只到
  JSON-RPC 成功，可能含工具级失败文本。标记撤销失败按重读记录返回三种码：`undone_by`
  已有值（并发请求已先完成）→ 409 `already-undone`；记录不存在 → 404 `not-found`；
  其余 → 500 `undo-mark-failed`（`UndoFailed` 审计 detail 与 error 日志补逆操作结果摘要，
  截 300 字符与重读状态/原因）；重读本身失败（存储、锁、SQL）时返回 500
  `undo-mark-failed`，不返回 404；500 后记录仍可撤销，直接重试会再次执行逆操作，
  应先按审计对账。
  `[direct_fast_tool].companies` 仅含空白项时归一后为空，按未配置处理（直答 fail-closed、
  启动告警触发）；`set_auto_response` 校验受影响行数为 1。
- 已知边界（2026-12-17 v2）：在途守卫是进程内 `Mutex<HashSet<String>>`；进程重启
  落在「逆操作成功」与「标记撤销」之间的窄窗口仍可能重复撤销（多数逆操作幂等，但
  `add` / `remove` 类逆操作重跑可能造成重复副作用或报错）。

## References

- ADR-015 审批单一真相源
- ADR-016 agent-core 作为 Tool Gateway
- `src/gateway_approval.rs`、`src/handlers/gateway.rs`、`src/handlers/approval.rs`
- `src/privacy.rs`（`mask_text`）、`src/agent.rs::collab_send_raw`
