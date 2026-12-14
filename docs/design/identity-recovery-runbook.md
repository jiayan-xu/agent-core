# 身份恢复与徽章轮换运行手册

- **状态**：生效（2026-12-14）
- **范围**：agent-core `POST /api/admin/agent/rotate_badge`、Memoria `agent_registry` 归档/恢复
- **关联**：`src/handlers/identity.rs`（`handle_agent_rotate_badge`）、审查 P2-5 / P2-6

## 1. 什么时候用

公司身份（`cs-pufa-…`）没有口令登录，`/api/register` 对已存在身份只回拒绝，
`handle_agent_repair` 只改档案不换徽章。同事重装、换机、丢 KEY 时，
重新签发凭据的唯一路径是本端点。

## 2. 轮换端点

`POST /api/admin/agent/rotate_badge`（admin 鉴权，仅回环路由）

请求：

```json
{"agent_id": "cs-pufa-2nd-thermal_engineering_zhangsan"}
```

成功响应（新凭据只显示这一次）：

```json
{"ok": true, "agent_id": "…", "badge_token": "<新值>", "notice": "新凭据只显示这一次，请通过安全渠道交给本人"}
```

执行顺序：`agent_list` 取现行 display_name / namespace / permission →
`agent_revoke` 物理删行（要求 `deleted ≥ 1`；`deleted:0` 表示删除未生效，
端点回 502 且不做任何替换）→ **删行生效即清 `auth_cache` 与 `ns_cache` 旧条目**
（成功、部分成功、失败三种终态都清，见第 5 节）→ `agent_register` 重建
（最多 3 次，原样重试）→ permission 非 `user` 时 `agent_update` 回补。
删行不级联，会话与消息不受影响；代价是 `created_at` 重置、
`expires_at` 回到缺省 180 天。

### 2.1 注册入口限流（`POST /api/register`，与轮换无关，写在这里便于对账）

未鉴权的局域网注册入口按对端 IP 固定窗口限流：单 IP **10 次/60 秒**，
另有全局 **120 次/60 秒** 兜底（`src/state.rs` 的 `REGISTER_PER_IP_LIMIT` /
`REGISTER_GLOBAL_LIMIT` / `REGISTER_WINDOW`）。全局窗口只统计通过 per-IP 闸的
请求，单台主机刷不动全局配额。取不到对端地址（未配 ConnectInfo）落进统一的
「未知来源」桶，同样计数、绝不放行。两个监听器共用同一进程内计数器。

被拒审计按来源**每窗口一条**：同一来源在同一个 60 秒窗口内无论被拒多少次，
只写一条 `register_rate_limited` 审计，明细带 `source=<IP>`（取不到地址时
`source=unknown`），且不区分是 per-IP 闸还是全局闸拒的。这样被刷时写放大
与请求量脱钩，但每个窗口仍留下可定位的线索。

出现 429 时的处置：等 60 秒窗口自然过期；若持续 429，用审计事件
`register_rate_limited` 的 `source=` 字段定位是哪台/哪段地址在刷（每来源
每窗口一条，按 source 聚合只能得到各来源被拒的窗口数与起止时间，看不到
窗口内被拒了多少次）；`source=unknown` 指向未带
ConnectInfo 的入口，需要先查监听器是否挂了 `into_make_service_with_connect_info`。
阈值硬编码，调整需改码重编，属有意为之——这是未鉴权入口的唯一护栏。

## 3. 失败口径与退化处理

| 状态码 | 含义 | 处理 |
| --- | --- | --- |
| 404 | 身份不存在或已归档 | 先确认是否被归档；归档行按第 4 节恢复 |
| 400 | agent_id 为空或超过 200 字符 | 核对传入的身份名；上限只挡已通过 admin 鉴权的调用方 |
| 400 | agent_id 为 admin | admin 行徽章即 MEMORIA_ADMIN_KEY，禁止轮换 |
| 403 | 调用方非 admin | 换 admin 凭据重试 |
| 409（`agent_badge_rotate_denied` / `in_progress`） | 另一次轮换正在进行（全局互斥，一段时刻只允许一次轮换） | 等前一次结束后重试；本请求未触达任何上游，行未动 |
| 503（`agent_badge_rotate_failed` / `admin_key_unconfigured`） | agent-core 未加载 MEMORIA_ADMIN_KEY，端点整体不可用 | 按托盘 `Load-Env` 口径注入管理密钥后重启 agent-core；未做任何上游调用，行未动 |
| 502 | agent_list / agent_revoke 不可用 | 重试；行未删，无破坏 |
| 502 | agent_revoke 返回 `deleted:0` | 删除未生效，端点**未做任何替换**；旧凭据状态未知，排查上游（memoria DELETE 失败被吞成 0）后重试 |
| 500（`agent_badge_rotate_failed`） | 重建连续 3 次失败且 register 从未成功 | **身份已删**，让本人直接走 `/api/register` 重新注册（预检此时看不到该行） |
| 500（`agent_badge_rotate_partial`） | register 成功但权限回补（agent_update）连续失败 | **行已重建、新凭据未签发**：不要让本人重走注册（预检会以「该身份已注册」拒绝）。再调本端点一次即可；旧凭据已随 revoke 失效。审计事件 `agent_badge_rotate_partial` 含 operator |

## 4. 归档与恢复规程

Memoria 无归档/恢复工具，两者都是运维直写 `agent_registry.status`：

1. 归档：`UPDATE agent_registry SET status='archived' WHERE agent_id=?`
2. 恢复：`UPDATE agent_registry SET status='active' WHERE agent_id=?`
3. **恢复后必须紧接着调本端点轮换徽章。**

第 3 步不可省：`agent_list` 固定排除归档行，注册预检看不到归档身份，
`/api/register` 会继续调 `register_agent`，后者 `INSERT OR IGNORE` 后
无条件回读库内旧值。旧值是持久化的真实凭据，归档期间被 authenticate 以
`agent archived` 拒绝，但身份一旦恢复 active 即可直接使用、无需再取——
这是延迟生效的凭据交出，不是「当前不可用」。轮换后旧值对应的行为已不存在，
风险闭环。

memoria 侧根因修法（`register_agent` 遇 archived 直接报错）需改 memoria
代码并重启，作为独立运维动作另行推进。

## 5. 已知窗口

~~agent-core 的 `ns_cache` 按 agent_id 缓存 60 秒的 key 指纹授权；若该身份
此前用过，旧凭据在轮换后最多 60 秒内仍可能凭本地缓存通过。需要立即失效时
重启 agent-core，否则等窗口过期即可。~~

**已收敛（P2-1 + P2-A，2026-12-14）**：轮换端点在 `agent_revoke` 生效
（`deleted ≥ 1`）的那一刻就清 `auth_cache` 与 `ns_cache` 里该 agent_id 的条目，
成功、部分成功（`agent_badge_rotate_partial`）、失败（`agent_badge_rotate_failed`）
三种终态一律清。旧凭据不再凭本地缓存通过，也不存在「注册失败时缓存残留 60 秒」
的窗口。仅剩**并发在途请求**的毫秒级窗口：一个在清缓存前已通过鉴权、正把旧指纹
写回 `ns_cache` 的请求，可能在清除之后回填一条旧条目。彻底闭合需要给缓存条目加
代际号（generation），作为后续项，未在本轮实现。运维口径：轮换后无需重启
agent-core；若怀疑该身份在同一毫秒窗口内被并发使用，等 60 秒缓存过期即彻底干净。
