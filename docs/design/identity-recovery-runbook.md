# 身份恢复与徽章轮换运行手册

- **状态**：生效（2026-12-14）
- **范围**：agent-core `POST /api/admin/agent/rotate_badge`、Memoria `agent_registry` 归档/恢复
- **关联**：`src/handlers/identity.rs`（`handle_agent_rotate_badge`）、审查 P2-5 / P2-6

## 1. 什么时候用

公司身份（`cs-pufa-…`）没有口令登录，`/api/register` 对已存在身份只回拒绝，
`handle_agent_repair` 只改档案不换徽章。同事重装、换机、丢 KEY 时，
重新签发凭据的唯一路径是本端点。

## 2. 轮换端点

`POST /api/admin/agent/rotate_badge`（admin 鉴权，只接受回环对端，见 2.2 节）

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

范围说明：自 2026-12-24 起非回环对端的注册在 `lan_guard` 守卫处即被拒（见 2.2 节），
到不了这里的限流；下面的限流与审计只对回环注册生效。

未鉴权的注册入口按对端 IP 固定窗口限流（自 2026-12-24 起只有回环对端能到这里）：单 IP **10 次/60 秒**，
另有全局 **120 次/60 秒** 兜底（`src/state.rs` 的 `REGISTER_PER_IP_LIMIT` /
`REGISTER_GLOBAL_LIMIT` / `REGISTER_WINDOW`）。全局窗口只统计通过 per-IP 闸的
请求，单台主机刷不动全局配额。取不到对端地址（未配 ConnectInfo）落进统一的
「未知来源」桶，同样计数、绝不放行。局域网受限监听上的注册只回升级指引，不进这里的计数。

被拒审计按来源**每窗口一条**：同一来源在同一个 60 秒窗口内无论被拒多少次，
只写一条 `register_rate_limited` 审计，明细带 `source=<IP>`（取不到地址时
`source=unknown`），且不区分是 per-IP 闸还是全局闸拒的。这样被刷时写放大
与请求量脱钩，但每个窗口仍留下可定位的线索。

出现 429 时的处置：等 60 秒窗口自然过期；若持续 429，用审计事件
`register_rate_limited` 的 `source=` 字段定位是哪台/哪段地址在刷（每来源
每窗口一条，按 source 聚合只能得到各来源被拒的窗口数与起止时间，看不到
窗口内被拒了多少次）；`source=unknown` 指向未带
ConnectInfo 的入口，需要先查监听器是否挂了 `into_make_service_with_connect_info`。
阈值硬编码，调整需改码重编，属有意为之——这是回环注册入口的限流护栏。

### 2.2 局域网注册已关闭（2026-12-24）

主路由在 CORS 层之内挂了 `lan_guard` 对端地址守卫（`src/lan_guard.rs`），
不论监听地址怎么配，管理接口只接受对端地址为回环的请求（经本机端口转发或
本机其他进程发出的请求同样是回环对端，守卫不是身份认证）：非回环对端只能
`GET`/`HEAD` 放行清单里的只读路径（`/health`、`/api/registry`、`/updates/pfaix/`、
`/v1/updates/pfaix/`、`/pages/`），其余一律 403 `loopback-only endpoint`
（浏览器预检由外层 CORS 层先答，到不了守卫）。被拒请求的告警在 `auth` 目标下
按对端每分钟限频记一行（同一对端窗口内只记第一行，窗口结束后的下一行带上
上一窗口被抑制的条数；路径进日志前截断到 200 个字符；取不到对端地址时逐条记；
表满后新对端并入溢出桶，同样每窗口一行）。
导航注册表 `/api/registry` 对非回环对端只下发导航所需的七个字段（`id`、`name`、
`type`、`url`、`port`、`nav`、`appearance`），条目里的平台凭据、责任人姓名与
端点清单不下发；回环对端原样返回。取不到对端地址按非回环处理（拒绝且裁剪）。
`/api/register` 自 2026-12-24 起关闭局域网自助注册：非回环对端收到 200 与
`RegisterResponse` 形状的升级指引（`error` 提示安装 PFAiX 2.2.97 或更高版本
后重新登记），局域网受限路由的 `/api/register` 同样改挂拒绝处理函数；入网
改走 office_proxy 会话引导加管理员批准。生产监听地址是通配地址（并非只绑
回环），管理接口的边界靠守卫而不是绑定地址。本机回环注册不受影响，第 2.1
节的限流与第 4 节恢复归档身份后必须立刻轮换徽章的注意事项仍然有效。
另：`/api/save-config` 与 `/api/services/detail|tick|{key}/start|stop|restart`
在有效身份之外另需管理员密钥（`x-agent-key` 等于 admin 密钥）或托盘本地身份
（`x-agent-id` 为 `tray-local` 且 `x-agent-key` 等于 `TRAY_AGENT_KEY`），
普通徽章 403；`/api/save-config` 未配置时的首次保存仍免鉴权（仅回环可达）；`/health` 对非回环对端只回 `service`/`status`/`version`
三个字段（回环响应不变，上游探测结果缓存 5 秒）。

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
| 500（`agent_badge_rotate_failed`） | 重建连续 3 次失败且 register 从未成功 | **身份已删**，让本人重新入网（预检此时看不到该行）。PFAiX 2.2.97 起走 office_proxy 会话引导加管理员批准；`/api/register` 自 2026-12-24 起只接受回环对端（见 2.2 节） |
| 500（`agent_badge_rotate_partial`） | register 成功但权限回补（agent_update）连续失败 | **行已重建、新凭据未签发**：不要让本人重走注册（预检会以「该身份已注册」拒绝）。再调本端点一次即可；旧凭据已随 revoke 失效。审计事件 `agent_badge_rotate_partial` 含 operator |

## 4. 归档与恢复规程

Memoria 无归档/恢复工具，两者都是运维直写 `agent_registry.status`：

1. 归档：`UPDATE agent_registry SET status='archived' WHERE agent_id=?`
2. 恢复：`UPDATE agent_registry SET status='active' WHERE agent_id=?`
3. **恢复后必须紧接着调本端点轮换徽章。**

第 3 步不可省：`agent_list` 固定排除归档行，注册预检看不到归档身份，
`/api/register`（现只接受回环对端）会继续调 `register_agent`，后者 `INSERT OR IGNORE` 后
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
