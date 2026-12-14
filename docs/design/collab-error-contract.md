# 协作收件箱错误与重试契约

- **状态**：已实施（2026-12-14，第九轮审查 P2-1 / P2-2 / P2-3 落地）
- **范围**：`/api/collab/*`（GET 的 inbox / peers / profile 与 POST 的 send / approval / delete）的 502 归一化响应、fan-out 失败明细、删除接口
- **实现**：`src/handlers/collab.rs`（`sanitize_upstream_error` / `upstream_error_response` / `upstream_error_response_no_retry` / `upstream_error_response_with` / `delete_response`）

## 1. 类别码对照

| code | HTTP | retryable | 客户端动作 |
| --- | --- | --- | --- |
| `retry` | 502 | 是（幂等入口；send/approval 恒 false，见下表） | 按第 2 节规则重试；仍失败提示用户稍后再试 |
| `upstream_timeout` | 502 | 是（幂等入口；send/approval 恒 false，见下表） | 同上 |
| `upstream_unavailable` | 502 | 是（幂等入口；send/approval 恒 false，见下表） | 同上 |
| `upstream_rejected` | 502 | 否 | 直接提示用户；鉴权/授权类失败，重试不会改变结果 |
| `upstream_failed` | 502 | 否 | 直接提示用户；兜底类别，未证明瞬态，不自动重试 |

上表的 `retryable` 是「该类别在幂等入口上的取值」。非幂等入口
（`send` / `approval`）对任何类别都回 `retryable: false`，逐入口结论见
「按入口的重试安全性」一节。

统一 helper 固定回 502，类别由 `sanitize_upstream_error` 的特征词序判定，本轮不改分类。
归一化响应体（`retry_limit` / `retry_after_ms` 仅在 `retryable` 为真时出现）：

```json
{"error":"<固定文案>","code":"<类别码>","retryable":true,"retry_limit":2,"retry_after_ms":1000}
```

fan-out（`scope=org/dept/proj`）在 200 响应体的 `failed` 项为
`{"to":<目标>,"code":<类别码>,"error":<固定文案>}`，不含原始错误；原文只进服务端日志。

## 2. 重试规则

1. 只有 `retryable: true` 才自动重试；`retryable: false` 一律不自动重试。
2. 最多重试 `retry_limit` 次（= 2），即首次失败之后最多再试 2 次。
3. 相邻两次尝试间隔不少于 `retry_after_ms`（= 1000ms）。
4. 用尽次数仍失败：提示用户稍后再试并停止。禁止无限重试。

## 按入口的重试安全性

| 入口 | retryable | 说明 |
| --- | --- | --- |
| `POST /api/collab/send` | 永远 false | 非幂等：重试会发新 msg_id 的消息，收件人看到两条。超时或不可用时结果未知，客户端提示用户先核实、不得自动重发 |
| `POST /api/collab/approval` | 永远 false | 非幂等：重试会重复回写审批或拿 404 假终态。超时或不可用时结果未知，提示用户先核实 |
| `GET /api/collab/inbox` | 瞬态类可 true | 幂等：安全重试 |
| `GET /api/collab/peers` | 瞬态类可 true | 幂等：安全重试 |
| `GET /api/collab/profile` | 瞬态类可 true | 幂等：安全重试 |
| `POST /api/collab/delete` | 瞬态类可 true | 幂等：重试后收到 404 应视为已删除 |

## 3. 删除接口四种结果

`POST /api/collab/delete` 的映射是纯函数 `delete_response`，四分支如下。

| deleted | alias_failed | HTTP | 响应体 | 含义 |
| --- | --- | --- | --- | --- |
| >0 | false | 200 | `{"status":"ok","deleted":N}` | 全部删除成功 |
| >0 | true | 200 | `{"status":"ok","deleted":N,"partial":true}` | 主删除成功，别名副本可能残留 |
| 0 | false | 404 | `{"error":"消息不存在或不属于当前账号"}` | 确认不存在，终态不重试 |
| 0 | true | 502 | `code:"retry"` + 重试字段 | 无法确认别名侧，可重试 |

第四种今天由 agent 层先转成 `Err`、再由 handler 的 `Err` 臂映射，Ok 路径暂不可达；
纯函数仍显式表达，防止未来放宽 agent 层后静默降级为 404。
