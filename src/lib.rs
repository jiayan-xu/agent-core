pub mod agent;
pub mod autonomy_budget; // P0 四预算自治封套（turns/tokens/wall-clock/continuations + gate）
pub mod experience_memo; // P1-A /refine 合成点：会话经验 memo（meta_evolution 第二样本源）
pub mod persistent_subagent; // P1-B 递归持久子 agent（句柄 + A2A 路由 + 断线续跑）
pub mod approval;
pub mod clarify; // P2-3：澄清工具（Request clarification 对标）
pub mod reply_polish; // PFAiX 回复净化：检测 JSON/代码块泄漏
pub mod approval_store;
pub mod gateway; // R1 工具执行网关（ADR-016：无头执行 + 三态响应）
pub mod gateway_approval; // 分级审批：LLM 自动判定区 + 硬人工区 + fail-safe（ADR-016 修订）
pub mod resources;
pub mod audit;
pub mod boundary;
pub mod boot_lifecycle;
pub mod checkpoint;
pub mod checkpoint_recovery; // 战略罗盘「持久执行深化」：checkpoint 恢复核心（可纯内存 e2e 测试）
pub mod composer;
pub mod consolidate_eval; // P2-2：consolidate 固定评估集（固定题集 + 北极星指标，为 P3 进化铺路）
pub mod prompt_evolver; // P3：prompt 离线进化循环（autoresearch 协议：变异→评估→保留/丢弃）
pub mod degrade;
pub mod harness;
pub mod llm;
pub mod mcp_client;
pub mod namespace;
pub mod orchestration; // ADR-017：LLM 编排层 v2（flash 锚定引导 + Plan-Act-Reflect，默认 OFF）
pub mod privacy; // P0-5：PII 出口脱敏（车牌/公司/手机/证件 → 占位符）与反掩码（2026-11-11）
pub mod file_checkpoint;
pub mod quota;
pub mod sandbox;
pub mod service_manager; // P2：本机常驻服务编排（启停+保活，语义与 sandbox Job 相反）
pub mod intent; // 重构阶段1：统一意图分类（一次分类，下游守卫统一读取）
pub mod session;
pub mod runtime;
pub mod scheduler;
pub mod self_evolution;
pub mod text_signals;
pub mod memory_extract;
pub mod memory_query_bg; // Phase B ①（WeKnora 吸收）：记忆检索 query 背景扩展（确定性、advisory）
pub mod memory_evolve;
pub mod meta_evolve;
pub mod code_evolve;
pub mod skill_library; // HY3 1.3+：技能库注册表
pub mod features; // HY3 1.3：三大项热路径接线辅助（flag 默认 OFF）
pub mod lats; // HY3 1.3：LATS 过程树搜索（execute_chat 层，flag 默认 OFF）
pub mod multiagent; // HY3 1.3：MultiAgent Compose 子 agent 派发（flag 默认 OFF）
pub mod ttc; // HY3 TTC：推理时计算（终答自一致性 + 预算感知采样，flag 默认 OFF）
pub mod metrics; // 战略罗盘「可观测」：运行指标层（原子计数 + /api/metrics 快照，默认开启）
pub mod evolution_audit; // HY3 1.3 收口：记忆自进化生产证据审计（本地 JSONL 落盘，可复验）
pub mod intake_filter; // 摄入侧治本过滤：测试命名空间隔离 / A2A 回执丢弃 / 对话实质筛选
pub mod pref_write; // 偏好/决策落盘约定 + 用户强触发启发式
pub mod dept_ops; // 固废本部门运维：工具包可见 + 证据门禁 + 作业剧本
pub mod rag_kb; // 知识库预取：制度条款按 ns 召回、相关度筛选、来源标签与回答规则
pub mod v1_compat; // OpenAI /v1/chat 入参折叠（保留 system）
pub mod controlled_write; // 受控写「写后回读」协议骨架
pub mod local_fs; // 本仓沙箱读写文件铁轨（不依赖 dashboard MCP）
pub mod db_write; // 双轨·轨一：受控改库扳手（cw_select / cw_write）
pub mod repo_ws; // 双轨·轨二：本机白名单仓库编辑（repo_ws_*）
pub mod sanitize; // 外发消息凭证脱敏（传输层，对齐 GenOffice sanitizeAgentPayload）
