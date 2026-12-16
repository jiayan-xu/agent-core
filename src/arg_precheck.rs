//! 网关工具参数预检：未还原脱敏占位符 + 白名单工具参数契约。
//!
//! 背景（2026-12-16 事故）：LLM 回传的 manage_whitelist 参数里车牌仍是裸占位符
//! 「车牌137」（书名号被抹掉），网关未拦截直接进入审批流，产生多张字段残缺 /
//! 占位符审批单。本模块在工具分级与 `check_tool` 之前做确定性预检，一次报全所有
//! 问题，便于调用方一轮改对。

use serde_json::Value;

const PLACEHOLDER_KINDS: [&str; 4] = ["车牌", "公司", "手机", "证件"];
const WHITELIST_TOOL: &str = "manage_whitelist";
const WHITELIST_ACTIONS: [&str; 5] = [
    "query",
    "add",
    "update_company",
    "update_waste_type",
    "remove",
];

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ArgProblem {
    pub field: String,
    pub message: String,
}

impl ArgProblem {
    fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
        }
    }
}

/// 白名单工具名匹配：忽略首尾空白与 ASCII 大小写。
fn is_whitelist_tool(tool: &str) -> bool {
    tool.trim().eq_ignore_ascii_case(WHITELIST_TOOL)
}

/// 一次报全所有问题，便于调用方一次改对。
pub fn precheck_tool_args(tool: &str, args: &serde_json::Value) -> Result<(), Vec<ArgProblem>> {
    let whitelist = is_whitelist_tool(tool);
    let mut problems = Vec::new();
    walk_placeholders(args, "", whitelist, &mut problems);
    if whitelist {
        check_whitelist_contract(args, &mut problems);
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

// ── 未还原脱敏占位符扫描（对所有工具生效）─────────────────────────────────

fn placeholder_message(token: &str, whitelist_tool: bool) -> String {
    if whitelist_tool {
        format!(
            "参数含未还原的脱敏占位符（{}）：真实值在脱敏还原时丢失，请重试；反复出现请改用白名单管理页手工录入",
            token
        )
    } else {
        format!(
            "参数含未还原的脱敏占位符（{}）：真实值在脱敏还原时丢失，请重试",
            token
        )
    }
}

/// 带括号占位符：「车牌137」或 [车牌137]；类别与数字之间允许空白。
/// 返回规范化 token（如 `车牌137`）。
fn bracketed_placeholder(s: &str) -> Option<String> {
    let chars: Vec<char> = s.chars().collect();
    let n = chars.len();
    let mut i = 0;
    while i < n {
        let close = match chars[i] {
            '「' => Some('」'),
            '[' => Some(']'),
            _ => None,
        };
        if let Some(close) = close {
            let mut matched: Option<(&str, usize)> = None;
            for kind in PLACEHOLDER_KINDS {
                let kc: Vec<char> = kind.chars().collect();
                if i + 1 + kc.len() <= n && chars[i + 1..i + 1 + kc.len()] == kc[..] {
                    matched = Some((kind, kc.len()));
                    break;
                }
            }
            if let Some((kind, klen)) = matched {
                let mut p = i + 1 + klen;
                while p < n && chars[p].is_whitespace() {
                    p += 1;
                }
                let digits_start = p;
                while p < n && chars[p].is_ascii_digit() {
                    p += 1;
                }
                if p > digits_start && p < n && chars[p] == close {
                    let digits: String = chars[digits_start..p].iter().collect();
                    return Some(format!("{}{}", kind, digits));
                }
            }
        }
        i += 1;
    }
    None
}

/// 裸占位符 `车牌N`：仅当整串 trim 后恰好等于它时命中（其它类别裸写法不预检，
/// 避免 `手机13800138000` 这类正常文本被误判）。
fn bare_plate_placeholder(s: &str) -> Option<String> {
    let t = s.trim();
    let rest = t.strip_prefix("车牌")?.trim_start();
    if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(format!("车牌{}", rest))
}

fn find_placeholder(s: &str) -> Option<String> {
    bracketed_placeholder(s).or_else(|| bare_plate_placeholder(s))
}

fn walk_placeholders(v: &Value, path: &str, whitelist_tool: bool, out: &mut Vec<ArgProblem>) {
    match v {
        Value::String(s) => {
            if let Some(tok) = find_placeholder(s) {
                let field = if path.is_empty() { "$" } else { path };
                out.push(ArgProblem::new(
                    field,
                    placeholder_message(&tok, whitelist_tool),
                ));
            }
        }
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                let child = if path.is_empty() {
                    format!("[{}]", i)
                } else {
                    format!("{}[{}]", path, i)
                };
                walk_placeholders(item, &child, whitelist_tool, out);
            }
        }
        Value::Object(map) => {
            for (key, val) in map {
                let key_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{}.{}", path, key)
                };
                if let Some(tok) = find_placeholder(key) {
                    out.push(ArgProblem::new(
                        key_path.clone(),
                        placeholder_message(&tok, whitelist_tool),
                    ));
                }
                walk_placeholders(val, &key_path, whitelist_tool, out);
            }
        }
        _ => {}
    }
}

// ── 白名单工具参数契约（仅 manage_whitelist）────────────────────────────────

/// 近似 Python `str(v)`（仅用于 `_norm_str` 归一化元素/非标量值）。
fn python_str(v: &Value) -> String {
    match v {
        Value::Null => "None".to_string(),
        Value::Bool(b) => {
            if *b {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(_) | Value::Object(_) => v.to_string(),
    }
}

/// 对齐 dashboard `WhitelistSkill._norm_str`（只用于校验，不改写下游参数）：
/// str -> strip；list/tuple -> 各元素 str(x).strip() 拼接非空项；None -> ""；
/// 其余 -> str(v).strip()。
fn norm_str(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Array(items)) => {
            let mut out = String::new();
            for item in items {
                let piece = python_str(item);
                let t = piece.trim();
                if !t.is_empty() {
                    out.push_str(t);
                }
            }
            out
        }
        Some(other) => python_str(other).trim().to_string(),
    }
}

fn normalized_field(map: &serde_json::Map<String, Value>, field: &str) -> String {
    norm_str(map.get(field))
}

fn missing_plain_message(map: &serde_json::Map<String, Value>, field: &str) -> String {
    if map.get(field).is_none() {
        format!("缺少必填字段 {}", field)
    } else {
        format!("{} 不能为空", field)
    }
}

fn missing_field_problem(
    map: &serde_json::Map<String, Value>,
    field: &str,
    alias: Option<&str>,
) -> Option<ArgProblem> {
    if !normalized_field(map, field).is_empty() {
        return None;
    }
    let message = if let Some(alias) = alias {
        if map.contains_key(alias) {
            format!("缺少 {}（收到 {}，字段名应为 {}）", field, alias, field)
        } else {
            missing_plain_message(map, field)
        }
    } else {
        missing_plain_message(map, field)
    };
    Some(ArgProblem::new(field, message))
}

fn has_placeholder_problem_for(problems: &[ArgProblem], field: &str) -> bool {
    problems.iter().any(|p| {
        p.message.contains("未还原的脱敏占位符")
            && (p.field == field
                || p.field
                    .strip_prefix(field)
                    .map(|rest| rest.starts_with('['))
                    .unwrap_or(false))
    })
}

/// 对归一化拼接后的有效值复查占位符（防跨数组元素拆分 `「公司`+`12」` 绕过）。
fn check_normalized_placeholder(
    map: &serde_json::Map<String, Value>,
    field: &str,
    problems: &mut Vec<ArgProblem>,
) {
    if has_placeholder_problem_for(problems, field) {
        return;
    }
    let normalized = normalized_field(map, field);
    if let Some(tok) = find_placeholder(&normalized) {
        problems.push(ArgProblem::new(field, placeholder_message(&tok, true)));
    }
}

fn check_whitelist_contract(args: &Value, problems: &mut Vec<ArgProblem>) {
    let Value::Object(map) = args else {
        problems.push(ArgProblem::new("arguments", "arguments 必须为 JSON 对象"));
        return;
    };

    let action_norm = norm_str(map.get("action"));
    let valid_action = if action_norm.is_empty() {
        None
    } else {
        Some(action_norm.as_str())
    };
    match valid_action {
        Some(a) if WHITELIST_ACTIONS.contains(&a) => {}
        Some(a) => problems.push(ArgProblem::new(
            "action",
            format!(
                "action 非法：{}（须为 query、add、update_company、update_waste_type、remove 之一）",
                a
            ),
        )),
        None => {
            let msg = match map.get("action") {
                Some(Value::String(s)) if s.trim().is_empty() => "action 不能为空".to_string(),
                Some(_) => "action 必须为字符串".to_string(),
                None => "缺少必填字段 action".to_string(),
            };
            problems.push(ArgProblem::new("action", msg));
        }
    }

    // 归一化拼接后再复查占位符（原始树扫描无法看到跨元素拼出的完整占位符）。
    check_normalized_placeholder(map, "plate", problems);
    check_normalized_placeholder(map, "company_name", problems);
    check_normalized_placeholder(map, "waste_type", problems);

    let plate = normalized_field(map, "plate");
    if plate.is_empty() {
        if let Some(p) = missing_field_problem(map, "plate", Some("license_plate")) {
            problems.push(p);
        }
    } else if !agent_core::privacy::is_plate(&plate) {
        let shown: String = plate.chars().take(40).collect();
        problems.push(ArgProblem::new(
            "plate",
            format!(
                "车牌格式不正确：{}。应为 省份简称加字母加 5 到 6 位字母数字，如 苏B12345",
                shown
            ),
        ));
    }

    if let Some(action) = valid_action.filter(|a| WHITELIST_ACTIONS.contains(a)) {
        if matches!(action, "add" | "update_company") {
            if let Some(p) = missing_field_problem(map, "company_name", Some("company")) {
                problems.push(p);
            }
        }
        if action == "update_waste_type" {
            // 下游 update_waste_type 不读 waste：缺 waste_type 而收到 waste 时给易混提示。
            if let Some(p) = missing_field_problem(map, "waste_type", Some("waste")) {
                problems.push(p);
            }
        } else if action == "add" {
            // 下游 _add_plate 读 kwargs.get("waste_type", kwargs.get("waste", ""))
            let uses_waste_alias = !map.contains_key("waste_type");
            let waste_value = if uses_waste_alias {
                check_normalized_placeholder(map, "waste", problems);
                normalized_field(map, "waste")
            } else {
                normalized_field(map, "waste_type")
            };
            if waste_value.is_empty() {
                let alias = if uses_waste_alias { Some("waste") } else { None };
                if let Some(p) = missing_field_problem(map, "waste_type", alias) {
                    problems.push(p);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn problems(tool: &str, args: &Value) -> Vec<ArgProblem> {
        match precheck_tool_args(tool, args) {
            Ok(()) => panic!("应被预检拒绝，但返回 Ok: tool={} args={}", tool, args),
            Err(p) => p,
        }
    }

    fn joined(ps: &[ArgProblem]) -> String {
        ps.iter()
            .map(|p| p.message.as_str())
            .collect::<Vec<_>>()
            .join("；")
    }

    #[test]
    fn rejects_four_incident_approval_arguments() {
        // 事故单 1：只有 plate 占位符 + waste_type，缺 company_name。
        let p = problems(
            "manage_whitelist",
            &json!({"action":"add","plate":"车牌137","waste_type":"示例废料SW00"}),
        );
        let m = joined(&p);
        assert!(m.contains("车牌137"), "应点名占位符车牌137，got: {m}");
        assert!(m.contains("company_name"), "应点名缺 company_name，got: {m}");

        // 事故单 2：用了 company 而非 company_name，且缺 waste_type。
        let p = problems(
            "manage_whitelist",
            &json!({"action":"add","company":"示例公司","plate":"车牌137"}),
        );
        let m = joined(&p);
        assert!(m.contains("车牌137"), "应点名占位符车牌137，got: {m}");
        assert!(
            m.contains("缺少 company_name（收到 company，字段名应为 company_name）"),
            "应点名 company 易混字段，got: {m}"
        );
        assert!(m.contains("waste_type"), "应点名缺 waste_type，got: {m}");

        // 事故单 3：company_name 已给全，缺 waste_type。
        let p = problems(
            "manage_whitelist",
            &json!({
                "action":"add",
                "company_name":"示例环境科技有限公司",
                "plate":"车牌137"
            }),
        );
        let m = joined(&p);
        assert!(m.contains("车牌137"), "应点名占位符车牌137，got: {m}");
        assert!(m.contains("waste_type"), "应点名缺 waste_type，got: {m}");

        // 事故单 4：用了 license_plate 而非 plate，且缺 waste_type。
        let p = problems(
            "manage_whitelist",
            &json!({
                "action":"add",
                "company_name":"示例环境科技有限公司",
                "license_plate":"车牌137"
            }),
        );
        let m = joined(&p);
        assert!(m.contains("车牌137"), "应点名占位符车牌137，got: {m}");
        assert!(
            m.contains("缺少 plate（收到 license_plate，字段名应为 plate）"),
            "应点名 license_plate 易混字段，got: {m}"
        );
        assert!(m.contains("waste_type"), "应点名缺 waste_type，got: {m}");
    }

    #[test]
    fn accepts_correct_whitelist_shape() {
        let args = json!({
            "action": "add",
            "plate": "苏B12345",
            "company_name": "示例环境科技有限公司",
            "waste_type": "示例废料SW00",
            "confirmed": true
        });
        assert_eq!(precheck_tool_args("manage_whitelist", &args), Ok(()));

        // 未知字段不应导致拒绝（现有调用方会传 limit/filters/dry_run/confirmed/effective_date）。
        let query = json!({
            "action": "query",
            "plate": "苏B12345",
            "limit": 10,
            "filters": {"enabled": true},
            "dry_run": true,
            "confirmed": false,
            "effective_date": "2026-12-16"
        });
        assert_eq!(precheck_tool_args("manage_whitelist", &query), Ok(()));
    }

    #[test]
    fn validates_action_and_conditional_required_fields() {
        for (action, extra) in [
            ("query", json!({})),
            (
                "add",
                json!({"company_name":"示例环境科技有限公司","waste_type":"示例废料SW00"}),
            ),
            ("update_company", json!({"company_name":"示例环境科技有限公司"})),
            ("update_waste_type", json!({"waste_type":"示例废料SW00"})),
            ("remove", json!({})),
        ] {
            let mut args = json!({"action": action, "plate": "苏B12345"});
            if let (Some(obj), Some(extra_obj)) = (args.as_object_mut(), extra.as_object()) {
                for (k, v) in extra_obj {
                    obj.insert(k.clone(), v.clone());
                }
            }
            assert_eq!(
                precheck_tool_args("manage_whitelist", &args),
                Ok(()),
                "action={action} 合法参数应通过"
            );
        }

        // 非法 action
        let p = problems(
            "manage_whitelist",
            &json!({"action":"delete","plate":"苏B12345"}),
        );
        assert!(p.iter().any(|x| x.field == "action"), "应点名 action: {p:?}");

        // update_company 缺 company_name（company 易混提示）
        let p = problems(
            "manage_whitelist",
            &json!({"action":"update_company","plate":"苏B12345","company":"示例公司"}),
        );
        let m = joined(&p);
        assert!(
            m.contains("缺少 company_name（收到 company，字段名应为 company_name）"),
            "got: {m}"
        );

        // add 缺 waste_type
        let p = problems(
            "manage_whitelist",
            &json!({"action":"add","plate":"苏B12345","company_name":"示例公司"}),
        );
        assert!(joined(&p).contains("waste_type"), "got: {}", joined(&p));

        // plate 缺失但给了 license_plate -> 点名提示
        let p = problems(
            "manage_whitelist",
            &json!({"action":"query","license_plate":"苏B12345"}),
        );
        assert!(
            joined(&p).contains("缺少 plate（收到 license_plate，字段名应为 plate）"),
            "got: {}",
            joined(&p)
        );
    }

    #[test]
    fn rejects_bracketed_placeholder_inside_long_text_for_any_tool() {
        let p = problems(
            "some_other_tool",
            &json!({"note":"请把「车牌137」加入白名单，谢谢"}),
        );
        assert!(joined(&p).contains("车牌137"), "got: {}", joined(&p));

        // 四类 + 两种括号 + 类别与数字间允许空白。
        for s in [
            "前缀「公司12」后缀",
            "前缀[手机 7]后缀",
            "前缀「证件3」后缀",
            "前缀[车牌137]后缀",
        ] {
            let p = problems("any_tool", &json!({"text": s}));
            assert!(!p.is_empty(), "{s} 应被拒绝");
            assert_eq!(p[0].field, "text");
        }

        // 嵌套数组路径字段名。
        let p = problems(
            "any_tool",
            &json!({"plates":["苏B12345","苏B12346","[车牌137]"]}),
        );
        assert_eq!(p[0].field, "plates[2]");
        assert!(joined(&p).contains("车牌137"));
    }

    #[test]
    fn rejects_exact_bare_plate_placeholder_only() {
        assert!(precheck_tool_args("any_tool", &json!({"note":"车牌137"})).is_err());
        assert!(precheck_tool_args("any_tool", &json!({"note":"  车牌137  "})).is_err());
        assert!(precheck_tool_args("any_tool", &json!({"note":"车牌 137"})).is_err());

        // 正常文本不得判成占位符。
        assert_eq!(
            precheck_tool_args("any_tool", &json!({"note":"公司12点来"})),
            Ok(())
        );
        assert_eq!(
            precheck_tool_args("any_tool", &json!({"note":"手机13800138000"})),
            Ok(())
        );
        // 裸占位符嵌在句子里但无括号，不属预检命中条件。
        assert_eq!(
            precheck_tool_args("any_tool", &json!({"note":"车牌：车牌137"})),
            Ok(())
        );
    }

    #[test]
    fn checks_object_keys_for_placeholders() {
        let p = problems("any_tool", &json!({"车牌137": "x"}));
        assert!(!p.is_empty(), "键名里的占位符也应被拒绝");
        assert!(joined(&p).contains("车牌137"));
    }

    #[test]
    fn plate_format_accepts_and_rejects() {
        // 31 省份（含 晋/琼/蒙）、5-6 位、忽略大小写。
        for good in [
            "晋A12345",
            "琼B12345",
            "蒙C123456",
            "苏B12345",
            "苏B123456",
            "苏B·12345",
            "苏b12345",
        ] {
            let args = json!({"action":"query","plate":good});
            assert_eq!(
                precheck_tool_args("manage_whitelist", &args),
                Ok(()),
                "{good} 应通过车牌格式校验"
            );
        }
        for bad in ["车牌137", "AB12345", "苏B1234", "苏B1234567", "苏B12"] {
            let args = json!({"action":"query","plate":bad});
            assert!(
                precheck_tool_args("manage_whitelist", &args).is_err(),
                "{bad} 应被车牌格式校验拒绝"
            );
        }
        // 格式错误 message 文案。
        let p = problems("manage_whitelist", &json!({"action":"query","plate":"苏B1234"}));
        let m = joined(&p);
        assert!(
            m.contains("车牌格式不正确：苏B1234。应为 省份简称加字母加 5 到 6 位字母数字，如 苏B12345"),
            "got: {m}"
        );
    }

    #[test]
    fn whitelist_tool_matching_is_case_and_whitespace_insensitive() {
        for tool in ["Manage_Whitelist", "manage_whitelist ", "  MANAGE_WHITELIST  "] {
            let p = problems(tool, &json!({"action":"add","plate":"苏B12345"}));
            let m = joined(&p);
            assert!(
                m.contains("company_name"),
                "tool={tool} 应套用白名单契约（缺 company_name），got: {m}"
            );
            assert!(
                m.contains("waste_type"),
                "tool={tool} 应套用白名单契约（缺 waste_type），got: {m}"
            );
        }
    }

    #[test]
    fn normalizes_array_fields_like_downstream() {
        // _norm_str: list/tuple 每个元素 str(x).strip() 后拼接非空项（只用于校验）。
        let args = json!({
            "action": "add",
            "plate": [" 苏B ", "12345 "],
            "company_name": ["示例环境", "科技有限公司"],
            "waste_type": ["示例废料", "SW00"],
            "confirmed": true
        });
        assert_eq!(precheck_tool_args("manage_whitelist", &args), Ok(()));

        // 数组里含占位符仍然必须被拒，字段路径落到元素。
        let p = problems(
            "manage_whitelist",
            &json!({
                "action":"add",
                "plate":["车牌137"],
                "company_name":"示例环境科技有限公司",
                "waste_type":"示例废料SW00"
            }),
        );
        let m = joined(&p);
        assert!(m.contains("车牌137"), "数组内占位符应被拒，got: {m}");
        assert!(
            p.iter().any(|x| x.field == "plate[0]"),
            "field 应为 plate[0]: {p:?}"
        );

        // 空数组 / 空白元素归一化为空 -> 视为缺少必填。
        let p = problems(
            "manage_whitelist",
            &json!({
                "action":"add",
                "plate":"苏B12345",
                "company_name":["", "  "],
                "waste_type":"示例废料SW00"
            }),
        );
        assert!(
            joined(&p).contains("company_name"),
            "got: {}",
            joined(&p)
        );
    }

    #[test]
    fn waste_alias_matches_downstream() {
        // add: 下游 _add_plate 读取 kwargs.get("waste_type", kwargs.get("waste", ""))
        let args = json!({
            "action":"add",
            "plate":"苏B12345",
            "company_name":"示例环境科技有限公司",
            "waste":"示例废料SW00"
        });
        assert_eq!(precheck_tool_args("manage_whitelist", &args), Ok(()));

        // add + waste 数组同样归一化
        let args_arr = json!({
            "action":"add",
            "plate":["苏B","12345"],
            "company_name":["示例环境","科技有限公司"],
            "waste":["示例废料","SW00"]
        });
        assert_eq!(precheck_tool_args("manage_whitelist", &args_arr), Ok(()));

        // update_waste_type: 下游不读 waste，缺 waste_type 给易混提示
        let p = problems(
            "manage_whitelist",
            &json!({"action":"update_waste_type","plate":"苏B12345","waste":"示例废料SW00"}),
        );
        assert!(
            joined(&p).contains("缺少 waste_type（收到 waste，字段名应为 waste_type）"),
            "got: {}",
            joined(&p)
        );
    }

    #[test]
    fn placeholder_message_suffix_only_for_whitelist_tool() {
        let p = problems("some_other_tool", &json!({"note":"「车牌137」"}));
        let m = joined(&p);
        assert!(
            m.contains("参数含未还原的脱敏占位符（车牌137）：真实值在脱敏还原时丢失，请重试"),
            "got: {m}"
        );
        assert!(
            !m.contains("白名单管理页手工录入"),
            "非白名单工具不应带白名单页提示: {m}"
        );

        let p = problems("manage_whitelist", &json!({"action":"query","plate":"车牌137"}));
        let m = joined(&p);
        assert!(
            m.contains("；反复出现请改用白名单管理页手工录入"),
            "白名单工具应带白名单页提示: {m}"
        );
    }

    #[test]
    fn rejects_placeholders_reassembled_by_normalization() {
        // 相邻两个字符串元素拼回「公司12」。
        let p = problems(
            "manage_whitelist",
            &json!({
                "action":"add",
                "plate":"苏B12345",
                "company_name":["「公司","12」"],
                "waste_type":"示例废料SW00"
            }),
        );
        let hit = p
            .iter()
            .find(|x| x.field == "company_name")
            .unwrap_or_else(|| panic!("应按字段 company_name 报占位符: {p:?}"));
        assert!(
            hit.message.contains("公司12") && hit.message.contains("白名单管理页手工录入"),
            "应报归一化后占位符且用白名单提示语: {}",
            hit.message
        );

        // 拆成三段拼回「手机7」。
        let p = problems(
            "manage_whitelist",
            &json!({
                "action":"add",
                "plate":"苏B12345",
                "company_name":"示例环境科技有限公司",
                "waste_type":["「","手机","7」"]
            }),
        );
        let hit = p
            .iter()
            .find(|x| x.field == "waste_type")
            .unwrap_or_else(|| panic!("应按字段 waste_type 报占位符: {p:?}"));
        assert!(
            hit.message.contains("手机7") && hit.message.contains("白名单管理页手工录入"),
            "got: {}",
            hit.message
        );

        // 归一化后恰好是整串裸占位符（字符串 + 数字元素）。
        let p = problems(
            "manage_whitelist",
            &json!({
                "action":"add",
                "plate":"苏B12345",
                "company_name":["车牌", 137],
                "waste_type":"示例废料SW00"
            }),
        );
        let hit = p
            .iter()
            .find(|x| x.field == "company_name")
            .unwrap_or_else(|| panic!("应按字段 company_name 报占位符: {p:?}"));
        assert!(hit.message.contains("车牌137"), "got: {}", hit.message);

        // add 分支实际采用的 waste 别名。
        let p = problems(
            "manage_whitelist",
            &json!({
                "action":"add",
                "plate":"苏B12345",
                "company_name":"示例环境科技有限公司",
                "waste":["「车","牌","137」"]
            }),
        );
        let hit = p
            .iter()
            .find(|x| x.field == "waste")
            .unwrap_or_else(|| panic!("应按字段 waste 报占位符: {p:?}"));
        assert!(hit.message.contains("车牌137"), "got: {}", hit.message);
    }

    #[test]
    fn normalizes_action_array_like_downstream() {
        let cases = [
            (
                json!(["add"]),
                json!({"company_name":"示例环境科技有限公司","waste_type":"示例废料SW00"}),
            ),
            (
                json!([" add "]),
                json!({"company_name":"示例环境科技有限公司","waste_type":"示例废料SW00"}),
            ),
            (
                json!(["a","dd"]),
                json!({"company_name":"示例环境科技有限公司","waste_type":"示例废料SW00"}),
            ),
            (json!(["query"]), json!({})),
            (
                json!(["update_company"]),
                json!({"company_name":"示例环境科技有限公司"}),
            ),
            (
                json!(["update_waste_type"]),
                json!({"waste_type":"示例废料SW00"}),
            ),
            (json!(["remove"]), json!({})),
        ];
        for (action, extra) in cases {
            let mut args = json!({"action": action, "plate":"苏B12345"});
            if let (Some(dst), Some(src)) = (args.as_object_mut(), extra.as_object()) {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            }
            assert_eq!(
                precheck_tool_args("manage_whitelist", &args),
                Ok(()),
                "array action={:?} 应通过",
                action
            );
        }

        // 空值提示语保持不变。
        let p = problems("manage_whitelist", &json!({"plate":"苏B12345"}));
        assert!(
            p.iter()
                .any(|x| x.field == "action" && x.message == "缺少必填字段 action"),
            "{p:?}"
        );
        let p = problems("manage_whitelist", &json!({"action":"  ","plate":"苏B12345"}));
        assert!(
            p.iter()
                .any(|x| x.field == "action" && x.message == "action 不能为空"),
            "{p:?}"
        );
        let p = problems("manage_whitelist", &json!({"action":[],"plate":"苏B12345"}));
        assert!(
            p.iter()
                .any(|x| x.field == "action" && x.message == "action 必须为字符串"),
            "{p:?}"
        );
        let p = problems("manage_whitelist", &json!({"action":["zzz"],"plate":"苏B12345"}));
        assert!(joined(&p).contains("action 非法：zzz"), "got: {}", joined(&p));
    }

    #[test]
    fn plate_error_echo_is_truncated_to_40_chars() {
        let long_invalid = "A".repeat(60);
        let p = problems(
            "manage_whitelist",
            &json!({"action":"query","plate": long_invalid}),
        );
        let m = joined(&p);
        let shown = m
            .split("车牌格式不正确：")
            .nth(1)
            .and_then(|s| s.split('。').next())
            .expect("车牌格式错误消息");
        assert_eq!(
            shown.chars().count(),
            40,
            "回显应截到 40 字符: {shown}"
        );
        assert_eq!(shown, "A".repeat(40));
    }

    #[test]
    fn normalized_array_placeholders_are_key_agnostic() {
        // effective_date
        let p = problems(
            "manage_whitelist",
            &json!({
                "action":"update_waste_type",
                "plate":"苏B12345",
                "waste_type":"示例废料SW00",
                "confirmed":true,
                "effective_date":["「公司","12」"]
            }),
        );
        let hit = p
            .iter()
            .find(|x| x.field == "effective_date")
            .unwrap_or_else(|| panic!("应按 effective_date 报占位符: {p:?}"));
        assert!(
            hit.message.contains("公司12") && hit.message.contains("白名单管理页手工录入"),
            "got: {}",
            hit.message
        );

        // remark
        let p = problems(
            "manage_whitelist",
            &json!({
                "action":"add",
                "plate":"苏B12345",
                "company_name":"示例环境科技有限公司",
                "waste_type":"示例废料SW00",
                "remark":["「车牌","137」"]
            }),
        );
        let hit = p
            .iter()
            .find(|x| x.field == "remark")
            .unwrap_or_else(|| panic!("应按 remark 报占位符: {p:?}"));
        assert!(hit.message.contains("车牌137"), "got: {}", hit.message);

        // short_name
        let p = problems(
            "manage_whitelist",
            &json!({
                "action":"update_company",
                "plate":"苏B12345",
                "company_name":"示例环境科技有限公司",
                "short_name":["「","公司","12」"]
            }),
        );
        let hit = p
            .iter()
            .find(|x| x.field == "short_name")
            .unwrap_or_else(|| panic!("应按 short_name 报占位符: {p:?}"));
        assert!(hit.message.contains("公司12"), "got: {}", hit.message);

        // 任意预检不认识的键
        let p = problems(
            "manage_whitelist",
            &json!({
                "action":"remove",
                "plate":"苏B12345",
                "any_unknown_field":["车牌", 137]
            }),
        );
        let hit = p
            .iter()
            .find(|x| x.field == "any_unknown_field")
            .unwrap_or_else(|| panic!("应按 any_unknown_field 报占位符: {p:?}"));
        assert!(hit.message.contains("车牌137"), "got: {}", hit.message);

        // 合法日期数组不受影响
        let args = json!({
            "action":"update_waste_type",
            "plate":"苏B12345",
            "waste_type":"示例废料SW00",
            "confirmed":true,
            "effective_date":["2026-12-","16"]
        });
        assert_eq!(precheck_tool_args("manage_whitelist", &args), Ok(()));
    }

    #[test]
    fn nested_array_and_object_values_do_not_assemble_clean_placeholder() {
        // 外层混合嵌套数组：结构字符隔断，拼不出干净占位符
        let nested = json!({
            "action":"add",
            "plate":"苏B12345",
            "company_name":["「公司",["12」"]],
            "waste_type":"示例废料SW00"
        });
        assert_eq!(precheck_tool_args("manage_whitelist", &nested), Ok(()));
        // 对象值：键值分隔结构字符隔断
        let object = json!({
            "action":"add",
            "plate":"苏B12345",
            "company_name":{"a":"「公司","b":"12」"},
            "waste_type":"示例废料SW00"
        });
        assert_eq!(precheck_tool_args("manage_whitelist", &object), Ok(()));
    }

    #[test]
    fn add_empty_waste_alias_reports_cannot_be_empty() {
        let p = problems(
            "manage_whitelist",
            &json!({
                "action":"add",
                "plate":"苏B12345",
                "company_name":"示例环境科技有限公司",
                "waste":"  "
            }),
        );
        assert!(
            p.iter()
                .any(|x| x.field == "waste_type" && x.message == "waste_type 不能为空"),
            "{p:?}"
        );
        assert!(
            !joined(&p).contains("收到 waste"),
            "不应再提示收到 waste: {}",
            joined(&p)
        );
    }
}
