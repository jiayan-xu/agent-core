//! 网关工具参数预检：未还原脱敏占位符 + 白名单工具参数契约。
//!
//! 背景（2026-12-16 事故）：LLM 回传的 manage_whitelist 参数里车牌仍是裸占位符
//! 「车牌137」（书名号被抹掉），网关未拦截直接进入审批流，产生多张字段残缺 /
//! 占位符审批单。本模块在工具分级与 `check_tool` 之前做确定性预检，一次报全所有
//! 问题，便于调用方一轮改对。

use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ArgProblem {
    pub field: String,
    pub message: String,
}

/// 一次报全所有问题，便于调用方一次改对。
pub fn precheck_tool_args(_tool: &str, _args: &serde_json::Value) -> Result<(), Vec<ArgProblem>> {
    Ok(())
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
        let p = problems("some_other_tool", &json!({"note":"请把「车牌137」加入白名单，谢谢"}));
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
        assert_eq!(precheck_tool_args("any_tool", &json!({"note":"公司12点来"})), Ok(()));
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
            "苏B12345",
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
}
