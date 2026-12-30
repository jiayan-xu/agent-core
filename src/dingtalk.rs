//! 钉钉群自定义机器人共享发送模块（加签 + markdown 投递）。
//!
//! 从 `handlers/approval.rs` 抽出，审批推送与计划提醒共用同一套加签/请求语义；
//! 审批的行为（凭据回退、域名白名单、错误文案）保持不变。

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::Mac;
use serde_json::{json, Value};

/// 固定路径常量（部署机固定；文件 ACL 仅 user/SYSTEM/Admins，条例 10）。
const DINGTALK_KEY_FILE: &str = r"C:\Users\user\.svc-secrets\agent-core.env";

/// 进程环境优先，缺失时回退固定密钥文件（审批既有口径）。
pub(crate) fn dingtalk_env(key: &str) -> String {
    if let Ok(v) = std::env::var(key) {
        let v = v.trim().to_string();
        if !v.is_empty() {
            return v;
        }
    }
    if let Ok(content) = std::fs::read_to_string(DINGTALK_KEY_FILE) {
        let prefix = format!("{key}=");
        for line in content.lines() {
            if let Some(v) = line.strip_prefix(&prefix) {
                let v = v.trim().trim_matches('"').to_string();
                if !v.is_empty() {
                    return v;
                }
            }
        }
    }
    String::new()
}

/// 标准 base64（含 `=` 填充）——钉钉 webhook 加签要求。
pub(crate) fn b64_std(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        out.push(T[(b[0] >> 2) as usize] as char);
        out.push(T[(((b[0] & 0x03) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[(((b[1] & 0x0f) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(b[2] & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// 表单 URL 编码（Python `quote_plus` 语义）：`+`→`%2B`、`/`→`%2F`、`=`→`%3D`。
fn form_urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// 钉钉加签：sign = urlencode(base64_std(hmac_sha256(key=secret, msg="{ts}\n{secret}")))
pub(crate) fn signed_webhook_url(url: &str, secret: &str, ts: u128) -> String {
    let mut mac = <hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(secret.as_bytes())
        .expect("hmac key");
    mac.update(format!("{ts}\n{secret}").as_bytes());
    let sign = form_urlencode(&b64_std(&mac.finalize().into_bytes()));
    format!("{url}&timestamp={ts}&sign={sign}")
}

/// 构造 markdown 请求体；无 @ 手机号时不带 at 字段（审批兼容性）。
pub(crate) fn build_markdown_body(title: &str, text: &str, at_mobiles: &[String]) -> Value {
    let clean: Vec<String> = at_mobiles
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let mut body = json!({
        "msgtype": "markdown",
        "markdown": { "title": title, "text": text },
    });
    if !clean.is_empty() {
        body["atMobiles"] = json!(clean);
        body["at"] = json!({ "atMobiles": clean });
    }
    body
}

/// 发送 markdown 消息；10s 超时。错误文案与审批入口原实现一致。
pub(crate) async fn send_markdown(
    url: &str,
    secret: &str,
    title: &str,
    text: &str,
    at_mobiles: &[String],
) -> Result<(), String> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let hook = signed_webhook_url(url, secret, ts);
    let body = build_markdown_body(title, text, at_mobiles);
    let resp = reqwest::Client::new()
        .post(&hook)
        .timeout(Duration::from_secs(10))
        .json(&body)
        .send()
        .await;
    match resp {
        Ok(r) if r.status().is_success() => Ok(()),
        Ok(r) => Err(format!("钉钉返回 {}", r.status())),
        Err(e) => Err(format!("推送失败: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn fake_webhook<F: FnOnce(&str) -> String + Send + 'static>(
        respond: F,
    ) -> (String, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake webhook");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let header_end = loop {
                let n = stream.read(&mut tmp).expect("read request");
                if n == 0 {
                    break buf.len();
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
            let len = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while buf.len() < header_end + len {
                let n = stream.read(&mut tmp).expect("read body");
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let body = String::from_utf8_lossy(&buf[header_end..header_end + len]).to_string();
            let reply = respond(&body);
            stream
                .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{reply}").as_bytes())
                .expect("write response");
            stream.flush().expect("flush");
            head
        });
        (format!("http://127.0.0.1:{port}/webhook?access_token=fake"), handle)
    }

    #[test]
    fn b64_std_and_sign_match_official_vector() {
        assert_eq!(b64_std(b"\xfb\xff"), "+/8=");
        assert_eq!(form_urlencode("+/8="), "%2B%2F8%3D");
        assert_eq!(b64_std(b""), "");
        // 2026-12-30 实网验证通过的加签向量（覆盖 `+` 与 `=` 的编码）。
        let url = "https://oapi.dingtalk.com/robot/send?access_token=tok";
        let signed = signed_webhook_url(url, "sec", 1700000000000);
        assert!(signed.ends_with(
            "&timestamp=1700000000000&sign=2Bn%2B1b9JMbAnwLtaHqn8F5V8vOWoUG9M7qcsi2p%2Bu90%3D"
        ), "got {signed}");
    }

    #[test]
    fn approval_uses_shared_signing_and_sending() {
        // 拼接锚点，避免测试自身字面量自匹配
        let src = include_str!("handlers/approval.rs");
        let send = concat!("send_markdown", "(&url, &secret");
        let env = concat!("dingtalk_env", "(\"DINGTALK_WEBHOOK_URL\")");
        let domain = concat!("https://", "oapi.dingtalk.com/");
        assert!(src.contains(send), "审批推送须复用共享发送函数");
        assert!(src.contains(env), "审批凭据须复用共享读取函数");
        assert!(src.contains(domain), "审批出站域名白名单不得丢失");
        assert!(!src.contains("b64_std"), "审批不得保留独立加签实现");
    }

    #[test]
    fn markdown_body_omits_empty_at_mobiles() {
        let body = build_markdown_body("T", "text", &[]);
        assert_eq!(body["msgtype"], "markdown");
        assert_eq!(body["markdown"]["title"], "T");
        assert!(body.get("atMobiles").is_none());
        assert!(body.get("at").is_none());
        let body = build_markdown_body("T", "text", &["13800000000".into(), "".into()]);
        assert_eq!(body["atMobiles"], json!(["13800000000"]));
        assert_eq!(body["at"]["atMobiles"], json!(["13800000000"]));
    }

    #[tokio::test]
    async fn send_markdown_hits_local_fake_webhook_with_sign_and_at_mobiles() {
        let (url, handle) = fake_webhook(|body| {
            let v: Value = serde_json::from_str(body).expect("json body");
            assert_eq!(v["markdown"]["title"], "【计划提醒】徐佳琰：测试");
            assert_eq!(v["atMobiles"], json!(["13800000000"]));
            "{}".into()
        });
        let rt = tokio::runtime::Handle::current();
        let send = rt.spawn(async move {
            send_markdown(
                &url,
                "test-secret",
                "【计划提醒】徐佳琰：测试",
                "窗口 2027-01-01..2027-01-05",
                &["13800000000".into()],
            )
            .await
        });
        let res = send.await.unwrap();
        let head = handle.join().expect("fake webhook thread");
        let sign = head
            .lines()
            .next()
            .unwrap_or("")
            .split_once("sign=")
            .map(|(_, s)| s.split_whitespace().next().unwrap_or(""))
            .unwrap_or("");
        assert!(head.contains("timestamp=") && !sign.is_empty());
        assert!(sign.ends_with("%3D"), "sign 须为表单编码的标准 base64: {sign}");
        assert!(!sign.contains('+') && !sign.contains('/') && !sign.contains('='));
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn send_markdown_reports_http_status_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            stream
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let err = send_markdown(
            &format!("http://127.0.0.1:{port}/hook?access_token=fake"),
            "sec",
            "T",
            "text",
            &[],
        )
        .await
        .expect_err("500 must fail");
        assert!(err.contains("钉钉返回 500"), "got {err}");
        server.join().unwrap();
    }
}
