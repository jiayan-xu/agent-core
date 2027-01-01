//! CAS 审批裁决回归（bin 侧测试模块，与 `src/approval.rs` 的实现一一对应）。
//!
//! 覆盖：已决则拒、幂等重复无副作用、并发恰好一个生效、NotFound / HashMismatch。

use std::sync::Arc;

use agent_core::approval::{
    is_approved_sync, is_pending_sync, is_rejected_sync, ApprovalManager, ApprovalResponse,
    RecordError, RecordOutcome,
};
use agent_core::approval_store::ApprovalStore;

fn cas_resp(
    aid: &str,
    hash: &str,
    approved: bool,
    approver_id: &str,
    reason: Option<&str>,
) -> ApprovalResponse {
    ApprovalResponse {
        r#type: "approval_response".to_string(),
        approval_id: aid.to_string(),
        approved,
        reason: reason.map(str::to_string),
        approver_id: approver_id.to_string(),
        operation_hash: hash.to_string(),
    }
}

/// 复现用例（红→绿）：同一 approval_id 先后记录两个不同决定，
/// 后者不得覆盖先者；最终生效的是第一个决定。
/// 用 `let _ =` 兼容改动前返回 `()` 的签名，便于先单独跑出红。
#[tokio::test]
async fn test_record_response_second_decision_does_not_override_first() {
    let am = ApprovalManager::new();
    let aid = am
        .create_request(
            "delete_record",
            &serde_json::json!({"id": 42}),
            "del",
            "approver-01",
            "agent-001",
        )
        .await;
    let hash = am.get_pending(&aid).await.unwrap().operation_hash;

    let _ = am
        .record_response(cas_resp(&aid, &hash, true, "approver-01", None))
        .await;
    let _ = am
        .record_response(cas_resp(&aid, &hash, false, "approver-02", Some("改主意")))
        .await;

    assert_eq!(
        am.is_approved(&aid).await,
        Some(true),
        "首个决定应生效，后者不得覆盖"
    );
    let decided = am.check_response(&aid).await.expect("首个决定应已记录");
    assert_eq!(decided.approver_id, "approver-01");
    assert!(decided.approved);
}

/// 不同审批人：第二个返回 AlreadyDecided 并携带已生效决定与裁决者身份
#[tokio::test]
async fn test_record_response_different_approver_already_decided() {
    let am = ApprovalManager::new();
    let aid = am
        .create_request("tool", &serde_json::json!({}), "t", "approver-01", "agent-001")
        .await;
    let hash = am.get_pending(&aid).await.unwrap().operation_hash;
    assert_eq!(
        am.record_response(cas_resp(&aid, &hash, true, "approver-01", None))
            .await,
        Ok(RecordOutcome::Recorded)
    );
    assert_eq!(
        am.record_response(cas_resp(&aid, &hash, false, "approver-02", None))
            .await,
        Err(RecordError::AlreadyDecided {
            response: cas_resp(&aid, &hash, true, "approver-01", None)
        })
    );
    assert_eq!(am.is_approved(&aid).await, Some(true));
}

/// 同一审批人不同决定：返回 AlreadyDecided，首个决定保持生效
#[tokio::test]
async fn test_record_response_same_approver_different_decision_rejected() {
    let am = ApprovalManager::new();
    let aid = am
        .create_request("tool", &serde_json::json!({}), "t", "approver-01", "agent-001")
        .await;
    let hash = am.get_pending(&aid).await.unwrap().operation_hash;
    assert_eq!(
        am.record_response(cas_resp(&aid, &hash, false, "approver-01", Some("先拒绝")))
            .await,
        Ok(RecordOutcome::Recorded)
    );
    assert_eq!(
        am.record_response(cas_resp(&aid, &hash, true, "approver-01", Some("又批准")))
            .await,
        Err(RecordError::AlreadyDecided {
            response: cas_resp(&aid, &hash, false, "approver-01", Some("先拒绝"))
        })
    );
    assert_eq!(am.is_approved(&aid).await, Some(false));
}

/// 同一审批人重复同一决定：Duplicate，审批态记忆与 SQLite 均不重复写
#[tokio::test]
async fn test_record_response_same_decision_duplicate_no_side_effects() {
    let dir = std::env::temp_dir().join(format!("appr_cas_dup_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("checkpoints.db").to_string_lossy().to_string();
    let store = ApprovalStore::open(&db_path).unwrap();
    let am = ApprovalManager::new_with_sqlite(Some(store), None);
    let aid = am
        .create_request("tool", &serde_json::json!({}), "t", "approver-01", "agent-001")
        .await;
    let hash = am.get_pending(&aid).await.unwrap().operation_hash;
    assert_eq!(
        am.record_response(cas_resp(&aid, &hash, true, "approver-01", Some("同意")))
            .await,
        Ok(RecordOutcome::Recorded)
    );

    // 用哨兵钉住 SQLite decided_at，若 Duplicate 触发了 upsert 就会被改写
    {
        let guard = am.sqlite_store().unwrap().lock().unwrap();
        let mut rec = guard.get(&aid).expect("record after Recorded");
        rec.decided_at = Some(-1.0);
        guard.upsert(&rec).unwrap();
    }

    let outcome = am
        .record_response(cas_resp(&aid, &hash, true, "approver-01", Some("再点一次")))
        .await;
    assert_eq!(outcome, Ok(RecordOutcome::Duplicate));
    // 审批态记忆只由首个决定写入：approved 仍在、pending 已移除、rejected 未置位
    assert!(is_approved_sync(&am, "tool", &serde_json::json!({}), "agent-001"));
    assert!(!is_rejected_sync(&am, "tool", "agent-001"));
    assert!(!is_pending_sync(&am, "tool", "agent-001"));
    let rec_after = am
        .sqlite_store()
        .unwrap()
        .lock()
        .unwrap()
        .get(&aid)
        .expect("record after Duplicate");
    assert_eq!(
        rec_after.decided_at,
        Some(-1.0),
        "Duplicate 不得重写 SQLite"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// 并发：多任务同时记录不同决定，恰好一个 Recorded，其余 AlreadyDecided
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_record_response_concurrent_decisions_exactly_one_recorded() {
    let am = Arc::new(ApprovalManager::new());
    let aid = am
        .create_request("tool", &serde_json::json!({}), "t", "approver-01", "agent-001")
        .await;
    let hash = am.get_pending(&aid).await.unwrap().operation_hash;
    let mut handles = Vec::new();
    for i in 0..8 {
        let am = Arc::clone(&am);
        let aid = aid.clone();
        let hash = hash.clone();
        handles.push(tokio::spawn(async move {
            // 让各任务先在同一执行点让出调度，再一起抢 responses 锁，尽量撞上临界区
            tokio::task::yield_now().await;
            am.record_response(cas_resp(
                &aid,
                &hash,
                i % 2 == 0,
                &format!("approver-{i}"),
                None,
            ))
            .await
        }));
    }
    let mut recorded = 0usize;
    let mut seen_decided = None;
    for h in handles {
        match h.await.unwrap() {
            Ok(RecordOutcome::Recorded) => recorded += 1,
            Ok(RecordOutcome::Duplicate) => panic!("不同审批人不应返回 Duplicate"),
            Err(RecordError::AlreadyDecided { response }) => seen_decided = Some(response),
            Err(e) => panic!("unexpected error: {e:?}"),
        }
    }
    assert_eq!(recorded, 1, "并发下恰好一个决定生效");
    let winner = am.check_response(&aid).await.expect("有效决定");
    let decided = seen_decided.expect("其余任务应全部 AlreadyDecided");
    assert_eq!(decided.approver_id, winner.approver_id);
    assert_eq!(decided.approved, winner.approved);
    assert_eq!(am.is_approved(&aid).await, Some(winner.approved));
}

/// 不存在的 approval_id：NotFound
#[tokio::test]
async fn test_record_response_unknown_id_not_found() {
    let am = ApprovalManager::new();
    assert_eq!(
        am.record_response(cas_resp("apr_missing", "any", true, "admin", None))
            .await,
        Err(RecordError::NotFound)
    );
}
