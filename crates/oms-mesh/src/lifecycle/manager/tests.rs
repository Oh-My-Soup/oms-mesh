use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use async_trait::async_trait;
use oms_contracts::{BranchId, SessionId};
use oms_sdk::{Clock, FixedClock};
use serde_json::json;
use tempfile::TempDir;

use super::*;
use crate::lifecycle::RevivedSessionContext;

struct CountingReviver {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl ColdReviver for CountingReviver {
    async fn revive(
        &self,
        manifest: &SubagentManifest,
    ) -> Result<RevivedSessionContext, LifecycleError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        Ok(RevivedSessionContext {
            model: manifest.model.clone(),
            restored_transcript_entries: manifest.transcript_tail.len(),
            note: "revived".to_owned(),
        })
    }
}

fn register_request(name: &str) -> RegisterSubagentRequest {
    RegisterSubagentRequest {
        agent_id: name.parse().unwrap(),
        parent_id: Some(MemberId::main()),
        root_session_id: SessionId::new(1),
        branch_id: BranchId::new(1),
        profile: None,
        model: Some("smol".parse().unwrap()),
        read_only: true,
        task_summary: format!("task for {name}").parse().unwrap(),
        output_schema: None,
        transcript_ref: None,
    }
}

fn set_entry_revision(manager: &SubagentLifecycleManager, id: &MemberId, revision: u64) {
    let key = normalized_key(id);
    let mut guard = lock(&manager.state);
    guard.entries.get_mut(&key).unwrap().revision = revision;
}

fn entry_revision(manager: &SubagentLifecycleManager, id: &MemberId) -> u64 {
    let key = normalized_key(id);
    lock(&manager.state).entries.get(&key).unwrap().revision
}

#[tokio::test]
async fn managed_entry_revision_overflow_fails_closed_across_all_mutations() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(10_000));
    let manager = SubagentLifecycleManager::new(
        LifecycleConfig {
            idle_ttl_ms: 1_000,
            max_live_idle: 1,
            manifest_dir: Some(dir.path().join("manifests")),
            ..LifecycleConfig::default()
        },
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .unwrap();
    let store = manager.manifest_store().unwrap();

    let agent: MemberId = "rev-limit".parse().unwrap();
    manager
        .register_running(register_request("rev-limit"))
        .unwrap();
    set_entry_revision(&manager, &agent, u64::MAX);

    clock.advance_ms(50);

    // Active-state mutators fail closed at u64::MAX without wrapping or diverging memory/disk.
    assert!(matches!(
        manager.record_activity(&agent),
        Err(LifecycleError::RevisionOverflow(ref err_id)) if err_id == &agent
    ));
    assert_eq!(entry_revision(&manager, &agent), u64::MAX);
    assert_eq!(manager.get(&agent).unwrap().updated_at_ms, 10_000);

    assert!(matches!(
        manager.append_transcript(&agent, "user", "hello"),
        Err(LifecycleError::RevisionOverflow(ref err_id)) if err_id == &agent
    ));
    assert_eq!(manager.get(&agent).unwrap().transcript_tail.len(), 0);
    assert_eq!(
        store.load(&agent).unwrap().unwrap().transcript_tail.len(),
        0
    );

    let progress = StepProgress {
        prompts: vec!["step one".to_owned()],
        completed_steps: 0,
    };
    assert!(matches!(
        manager.update_progress(&agent, Some(progress), None),
        Err(LifecycleError::RevisionOverflow(ref err_id)) if err_id == &agent
    ));
    assert!(manager.get(&agent).unwrap().step_progress.is_none());
    assert!(store.load(&agent).unwrap().unwrap().step_progress.is_none());

    assert!(matches!(
        manager.mark_idle(&agent),
        Err(LifecycleError::RevisionOverflow(ref err_id)) if err_id == &agent
    ));
    assert_eq!(
        manager.get(&agent).unwrap().state,
        SubagentLifecycleState::Running
    );
    assert_eq!(
        store.load(&agent).unwrap().unwrap().state,
        SubagentLifecycleState::Running
    );

    assert!(matches!(
        manager.park_idle(&agent),
        Err(LifecycleError::RevisionOverflow(ref err_id)) if err_id == &agent
    ));
    assert_eq!(
        manager.get(&agent).unwrap().state,
        SubagentLifecycleState::Running
    );

    assert!(matches!(
        manager.complete(&agent, Some(json!({ "ok": true }))),
        Err(LifecycleError::RevisionOverflow(ref err_id)) if err_id == &agent
    ));
    assert_eq!(
        manager.get(&agent).unwrap().state,
        SubagentLifecycleState::Running
    );
    assert!(store.load(&agent).unwrap().unwrap().final_output.is_none());

    assert!(matches!(
        manager.kill(&agent, &"stop".parse().unwrap()),
        Err(LifecycleError::RevisionOverflow(ref err_id)) if err_id == &agent
    ));
    assert_eq!(
        manager.get(&agent).unwrap().state,
        SubagentLifecycleState::Running
    );
    assert!(!store.load(&agent).unwrap().unwrap().tombstoned);

    // Transition cleanly to Idle, then saturate revision to test mark_running, sweep_idle_ttl,
    // and live-idle victim eviction in mark_idle.
    set_entry_revision(&manager, &agent, 1);
    manager.mark_idle(&agent).unwrap();
    set_entry_revision(&manager, &agent, u64::MAX);

    assert!(matches!(
        manager.mark_running(&agent),
        Err(LifecycleError::RevisionOverflow(ref err_id)) if err_id == &agent
    ));
    assert_eq!(
        manager.get(&agent).unwrap().state,
        SubagentLifecycleState::Idle
    );
    assert_eq!(entry_revision(&manager, &agent), u64::MAX);

    clock.advance_ms(2_000);
    assert!(matches!(
        manager.sweep_idle_ttl(),
        Err(LifecycleError::RevisionOverflow(ref err_id)) if err_id == &agent
    ));
    assert_eq!(
        manager.get(&agent).unwrap().state,
        SubagentLifecycleState::Idle
    );
    assert_eq!(
        store.load(&agent).unwrap().unwrap().state,
        SubagentLifecycleState::Idle
    );

    // Second agent entering Idle tries to evict `agent` (max_live_idle == 1) and must fail closed
    // on victim revision overflow without corrupting victim state.
    let newcomer: MemberId = "newcomer".parse().unwrap();
    manager
        .register_running(register_request("newcomer"))
        .unwrap();
    assert!(matches!(
        manager.mark_idle(&newcomer),
        Err(LifecycleError::RevisionOverflow(ref err_id)) if err_id == &agent
    ));
    assert_eq!(
        manager.get(&agent).unwrap().state,
        SubagentLifecycleState::Idle
    );
    assert_eq!(entry_revision(&manager, &agent), u64::MAX);

    // Warm in-memory revival fails closed before invoking reviver when revision is at u64::MAX.
    set_entry_revision(&manager, &agent, 1);
    manager.park_idle(&agent).unwrap();
    set_entry_revision(&manager, &agent, u64::MAX);
    let reviver_calls = Arc::new(AtomicUsize::new(0));
    let reviver = CountingReviver {
        calls: Arc::clone(&reviver_calls),
    };
    assert!(matches!(
        manager.revive(&agent, &reviver).await,
        Err(LifecycleError::RevisionOverflow(ref err_id)) if err_id == &agent
    ));
    assert_eq!(reviver_calls.load(Ordering::Acquire), 0);
    assert_eq!(
        manager.get(&agent).unwrap().state,
        SubagentLifecycleState::ParkedIdle
    );
    assert_eq!(entry_revision(&manager, &agent), u64::MAX);
}
