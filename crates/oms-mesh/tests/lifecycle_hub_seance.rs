//! Integration tests for persistent subagent lifecycle (TTL idle parking, cold revival across
//! restarts, parent model/mode change isolation), `/hub` focus registry, `/seance`, and `/tan`.
#![forbid(unsafe_code)]

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use async_trait::async_trait;
use oms_contracts::{BranchId, RelativeResourcePath, SessionId, TurnId};
use oms_mesh::{
    address::MemberId,
    hub::{
        AgentHubView, HubCommand, HubError, HubEvent, HubFilter, MAX_CLOSED_SEANCES,
        MAX_CLOSED_TANGENTS, MAX_SEANCE_EXCHANGES, MAX_TANGENTS, SeanceCommand, SeanceId,
        SeanceManager, TangentCommand, TangentId, TangentManager, TangentOpenRequest,
        TangentStatus, TranscriptRole,
    },
    lifecycle::{
        ColdReviver, LifecycleConfig, LifecycleError, MAX_PERSISTED_MANIFESTS, ManifestColdReviver,
        ParentSessionChange, PersistedTranscriptRecord, RegisterSubagentRequest,
        RevivedSessionContext, SubagentLifecycleManager, SubagentLifecycleState, SubagentManifest,
        SubagentManifestStore,
    },
    profiles::AgentProfileName,
    structured::StepProgress,
};
use oms_sdk::{Clock, FixedClock};
use serde_json::json;
use tempfile::TempDir;
use tokio::sync::Notify;

#[cfg(test)]
fn register_req(name: &str, model: &str) -> RegisterSubagentRequest {
    RegisterSubagentRequest {
        agent_id: name.parse().unwrap(),
        parent_id: Some(MemberId::main()),
        root_session_id: SessionId::new(42),
        branch_id: BranchId::new(7),
        profile: Some(AgentProfileName::parse("scout").unwrap()),
        model: Some(model.parse().unwrap()),
        read_only: true,
        task_summary: format!("inspect {name}").parse().unwrap(),
        output_schema: None,
        transcript_ref: Some(RelativeResourcePath::parse("artifacts/scout.jsonl").unwrap()),
    }
}

#[tokio::test]
async fn lifecycle_transitions_running_to_parked_idle_after_ttl_and_revives_cleanly() {
    let clock = Arc::new(FixedClock::new(10_000));
    let config = LifecycleConfig {
        idle_ttl_ms: 30_000,
        max_live_idle: 4,
        park_inactive_running: true,
        ..LifecycleConfig::default()
    };
    let manager =
        SubagentLifecycleManager::new(config, Arc::clone(&clock) as Arc<dyn Clock>).unwrap();

    let scout_id: MemberId = "scout-a".parse().unwrap();
    let worker_id: MemberId = "worker-b".parse().unwrap();
    manager
        .register_running(register_req("scout-a", "anthropic/claude-sonnet"))
        .unwrap();
    manager
        .register_running(register_req("worker-b", "openai/gpt-5"))
        .unwrap();

    // `worker-b` goes Idle while `scout-a` stays quiescent in Running.
    manager.mark_idle(&worker_id).unwrap();
    assert_eq!(
        manager.get(&worker_id).unwrap().state,
        SubagentLifecycleState::Idle
    );

    // Before TTL elapses, sweep parks nothing.
    clock.advance_ms(29_999);
    assert_eq!(manager.sweep_idle_ttl().unwrap(), Vec::<MemberId>::new());

    // Once TTL elapses, both `Running -> ParkedIdle` and `Idle -> ParkedIdle` fire.
    clock.advance_ms(1);
    let parked = manager.sweep_idle_ttl().unwrap();
    assert_eq!(parked.len(), 2);
    assert_eq!(
        manager.get(&scout_id).unwrap().state,
        SubagentLifecycleState::ParkedIdle
    );
    assert_eq!(
        manager.get(&worker_id).unwrap().state,
        SubagentLifecycleState::ParkedIdle
    );

    // `ParkedIdle -> Revived` succeeds and increments revival_count.
    let revived = manager
        .revive(&scout_id, &ManifestColdReviver)
        .await
        .unwrap();
    assert!(!revived.loaded_from_disk);
    assert_eq!(revived.manifest.state, SubagentLifecycleState::Revived);
    assert_eq!(revived.manifest.revival_count, 1);

    // `Revived -> Running` resumes execution cleanly.
    let running = manager.mark_running(&scout_id).unwrap();
    assert_eq!(running.state, SubagentLifecycleState::Running);
}

#[test]
fn lifecycle_idle_cap_parks_longest_idle_subagent_first() {
    let clock = Arc::new(FixedClock::new(1_000));
    let config = LifecycleConfig {
        idle_ttl_ms: 0,
        max_live_idle: 2,
        ..LifecycleConfig::default()
    };
    let manager =
        SubagentLifecycleManager::new(config, Arc::clone(&clock) as Arc<dyn Clock>).unwrap();

    for name in ["alpha", "beta", "gamma"] {
        manager
            .register_running(register_req(name, "smol"))
            .unwrap();
    }

    let alpha: MemberId = "alpha".parse().unwrap();
    let beta: MemberId = "beta".parse().unwrap();
    let gamma: MemberId = "gamma".parse().unwrap();

    assert_eq!(manager.mark_idle(&alpha).unwrap(), Vec::<MemberId>::new());
    clock.advance_ms(100);
    assert_eq!(manager.mark_idle(&beta).unwrap(), Vec::<MemberId>::new());
    clock.advance_ms(100);
    let evicted = manager.mark_idle(&gamma).unwrap();
    assert_eq!(evicted, vec![alpha.clone()]);

    assert_eq!(
        manager.get(&alpha).unwrap().state,
        SubagentLifecycleState::ParkedIdle
    );
    assert_eq!(
        manager.get(&beta).unwrap().state,
        SubagentLifecycleState::Idle
    );
    assert_eq!(
        manager.get(&gamma).unwrap().state,
        SubagentLifecycleState::Idle
    );
}

#[tokio::test]
async fn lifecycle_persists_manifest_and_cold_revives_across_process_restart() {
    let dir = TempDir::new().unwrap();
    let manifest_dir = dir.path().join("manifests");
    let clock = Arc::new(FixedClock::new(50_000));
    let scout_id: MemberId = "Scout.Cold".parse().unwrap();

    // First process lifecycle: register, record transcript, park to disk, then drop manager.
    {
        let config = LifecycleConfig {
            idle_ttl_ms: 5_000,
            manifest_dir: Some(manifest_dir.clone()),
            ..LifecycleConfig::default()
        };
        let first_proc =
            SubagentLifecycleManager::new(config, Arc::clone(&clock) as Arc<dyn Clock>).unwrap();
        first_proc
            .register_running(register_req("Scout.Cold", "anthropic/claude-haiku"))
            .unwrap();
        first_proc
            .append_transcript(&scout_id, "user", "trace capability attenuation")
            .unwrap();
        first_proc
            .append_transcript(&scout_id, "assistant", "checked spawn_policy.rs")
            .unwrap();
        let parked = first_proc.park_idle(&scout_id).unwrap();
        assert_eq!(parked.state, SubagentLifecycleState::ParkedIdle);
        assert_eq!(parked.parked_at_ms, Some(50_000));
    }

    // Simulated process restart: brand-new manager pointing at the same manifest directory.
    clock.advance_ms(60_000);
    let restart_config = LifecycleConfig {
        idle_ttl_ms: 5_000,
        manifest_dir: Some(manifest_dir),
        ..LifecycleConfig::default()
    };
    let second_proc =
        SubagentLifecycleManager::new(restart_config, Arc::clone(&clock) as Arc<dyn Clock>)
            .unwrap();

    // Cold revival works directly on demand from disk (even before load_persisted).
    let revived = second_proc
        .revive(&scout_id, &ManifestColdReviver)
        .await
        .unwrap();
    assert!(revived.loaded_from_disk);
    assert_eq!(revived.manifest.state, SubagentLifecycleState::Revived);
    assert_eq!(revived.manifest.revival_count, 1);
    assert_eq!(revived.context.restored_transcript_entries, 2);
    assert_eq!(
        revived.manifest.transcript_tail[1].content,
        "checked spawn_policy.rs"
    );
}

#[test]
fn lifecycle_parent_model_and_mode_changes_preserve_running_and_parked_subagents() {
    let clock = Arc::new(FixedClock::new(5_000));
    let manager = SubagentLifecycleManager::new(
        LifecycleConfig::default(),
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .unwrap();

    let running_id: MemberId = "runner-live".parse().unwrap();
    let idle_id: MemberId = "runner-idle".parse().unwrap();
    let parked_id: MemberId = "runner-parked".parse().unwrap();

    manager
        .register_running(register_req("runner-live", "openai/gpt-5"))
        .unwrap();
    manager
        .register_running(register_req("runner-idle", "openai/gpt-5"))
        .unwrap();
    manager
        .register_running(register_req("runner-parked", "openai/gpt-5"))
        .unwrap();

    manager.mark_idle(&idle_id).unwrap();
    manager.park_idle(&parked_id).unwrap();

    let model_report = manager.notify_parent_change(ParentSessionChange::ModelChanged {
        previous: Some("openai/gpt-5".parse().unwrap()),
        current: "anthropic/claude-opus".parse().unwrap(),
    });
    assert_eq!(model_report.killed, 0);
    assert_eq!(model_report.preserved_running, 1);
    assert_eq!(model_report.preserved_idle, 1);
    assert_eq!(model_report.preserved_parked, 1);

    let interaction_mode_report = manager.notify_parent_change(ParentSessionChange::ModeChanged {
        previous: "code".parse().unwrap(),
        current: "plan".parse().unwrap(),
    });
    assert_eq!(interaction_mode_report.killed, 0);
    assert_eq!(interaction_mode_report.preserved_running, 1);

    assert_eq!(
        manager.get(&running_id).unwrap().state,
        SubagentLifecycleState::Running
    );
    assert_eq!(
        manager.get(&idle_id).unwrap().state,
        SubagentLifecycleState::Idle
    );
    assert_eq!(
        manager.get(&parked_id).unwrap().state,
        SubagentLifecycleState::ParkedIdle
    );
}

#[tokio::test]
async fn lifecycle_kill_tombstone_blocks_normal_revival_until_explicit_reopen() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(2_000));
    let config = LifecycleConfig {
        manifest_dir: Some(dir.path().join("manifests")),
        ..LifecycleConfig::default()
    };
    let manager =
        SubagentLifecycleManager::new(config.clone(), Arc::clone(&clock) as Arc<dyn Clock>)
            .unwrap();
    let id: MemberId = "doomed".parse().unwrap();
    manager
        .register_running(register_req("doomed", "smol"))
        .unwrap();
    let killed = manager
        .kill(&id, &"operator stopped".parse().unwrap())
        .unwrap();
    assert_eq!(killed.state, SubagentLifecycleState::Killed);
    assert!(killed.tombstoned);

    // Across a fresh restart, normal revive refuses the tombstoned manifest fail-closed.
    let restarted =
        SubagentLifecycleManager::new(config, Arc::clone(&clock) as Arc<dyn Clock>).unwrap();
    assert!(matches!(
        restarted.revive(&id, &ManifestColdReviver).await,
        Err(LifecycleError::Tombstoned(_))
    ));

    // Explicit reopen clears the tombstone and cold-revives the session.
    let reopened = restarted
        .reopen_killed(&id, &ManifestColdReviver)
        .await
        .unwrap();
    assert_eq!(reopened.manifest.state, SubagentLifecycleState::Revived);
    assert!(!reopened.manifest.tombstoned);
    assert_eq!(reopened.manifest.revival_count, 1);
}

#[cfg(unix)]
#[test]
fn manifest_store_rejects_symlinks_and_corrupted_schema_versions() {
    use std::{fs, os::unix::fs::symlink};

    let dir = TempDir::new().unwrap();
    let outside = dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let linked = dir.path().join("linked-manifests");
    symlink(&outside, &linked).unwrap();

    assert!(matches!(
        SubagentManifestStore::open(&linked),
        Err(LifecycleError::UnsafePath { .. })
    ));

    let valid_dir = dir.path().join("store");
    let store = SubagentManifestStore::open(&valid_dir).unwrap();
    let manager = SubagentLifecycleManager::new(
        LifecycleConfig {
            manifest_dir: Some(valid_dir.clone()),
            ..LifecycleConfig::default()
        },
        Arc::new(FixedClock::new(10)),
    )
    .unwrap();
    let id: MemberId = "corruptible".parse().unwrap();
    manager
        .register_running(register_req("corruptible", "smol"))
        .unwrap();

    // Corrupt schema_version on disk -> store load fails closed.
    for entry in fs::read_dir(&valid_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
            let mut value: serde_json::Value =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            value["schema_version"] = json!(99);
            fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        }
    }
    assert!(matches!(
        store.load(&id),
        Err(LifecycleError::Invalid {
            field: "schema_version",
            ..
        })
    ));
}

#[tokio::test]
async fn agent_hub_tracks_active_and_parked_subagents_ring_buffers_transcripts_and_switches_focus()
{
    let clock = Arc::new(FixedClock::new(1_000));
    let hub = AgentHubView::with_ring_capacity(Arc::clone(&clock) as Arc<dyn Clock>, 3).unwrap();
    let mut events = hub.subscribe();

    let manager = SubagentLifecycleManager::new(
        LifecycleConfig::default(),
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .unwrap();
    let active_id: MemberId = "scout-live".parse().unwrap();
    let parked_id: MemberId = "reviewer-parked".parse().unwrap();
    manager
        .register_running(register_req("scout-live", "smol"))
        .unwrap();
    manager
        .register_running(register_req("reviewer-parked", "slow"))
        .unwrap();
    manager.park_idle(&parked_id).unwrap();

    assert_eq!(hub.sync_from_lifecycle(&manager).unwrap(), 2);
    assert_eq!(hub.list(HubFilter::Active).len(), 1);
    assert_eq!(hub.list(HubFilter::Parked).len(), 1);
    assert_eq!(hub.list(HubFilter::ActiveAndParked).len(), 2);

    // Append 5 transcript entries into a ring buffer of capacity 3 -> 2 oldest evicted.
    for idx in 1..=5 {
        clock.advance_ms(10);
        hub.append_transcript(
            &active_id,
            TranscriptRole::Assistant,
            &format!("line {idx}"),
        )
        .unwrap();
    }

    let focused = hub.focus(&active_id).unwrap();
    assert_eq!(hub.focused(), Some(active_id.clone()));
    assert_eq!(focused.transcript.total_seen, 5);
    assert_eq!(focused.transcript.dropped_entries, 2);
    assert_eq!(
        focused
            .transcript
            .entries
            .iter()
            .map(|entry| entry.content.as_str())
            .collect::<Vec<_>>(),
        vec!["line 3", "line 4", "line 5"]
    );

    // Switch focus to parked subagent and then back to main.
    let parked_focus = hub.focus(&parked_id).unwrap();
    assert_eq!(parked_focus.agent.state, SubagentLifecycleState::ParkedIdle);
    assert_eq!(hub.focused(), Some(parked_id.clone()));
    assert_eq!(hub.unfocus(), Some(parked_id));
    assert_eq!(hub.focused(), None);

    // Subscriber received focus-change notifications.
    let mut saw_focus_change = false;
    while let Ok(event) = events.try_recv() {
        if matches!(event, HubEvent::FocusChanged { .. }) {
            saw_focus_change = true;
        }
    }
    assert!(saw_focus_change);
}

#[test]
fn agent_hub_redacts_secrets_in_transcript_snapshots_and_clears_focus_on_removal() {
    let clock = Arc::new(FixedClock::new(1_000));
    let hub = AgentHubView::new(Arc::clone(&clock) as Arc<dyn Clock>);
    let manager = SubagentLifecycleManager::new(
        LifecycleConfig::default(),
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .unwrap();
    let id: MemberId = "auditor".parse().unwrap();
    manager
        .register_running(register_req("auditor", "slow"))
        .unwrap();
    hub.sync_from_lifecycle(&manager).unwrap();

    let invite_secret = format!("omsmesh-invite1-ab-cd-{}", "ef".repeat(32));
    hub.append_transcript(
        &id,
        TranscriptRole::ToolResult,
        &format!("Authorization: Bearer secret_token_99999 and {invite_secret}"),
    )
    .unwrap();

    let snap = hub.transcript_snapshot(&id, None).unwrap();
    let content = &snap.entries[0].content;
    assert!(!content.contains("secret_token_99999"), "{content}");
    assert!(!content.contains("efefefef"), "{content}");

    hub.focus(&id).unwrap();
    assert!(hub.remove_agent(&id));
    assert_eq!(hub.focused(), None);
}

#[test]
fn agent_hub_parses_hub_commands_and_syncs_from_lifecycle_manager() {
    assert_eq!(
        HubCommand::parse("/hub").unwrap(),
        HubCommand::List {
            filter: HubFilter::ActiveAndParked
        }
    );
    assert_eq!(
        HubCommand::parse("/hub list --parked").unwrap(),
        HubCommand::List {
            filter: HubFilter::Parked
        }
    );
    assert_eq!(
        HubCommand::parse("/hub focus scout-1").unwrap(),
        HubCommand::Focus {
            agent_id: "scout-1".parse().unwrap()
        }
    );
    assert_eq!(
        HubCommand::parse("/hub transcript scout-1 --limit 25").unwrap(),
        HubCommand::Transcript {
            agent_id: "scout-1".parse().unwrap(),
            limit: Some(25)
        }
    );
    assert_eq!(
        HubCommand::parse("/hub unfocus").unwrap(),
        HubCommand::Unfocus
    );
    assert_eq!(
        HubCommand::parse("/hub revive scout-1").unwrap(),
        HubCommand::Revive {
            agent_id: "scout-1".parse().unwrap()
        }
    );
    assert!(HubCommand::parse("/hub bogus").is_err());
}

#[test]
fn seance_reopens_completed_subagent_read_only_across_restart_without_mutating_source() {
    let dir = TempDir::new().unwrap();
    let manifest_dir = dir.path().join("manifests");
    let clock = Arc::new(FixedClock::new(20_000));
    let id: MemberId = "reviewer-done".parse().unwrap();

    // First process completes the subagent and persists its final output + transcript.
    {
        let manager = SubagentLifecycleManager::new(
            LifecycleConfig {
                manifest_dir: Some(manifest_dir.clone()),
                ..LifecycleConfig::default()
            },
            Arc::clone(&clock) as Arc<dyn Clock>,
        )
        .unwrap();
        manager
            .register_running(register_req("reviewer-done", "anthropic/claude-opus"))
            .unwrap();
        manager
            .append_transcript(&id, "assistant", "Found race in lock ordering")
            .unwrap();
        manager
            .complete(
                &id,
                Some(json!({ "verdict": "request_changes", "count": 1 })),
            )
            .unwrap();
    }

    // Second process opens a read-only `/seance` directly from the persisted store.
    let restarted = SubagentLifecycleManager::new(
        LifecycleConfig {
            manifest_dir: Some(manifest_dir),
            ..LifecycleConfig::default()
        },
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .unwrap();
    let seances = SeanceManager::new(Arc::clone(&clock) as Arc<dyn Clock>);

    let session = seances.open_from_lifecycle(&restarted, &id, None).unwrap();
    assert!(session.read_only);
    assert_eq!(session.source_agent_id, id);
    assert_ne!(session.inspection_branch_id, BranchId::new(7));
    assert_eq!(session.source_transcript.len(), 1);
    assert_eq!(
        session.source_final_output.as_ref().unwrap()["verdict"],
        "request_changes"
    );

    let ex = seances
        .record_exchange(
            &session.seance_id,
            "Which line caused the lock inversion?",
            "Line 88 acquires state before policy.",
        )
        .unwrap();
    assert_eq!(ex.index, 1);

    let closed = seances.close(&session.seance_id).unwrap();
    assert!(closed.closed);
    assert!(matches!(
        seances.record_exchange(&session.seance_id, "late question", "late"),
        Err(HubError::Closed { .. })
    ));

    // Original completed manifest remains untouched on disk and in Completed state.
    let source_after = restarted.get(&id).unwrap();
    assert_eq!(source_after.state, SubagentLifecycleState::Completed);
    assert_eq!(source_after.transcript_tail.len(), 1);
}

#[test]
fn seance_rejects_running_or_tombstoned_subagents_and_enforces_exchange_bounds() {
    let clock = Arc::new(FixedClock::new(1_000));
    let manager = SubagentLifecycleManager::new(
        LifecycleConfig::default(),
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .unwrap();
    let seances = SeanceManager::new(Arc::clone(&clock) as Arc<dyn Clock>);

    let running_id: MemberId = "still-running".parse().unwrap();
    let killed_id: MemberId = "killed-one".parse().unwrap();
    manager
        .register_running(register_req("still-running", "smol"))
        .unwrap();
    manager
        .register_running(register_req("killed-one", "smol"))
        .unwrap();
    manager
        .kill(&killed_id, &"aborted".parse().unwrap())
        .unwrap();

    assert!(matches!(
        seances.open_from_lifecycle(&manager, &running_id, None),
        Err(HubError::InvalidState {
            state: SubagentLifecycleState::Running,
            ..
        })
    ));
    assert!(matches!(
        seances.open_from_lifecycle(&manager, &killed_id, None),
        Err(HubError::InvalidState {
            state: SubagentLifecycleState::Killed,
            ..
        })
    ));

    // Verify MAX_SEANCE_EXCHANGES bound fail-closed on an open seance for a completed agent.
    let done_id: MemberId = "done-bounded".parse().unwrap();
    manager
        .register_running(register_req("done-bounded", "smol"))
        .unwrap();
    manager.complete(&done_id, None).unwrap();
    let session = seances
        .open_from_lifecycle(&manager, &done_id, None)
        .unwrap();
    for idx in 1..=MAX_SEANCE_EXCHANGES {
        let exchange = seances
            .record_exchange(&session.seance_id, &format!("question {idx}"), "answer")
            .unwrap();
        assert_eq!(usize::try_from(exchange.index).unwrap(), idx);
    }
    assert!(matches!(
        seances.record_exchange(&session.seance_id, "overflow question", "overflow"),
        Err(HubError::LimitReached {
            limit: MAX_SEANCE_EXCHANGES,
            ..
        })
    ));
    assert!(matches!(
        seances.record_exchange(&session.seance_id, "   ", "answer"),
        Err(HubError::Invalid {
            field: "question",
            ..
        })
    ));
}

#[test]
fn tangent_forks_isolated_branch_switches_focus_and_concludes_with_summary_card() {
    let clock = Arc::new(FixedClock::new(3_000));
    let tangents = TangentManager::new(Arc::clone(&clock) as Arc<dyn Clock>);

    let opened = tangents
        .open(TangentOpenRequest {
            parent_session_id: SessionId::new(10),
            parent_branch_id: BranchId::new(1),
            anchor_turn_id: Some(TurnId::new(5)),
            topic: "Check SQLite WAL behavior".parse().unwrap(),
            initial_prompt: Some("Does WAL leave sidecar files on Windows?".parse().unwrap()),
        })
        .unwrap();
    assert_eq!(opened.status, TangentStatus::Active);
    assert_ne!(opened.branch_id, BranchId::new(1));
    assert!(opened.focused);
    assert_eq!(tangents.focused(), Some(opened.id.clone()));
    assert_eq!(opened.messages.len(), 1);

    clock.advance_ms(50);
    tangents
        .append_message(
            &opened.id,
            TranscriptRole::Assistant,
            "Yes, drop Connection handles before remove_dir_all on Windows.",
        )
        .unwrap();

    let folded = tangents.set_folded(&opened.id, true).unwrap();
    assert!(folded.folded);

    // Blur returns composer focus to Main; refocus points back to tangent.
    assert_eq!(tangents.blur(), Some(opened.id.clone()));
    assert_eq!(tangents.focused(), None);
    let refocused = tangents.focus(&opened.id).unwrap();
    assert!(refocused.focused);

    let card = tangents
        .conclude(&opened.id, Some("Drop SQLite handles before cleanup."))
        .unwrap();
    assert_eq!(card.tangent_id, opened.id);
    assert_eq!(card.message_count, 2);
    assert_eq!(card.summary, "Drop SQLite handles before cleanup.");
    assert_eq!(tangents.focused(), None);

    // Appending to a concluded tangent fails closed.
    assert!(matches!(
        tangents.append_message(&opened.id, TranscriptRole::User, "more"),
        Err(HubError::Closed { .. })
    ));
}

#[test]
fn slash_command_parsers_handle_seance_and_tangent_commands_fail_closed() {
    assert_eq!(
        SeanceCommand::parse("/seance list").unwrap(),
        SeanceCommand::List
    );
    assert_eq!(
        SeanceCommand::parse("/seance open reviewer-1 --model slow explain finding").unwrap(),
        SeanceCommand::Open {
            agent_id: "reviewer-1".parse().unwrap(),
            model: Some("slow".parse().unwrap()),
            initial_question: Some("explain finding".to_owned()),
        }
    );
    assert_eq!(
        SeanceCommand::parse("/seance ask seance-1 what else?").unwrap(),
        SeanceCommand::Ask {
            seance_id: "seance-1".parse().unwrap(),
            question: "what else?".to_owned(),
        }
    );
    assert_eq!(
        SeanceCommand::parse("/seance close seance-1").unwrap(),
        SeanceCommand::Close {
            seance_id: "seance-1".parse().unwrap(),
        }
    );
    assert!(SeanceCommand::parse("/seance ask seance-1").is_err());

    assert_eq!(
        TangentCommand::parse("/tan list").unwrap(),
        TangentCommand::List
    );
    assert_eq!(
        TangentCommand::parse("/tan back").unwrap(),
        TangentCommand::Blur
    );
    assert_eq!(
        TangentCommand::parse("/tan focus tan-1").unwrap(),
        TangentCommand::Focus {
            id: "tan-1".parse().unwrap()
        }
    );
    assert_eq!(
        TangentCommand::parse("/tan conclude tan-1 done").unwrap(),
        TangentCommand::Conclude {
            id: "tan-1".parse().unwrap(),
            summary: Some("done".to_owned()),
        }
    );
    assert!(matches!(
        TangentCommand::parse("/tan explore this side question").unwrap(),
        TangentCommand::Open { .. }
    ));

    // Word/EOF boundary enforcement: do not corrupt prefixes or accept glued slash commands.
    assert_eq!(
        TangentCommand::parse("tank design").unwrap(),
        TangentCommand::Open {
            prompt: "tank design".parse().unwrap(),
        }
    );
    assert_eq!(
        SeanceCommand::parse("seance-agent").unwrap(),
        SeanceCommand::Open {
            agent_id: "seance-agent".parse().unwrap(),
            model: None,
            initial_question: None,
        }
    );
    assert!(HubCommand::parse("/hublist").is_err());
    assert!(TangentCommand::parse("/tangent foo").is_err());
    assert!(SeanceCommand::parse("/seance-agent").is_err());
}

struct BlockingReviver {
    entered: Arc<Notify>,
    release: Arc<Notify>,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl ColdReviver for BlockingReviver {
    async fn revive(
        &self,
        manifest: &SubagentManifest,
    ) -> Result<RevivedSessionContext, LifecycleError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        self.entered.notify_one();
        self.release.notified().await;
        Ok(RevivedSessionContext {
            model: manifest.model.clone(),
            restored_transcript_entries: manifest.transcript_tail.len(),
            note: "revived after barrier".to_owned(),
        })
    }
}

#[tokio::test]
async fn lifecycle_revive_rejects_concurrent_kill_complete_and_duplicate_revive_without_resurrecting()
 {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_000));
    let manager = SubagentLifecycleManager::new(
        LifecycleConfig {
            manifest_dir: Some(dir.path().join("manifests")),
            ..LifecycleConfig::default()
        },
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .unwrap();

    let agent_a: MemberId = "race-kill".parse().unwrap();
    manager
        .register_running(register_req("race-kill", "smol"))
        .unwrap();
    manager.park_idle(&agent_a).unwrap();

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let reviver = Arc::new(BlockingReviver {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
        calls: Arc::clone(&calls),
    });

    let revive_task = tokio::spawn({
        let mgr = manager.clone();
        let id = agent_a.clone();
        let rev = Arc::clone(&reviver);
        async move { mgr.revive(&id, rev.as_ref()).await }
    });

    entered.notified().await;

    // Duplicate concurrent revive fails closed without re-invoking the reviver.
    assert!(matches!(
        manager.revive(&agent_a, &ManifestColdReviver).await,
        Err(LifecycleError::ReviveFailed { .. })
    ));
    assert_eq!(calls.load(Ordering::Acquire), 1);

    // Concurrent kill writes tombstone to memory and disk while revive awaits.
    let killed = manager
        .kill(&agent_a, &"operator abort".parse().unwrap())
        .unwrap();
    assert!(killed.tombstoned);

    release.notify_waiters();
    assert!(matches!(
        revive_task.await.unwrap(),
        Err(LifecycleError::Tombstoned(_))
    ));

    // Tombstone remains intact in both memory and persisted manifest store.
    let live = manager.get(&agent_a).unwrap();
    assert_eq!(live.state, SubagentLifecycleState::Killed);
    assert!(live.tombstoned);
    let persisted = manager
        .manifest_store()
        .unwrap()
        .load(&agent_a)
        .unwrap()
        .unwrap();
    assert_eq!(persisted.state, SubagentLifecycleState::Killed);
    assert!(persisted.tombstoned);

    // Concurrent complete during revive also fails closed with InvalidTransition.
    let agent_b: MemberId = "race-complete".parse().unwrap();
    manager
        .register_running(register_req("race-complete", "smol"))
        .unwrap();
    manager.park_idle(&agent_b).unwrap();

    let entered_b = Arc::new(Notify::new());
    let release_b = Arc::new(Notify::new());
    let reviver_b = Arc::new(BlockingReviver {
        entered: Arc::clone(&entered_b),
        release: Arc::clone(&release_b),
        calls: Arc::new(AtomicUsize::new(0)),
    });
    let complete_race_task = tokio::spawn({
        let mgr = manager.clone();
        let id = agent_b.clone();
        let rev = Arc::clone(&reviver_b);
        async move { mgr.revive(&id, rev.as_ref()).await }
    });
    entered_b.notified().await;
    manager
        .complete(&agent_b, Some(json!({ "ok": true })))
        .unwrap();
    release_b.notify_waiters();
    assert!(matches!(
        complete_race_task.await.unwrap(),
        Err(LifecycleError::InvalidTransition {
            from: SubagentLifecycleState::Completed,
            to: SubagentLifecycleState::Revived,
            ..
        })
    ));
    assert_eq!(
        manager.get(&agent_b).unwrap().state,
        SubagentLifecycleState::Completed
    );
}

#[test]
fn lifecycle_register_running_blocks_persisted_tombstone_and_terminal_states_reject_mutations() {
    let dir = TempDir::new().unwrap();
    let config = LifecycleConfig {
        manifest_dir: Some(dir.path().join("manifests")),
        ..LifecycleConfig::default()
    };
    let clock = Arc::new(FixedClock::new(5_000));
    let first = SubagentLifecycleManager::new(config.clone(), Arc::clone(&clock) as Arc<dyn Clock>)
        .unwrap();

    let killed_id: MemberId = "tomb-agent".parse().unwrap();
    let done_id: MemberId = "done-agent".parse().unwrap();
    let parked_id: MemberId = "parked-agent".parse().unwrap();
    first
        .register_running(register_req("tomb-agent", "smol"))
        .unwrap();
    first
        .register_running(register_req("done-agent", "smol"))
        .unwrap();
    first
        .register_running(register_req("parked-agent", "smol"))
        .unwrap();

    // Invalid step_progress fails closed without diverging memory or disk.
    let invalid_progress = StepProgress {
        prompts: vec!["only one".to_owned()],
        completed_steps: 2,
    };
    assert!(matches!(
        first.update_progress(&done_id, Some(invalid_progress), None),
        Err(LifecycleError::Invalid { .. })
    ));
    assert!(first.get(&done_id).unwrap().step_progress.is_none());

    first.kill(&killed_id, &"stopped".parse().unwrap()).unwrap();
    first.complete(&done_id, Some(json!({ "ok": 1 }))).unwrap();
    first.park_idle(&parked_id).unwrap();

    // Post-terminal and parked mutations must fail closed.
    assert!(matches!(
        first.record_activity(&killed_id),
        Err(LifecycleError::Tombstoned(_))
    ));
    assert!(matches!(
        first.append_transcript(&killed_id, "user", "late"),
        Err(LifecycleError::Tombstoned(_))
    ));
    assert!(matches!(
        first.update_progress(&killed_id, None, None),
        Err(LifecycleError::Tombstoned(_))
    ));

    for immutable in [&done_id, &parked_id] {
        assert!(matches!(
            first.record_activity(immutable),
            Err(LifecycleError::InvalidTransition { .. })
        ));
        assert!(matches!(
            first.append_transcript(immutable, "user", "late"),
            Err(LifecycleError::InvalidTransition { .. })
        ));
        assert!(matches!(
            first.update_progress(immutable, None, None),
            Err(LifecycleError::InvalidTransition { .. })
        ));
    }

    // After restart (even without load_persisted), registering the same agent_id must not
    // overwrite a persisted kill tombstone or existing manifest.
    let restarted =
        SubagentLifecycleManager::new(config, Arc::clone(&clock) as Arc<dyn Clock>).unwrap();
    assert!(matches!(
        restarted.register_running(register_req("tomb-agent", "smol")),
        Err(LifecycleError::Tombstoned(_))
    ));
    assert!(matches!(
        restarted.register_running(register_req("done-agent", "smol")),
        Err(LifecycleError::AlreadyExists(_))
    ));
    let persisted_tomb = restarted.get(&killed_id).unwrap();
    assert_eq!(persisted_tomb.state, SubagentLifecycleState::Killed);
    assert!(persisted_tomb.tombstoned);
}

#[test]
fn lifecycle_hub_seance_and_tangent_redact_secrets_in_label_metadata_fields() {
    let dir = TempDir::new().unwrap();
    let manifest_dir = dir.path().join("manifests");
    let clock = Arc::new(FixedClock::new(10_000));
    let manager = SubagentLifecycleManager::new(
        LifecycleConfig {
            manifest_dir: Some(manifest_dir.clone()),
            ..LifecycleConfig::default()
        },
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .unwrap();

    let id: MemberId = "meta-redact".parse().unwrap();
    let mut req = register_req("meta-redact", "openai/sk-secretkey123456");
    req.task_summary = "check Bearer  my_secret_99 for task-12345678"
        .parse()
        .unwrap();
    let registered = manager.register_running(req).unwrap();
    assert!(!registered.task_summary.as_str().contains("my_secret_99"));
    assert!(registered.task_summary.as_str().contains("task-12345678"));
    assert!(
        !registered
            .model
            .as_ref()
            .unwrap()
            .as_str()
            .contains("secretkey123456")
    );

    // Persisted JSON on disk must not contain the raw secrets.
    for entry in std::fs::read_dir(&manifest_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
            let raw = std::fs::read_to_string(&path).unwrap();
            assert!(!raw.contains("my_secret_99"), "{raw}");
            assert!(!raw.contains("secretkey123456"), "{raw}");
            assert!(raw.contains("task-12345678"), "{raw}");
        }
    }

    // /hub, /seance, and /tan all redact Label metadata fields.
    let hub = AgentHubView::new(Arc::clone(&clock) as Arc<dyn Clock>);
    hub.sync_from_lifecycle(&manager).unwrap();
    let summary = hub.get(&id).unwrap();
    assert!(!summary.task_summary.as_str().contains("my_secret_99"));
    assert!(
        !summary
            .model
            .as_ref()
            .unwrap()
            .as_str()
            .contains("secretkey123456")
    );

    manager.complete(&id, None).unwrap();
    let seances = SeanceManager::new(Arc::clone(&clock) as Arc<dyn Clock>);
    let seance_sess = seances
        .open_from_lifecycle(
            &manager,
            &id,
            Some("custom/ghp_supersecret12345".parse().unwrap()),
        )
        .unwrap();
    assert!(
        !seance_sess
            .model
            .as_ref()
            .unwrap()
            .as_str()
            .contains("supersecret12345")
    );

    let tangents = TangentManager::new(Arc::clone(&clock) as Arc<dyn Clock>);
    let tan = tangents
        .open(TangentOpenRequest {
            parent_session_id: SessionId::new(1),
            parent_branch_id: BranchId::new(1),
            anchor_turn_id: None,
            topic: "debug Bearer  tan_secret_777 on disk-partition-01"
                .parse()
                .unwrap(),
            initial_prompt: Some("Authorization: Bearer\ttan_secret_888".parse().unwrap()),
        })
        .unwrap();
    assert!(!tan.topic.as_str().contains("tan_secret_777"));
    assert!(tan.topic.as_str().contains("disk-partition-01"));
    assert!(!tan.messages[0].content.contains("tan_secret_888"));
    let card = tangents.conclude(&tan.id, None).unwrap();
    assert!(!card.topic.as_str().contains("tan_secret_777"));
}

#[test]
fn manifest_store_enforces_state_tombstone_consistency_step_bounds_and_filename_verification() {
    let dir = TempDir::new().unwrap();
    let store_dir = dir.path().join("manifests");
    let store = SubagentManifestStore::open(&store_dir).unwrap();
    let manager = SubagentLifecycleManager::new(
        LifecycleConfig {
            manifest_dir: Some(store_dir.clone()),
            ..LifecycleConfig::default()
        },
        Arc::new(FixedClock::new(100)),
    )
    .unwrap();

    let id: MemberId = "checked-agent".parse().unwrap();
    let manifest = manager
        .register_running(register_req("checked-agent", "smol"))
        .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for entry in std::fs::read_dir(&store_dir).unwrap() {
            let path = entry.unwrap().path();
            if path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".manifest.json"))
            {
                let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "manifest file must be owner-only 0o600");
            }
        }
    }

    // Tampered state: Completed + tombstoned: true fails validation fail-closed.
    let mut bad_completed = manifest.clone();
    bad_completed.state = SubagentLifecycleState::Completed;
    bad_completed.tombstoned = true;
    assert!(matches!(
        bad_completed.validate(),
        Err(LifecycleError::Invalid {
            field: "tombstoned",
            ..
        })
    ));

    // Tampered state: Killed + tombstoned: false fails validation fail-closed.
    let mut bad_killed = manifest.clone();
    bad_killed.state = SubagentLifecycleState::Killed;
    bad_killed.tombstoned = false;
    assert!(matches!(
        bad_killed.validate(),
        Err(LifecycleError::Invalid {
            field: "tombstoned",
            ..
        })
    ));

    // Out-of-bounds step_progress fails validation.
    let mut bad_steps = manifest.clone();
    bad_steps.step_progress = Some(StepProgress {
        prompts: vec!["s1".to_owned()],
        completed_steps: 5,
    });
    assert!(matches!(
        bad_steps.validate(),
        Err(LifecycleError::Invalid { .. })
    ));

    // A spoofed/renamed manifest file whose filename does not match its agent_id is rejected by list_all.
    let spoofed_path = store_dir.join("spoofed-copy.manifest.json");
    std::fs::write(&spoofed_path, serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();
    assert!(matches!(
        store.list_all(),
        Err(LifecycleError::Invalid {
            field: "manifest.agent_id",
            ..
        })
    ));
    std::fs::remove_file(&spoofed_path).unwrap();

    // On Unix, symlinked manifest entries fail closed in list_all, and a persistence error
    // leaves in-memory lifecycle state unchanged (no memory/disk divergence).
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let target_file = dir.path().join("outside.json");
        std::fs::write(&target_file, b"{}").unwrap();
        let linked_manifest = store_dir.join("linked.manifest.json");
        symlink(&target_file, &linked_manifest).unwrap();
        assert!(matches!(
            store.list_all(),
            Err(LifecycleError::UnsafePath { .. })
        ));
        std::fs::remove_file(&linked_manifest).unwrap();

        std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            manager.park_idle(&id),
            Err(LifecycleError::UnsafePath { .. })
        ));
        assert_eq!(
            manager.get(&id).unwrap().state,
            SubagentLifecycleState::Running
        );
        std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    assert_eq!(store.list_all().unwrap().len(), 1);
    assert!(store.load(&id).unwrap().is_some());

    // Directory listing truncation fails closed in list_all instead of silently dropping manifests.
    let crowded_dir = dir.path().join("crowded");
    let crowded_store = SubagentManifestStore::open(&crowded_dir).unwrap();
    let max_entries = MAX_PERSISTED_MANIFESTS.saturating_mul(2);
    for idx in 0..=max_entries {
        std::fs::write(crowded_dir.join(format!("filler-{idx:04}.tmp")), b"").unwrap();
    }
    assert!(matches!(
        crowded_store.list_all(),
        Err(LifecycleError::LimitReached { .. })
    ));
}

#[test]
fn seance_bounds_closed_sessions_and_tangent_abandon_rejects_concluded_tangents() {
    let clock = Arc::new(FixedClock::new(1_000));
    let manager = SubagentLifecycleManager::new(
        LifecycleConfig::default(),
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .unwrap();
    let done_id: MemberId = "completed-worker".parse().unwrap();
    manager
        .register_running(register_req("completed-worker", "smol"))
        .unwrap();
    manager.complete(&done_id, None).unwrap();

    let seances = SeanceManager::new(Arc::clone(&clock) as Arc<dyn Clock>);
    let total_opened = MAX_CLOSED_SEANCES + 10;
    let mut ids = Vec::with_capacity(total_opened);
    for _ in 0..total_opened {
        let sess = seances
            .open_from_lifecycle(&manager, &done_id, None)
            .unwrap();
        seances.close(&sess.seance_id).unwrap();
        ids.push(sess.seance_id);
    }
    assert_eq!(seances.list().len(), MAX_CLOSED_SEANCES);
    // Oldest 10 closed seances were evicted; newest MAX_CLOSED_SEANCES remain readable.
    for evicted in ids.iter().take(10) {
        assert!(seances.get(evicted).is_none());
    }
    for retained in ids.iter().skip(10) {
        assert!(seances.get(retained).is_some());
    }

    // Abandoning an already-concluded tangent fails closed and preserves its status and summary.
    let tangents = TangentManager::new(Arc::clone(&clock) as Arc<dyn Clock>);
    let opened = tangents
        .open(TangentOpenRequest {
            parent_session_id: SessionId::new(1),
            parent_branch_id: BranchId::new(1),
            anchor_turn_id: None,
            topic: "keep concluded immutable".parse().unwrap(),
            initial_prompt: None,
        })
        .unwrap();
    let card = tangents
        .conclude(&opened.id, Some("final summary"))
        .unwrap();
    assert_eq!(card.summary, "final summary");
    assert!(matches!(
        tangents.abandon(&opened.id),
        Err(HubError::Closed { .. })
    ));
    let after = tangents.get(&opened.id).unwrap();
    assert_eq!(after.status, TangentStatus::Concluded);
    assert_eq!(after.summary.as_deref(), Some("final summary"));

    // Abandoning an active tangent succeeds once, then rejects repeat abandon.
    let second = tangents
        .open(TangentOpenRequest {
            parent_session_id: SessionId::new(1),
            parent_branch_id: BranchId::new(1),
            anchor_turn_id: None,
            topic: "drop me".parse().unwrap(),
            initial_prompt: None,
        })
        .unwrap();
    let abandoned = tangents.abandon(&second.id).unwrap();
    assert_eq!(abandoned.status, TangentStatus::Abandoned);
    assert!(matches!(
        tangents.abandon(&second.id),
        Err(HubError::Closed { .. })
    ));
}

#[test]
fn seance_and_tangent_ids_reject_invalid_json_deserialization_and_roundtrip_valid_ids() {
    let valid_seance: SeanceId = serde_json::from_str("\"seance-42_ok\"").unwrap();
    assert_eq!(valid_seance.as_str(), "seance-42_ok");
    assert_eq!(
        serde_json::to_string(&valid_seance).unwrap(),
        "\"seance-42_ok\""
    );

    let valid_tangent: TangentId = serde_json::from_str("\"tan-7_ok\"").unwrap();
    assert_eq!(valid_tangent.as_str(), "tan-7_ok");
    assert_eq!(
        serde_json::to_string(&valid_tangent).unwrap(),
        "\"tan-7_ok\""
    );

    let max_len = "a".repeat(64);
    assert!(serde_json::from_str::<SeanceId>(&serde_json::to_string(&max_len).unwrap()).is_ok());
    assert!(serde_json::from_str::<TangentId>(&serde_json::to_string(&max_len).unwrap()).is_ok());

    let oversized = "a".repeat(65);
    let invalid_ids = [
        "",
        "   ",
        " seance-1",
        "seance-1 ",
        "seance 1",
        "seance-1\n",
        "seance-1\t",
        "seance\u{0000}1",
        "\u{001b}[31mseance-1",
        "seance/1",
        &oversized,
    ];
    for raw in invalid_ids {
        let json_raw = serde_json::to_string(raw).unwrap();
        assert!(
            serde_json::from_str::<SeanceId>(&json_raw).is_err(),
            "expected SeanceId deserialization to reject {raw:?}"
        );
        assert!(
            serde_json::from_str::<TangentId>(&json_raw).is_err(),
            "expected TangentId deserialization to reject {raw:?}"
        );
    }
}

#[test]
fn manifest_persistence_redacts_step_progress_and_transcript_tail_and_guards_delete_dir() {
    let dir = TempDir::new().unwrap();
    let manifest_dir = dir.path().join("manifests");
    let clock = Arc::new(FixedClock::new(10_000));
    let manager = SubagentLifecycleManager::new(
        LifecycleConfig {
            manifest_dir: Some(manifest_dir.clone()),
            ..LifecycleConfig::default()
        },
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .unwrap();
    let store = manager.manifest_store().unwrap();

    let id: MemberId = "progress-redact".parse().unwrap();
    manager
        .register_running(register_req("progress-redact", "smol"))
        .unwrap();

    // update_progress must redact secrets and strip bidi/control characters in memory and on disk.
    let updated = manager
        .update_progress(
            &id,
            Some(StepProgress {
                prompts: vec![
                    "\u{202E}inspect Bearer  secret_step_token_123 for task-12345678".to_owned(),
                    "verify key sk-abcdefghijklmnop".to_owned(),
                ],
                completed_steps: 1,
            }),
            None,
        )
        .unwrap();
    let prompts = &updated.step_progress.as_ref().unwrap().prompts;
    assert!(!prompts[0].contains("secret_step_token_123"), "{prompts:?}");
    assert!(!prompts[0].contains('\u{202E}'), "{prompts:?}");
    assert!(prompts[0].contains("task-12345678"), "{prompts:?}");
    assert!(!prompts[1].contains("abcdefghijklmnop"), "{prompts:?}");

    // Control-only step prompt fails closed after sanitization rather than persisting empty prompt.
    assert!(matches!(
        manager.update_progress(
            &id,
            Some(StepProgress {
                prompts: vec!["\u{1b}[31m\u{202E}".to_owned()],
                completed_steps: 0,
            }),
            None,
        ),
        Err(LifecycleError::Invalid { .. })
    ));

    // Direct store.save() with caller-supplied unredacted transcript_tail and step_progress redacts
    // every field before persisting and on load/list_all.
    let mut direct_manifest = manager.get(&id).unwrap();
    direct_manifest.step_progress = Some(StepProgress {
        prompts: vec!["direct Bearer  direct_step_secret_777".to_owned()],
        completed_steps: 0,
    });
    direct_manifest
        .transcript_tail
        .push(PersistedTranscriptRecord {
            seq: 1,
            timestamp_ms: 10_001,
            role: "Bearer role_secret_888".to_owned(),
            content: "Authorization: Bearer  direct_tail_secret_999 and ghp_secret12345678"
                .to_owned(),
        });
    store.save(&direct_manifest).unwrap();

    for entry in std::fs::read_dir(&manifest_dir).unwrap() {
        let path = entry.unwrap().path();
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(".manifest.json"))
        {
            let raw = std::fs::read_to_string(&path).unwrap();
            assert!(!raw.contains("secret_step_token_123"), "{raw}");
            assert!(!raw.contains("direct_step_secret_777"), "{raw}");
            assert!(!raw.contains("role_secret_888"), "{raw}");
            assert!(!raw.contains("direct_tail_secret_999"), "{raw}");
            assert!(!raw.contains("secret12345678"), "{raw}");
        }
    }

    let loaded = store.load(&id).unwrap().unwrap();
    assert!(!loaded.step_progress.as_ref().unwrap().prompts[0].contains("direct_step_secret_777"));
    assert!(!loaded.transcript_tail[0].role.contains("role_secret_888"));
    assert!(
        !loaded.transcript_tail[0]
            .content
            .contains("direct_tail_secret_999")
    );
    assert!(!loaded.transcript_tail[0].content.contains("secret12345678"));

    // On Unix, delete() enforces private owner-only directory checks identically to open/save/load.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        std::fs::set_permissions(&manifest_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            store.delete(&id),
            Err(LifecycleError::UnsafePath { .. })
        ));
        std::fs::set_permissions(&manifest_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    store.delete(&id).unwrap();
    assert!(store.load(&id).unwrap().is_none());
}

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
            note: "counted revival".to_owned(),
        })
    }
}

#[tokio::test]
async fn lifecycle_cold_disk_revival_checks_capacity_before_invoking_reviver() {
    let dir = TempDir::new().unwrap();
    let manifest_dir = dir.path().join("manifests");
    let clock = Arc::new(FixedClock::new(1_000));

    let cold_a: MemberId = "cold-alpha".parse().unwrap();
    let cold_b: MemberId = "cold-beta".parse().unwrap();
    let occupant: MemberId = "live-occupant".parse().unwrap();

    // Persist two parked agents to disk, then drop the initial manager.
    {
        let initial = SubagentLifecycleManager::new(
            LifecycleConfig {
                max_managed_agents: 2,
                manifest_dir: Some(manifest_dir.clone()),
                ..LifecycleConfig::default()
            },
            Arc::clone(&clock) as Arc<dyn Clock>,
        )
        .unwrap();
        initial
            .register_running(register_req("cold-alpha", "smol"))
            .unwrap();
        initial
            .register_running(register_req("cold-beta", "smol"))
            .unwrap();
        initial.park_idle(&cold_a).unwrap();
        initial.park_idle(&cold_b).unwrap();
    }

    // Restart with max_managed_agents = 1 and occupy the sole slot.
    let bounded = SubagentLifecycleManager::new(
        LifecycleConfig {
            max_managed_agents: 1,
            manifest_dir: Some(manifest_dir.clone()),
            ..LifecycleConfig::default()
        },
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .unwrap();
    bounded
        .register_running(register_req("live-occupant", "smol"))
        .unwrap();

    let cold_calls = Arc::new(AtomicUsize::new(0));
    let counting = CountingReviver {
        calls: Arc::clone(&cold_calls),
    };
    assert!(matches!(
        bounded.revive(&cold_a, &counting).await,
        Err(LifecycleError::LimitReached { limit: 1, .. })
    ));
    assert_eq!(
        cold_calls.load(Ordering::Acquire),
        0,
        "reviver must not be invoked when cold revival exceeds max_managed_agents"
    );

    // Warm in-memory revival at capacity (1/1) still succeeds because it updates in place.
    bounded.park_idle(&occupant).unwrap();
    let warm = bounded.revive(&occupant, &counting).await.unwrap();
    assert!(!warm.loaded_from_disk);
    assert_eq!(cold_calls.load(Ordering::Acquire), 1);

    // Concurrent cold disk revivals reserve capacity before invoking a second reviver.
    let empty_bounded = SubagentLifecycleManager::new(
        LifecycleConfig {
            max_managed_agents: 1,
            manifest_dir: Some(manifest_dir),
            ..LifecycleConfig::default()
        },
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .unwrap();
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let blocking = Arc::new(BlockingReviver {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
        calls: Arc::new(AtomicUsize::new(0)),
    });
    let first_task = tokio::spawn({
        let mgr = empty_bounded.clone();
        let id = cold_a.clone();
        let rev = Arc::clone(&blocking);
        async move { mgr.revive(&id, rev.as_ref()).await }
    });
    entered.notified().await;

    let second_calls = Arc::new(AtomicUsize::new(0));
    let second_reviver = CountingReviver {
        calls: Arc::clone(&second_calls),
    };
    assert!(matches!(
        empty_bounded.revive(&cold_b, &second_reviver).await,
        Err(LifecycleError::LimitReached { limit: 1, .. })
    ));
    assert_eq!(second_calls.load(Ordering::Acquire), 0);
    assert!(matches!(
        empty_bounded.register_running(register_req("late-comer", "smol")),
        Err(LifecycleError::LimitReached { limit: 1, .. })
    ));

    release.notify_waiters();
    let revived = first_task.await.unwrap().unwrap();
    assert!(revived.loaded_from_disk);
    assert_eq!(revived.manifest.agent_id, cold_a);
}

#[tokio::test]
async fn lifecycle_reopen_killed_rejects_parked_and_active_agents() {
    let dir = TempDir::new().unwrap();
    let manifest_dir = dir.path().join("manifests");
    let clock = Arc::new(FixedClock::new(2_000));
    let config = LifecycleConfig {
        manifest_dir: Some(manifest_dir),
        ..LifecycleConfig::default()
    };

    let parked_id: MemberId = "parked-only".parse().unwrap();
    let running_id: MemberId = "crashed-active".parse().unwrap();
    let killed_id: MemberId = "truly-killed".parse().unwrap();
    let manager =
        SubagentLifecycleManager::new(config.clone(), Arc::clone(&clock) as Arc<dyn Clock>)
            .unwrap();
    manager
        .register_running(register_req("parked-only", "smol"))
        .unwrap();
    manager
        .register_running(register_req("crashed-active", "smol"))
        .unwrap();
    manager
        .register_running(register_req("truly-killed", "smol"))
        .unwrap();
    manager.park_idle(&parked_id).unwrap();
    manager
        .kill(&killed_id, &"operator stop".parse().unwrap())
        .unwrap();

    let calls = Arc::new(AtomicUsize::new(0));
    let reviver = CountingReviver {
        calls: Arc::clone(&calls),
    };

    // In-memory ParkedIdle and Running agents must be rejected by reopen_killed().
    assert!(matches!(
        manager.reopen_killed(&parked_id, &reviver).await,
        Err(LifecycleError::InvalidTransition {
            from: SubagentLifecycleState::ParkedIdle,
            to: SubagentLifecycleState::Revived,
            ..
        })
    ));
    assert!(matches!(
        manager.reopen_killed(&running_id, &reviver).await,
        Err(LifecycleError::InvalidTransition {
            from: SubagentLifecycleState::Running,
            to: SubagentLifecycleState::Revived,
            ..
        })
    ));
    assert_eq!(calls.load(Ordering::Acquire), 0);

    // Cold disk ParkedIdle and crashed-active agents must also be rejected by reopen_killed().
    let restarted =
        SubagentLifecycleManager::new(config, Arc::clone(&clock) as Arc<dyn Clock>).unwrap();
    assert!(matches!(
        restarted.reopen_killed(&parked_id, &reviver).await,
        Err(LifecycleError::InvalidTransition {
            from: SubagentLifecycleState::ParkedIdle,
            to: SubagentLifecycleState::Revived,
            ..
        })
    ));
    assert!(matches!(
        restarted.reopen_killed(&running_id, &reviver).await,
        Err(LifecycleError::InvalidTransition {
            from: SubagentLifecycleState::Running,
            to: SubagentLifecycleState::Revived,
            ..
        })
    ));
    assert_eq!(calls.load(Ordering::Acquire), 0);

    // Killed agent reopens cleanly and invokes reviver once.
    let reopened = restarted.reopen_killed(&killed_id, &reviver).await.unwrap();
    assert_eq!(reopened.manifest.state, SubagentLifecycleState::Revived);
    assert!(!reopened.manifest.tombstoned);
    assert_eq!(calls.load(Ordering::Acquire), 1);
}

#[test]
fn tangent_manager_evicts_oldest_closed_tangents_and_enforces_active_cap() {
    let clock = Arc::new(FixedClock::new(1_000));
    let tangents = TangentManager::new(Arc::clone(&clock) as Arc<dyn Clock>);

    let open_req = |idx: usize| TangentOpenRequest {
        parent_session_id: SessionId::new(1),
        parent_branch_id: BranchId::new(1),
        anchor_turn_id: None,
        topic: format!("topic {idx}").parse().unwrap(),
        initial_prompt: None,
    };

    // Repeatedly opening and concluding/abandoning beyond MAX_TANGENTS + MAX_CLOSED_TANGENTS
    // never exhausts the manager and retains only the newest MAX_CLOSED_TANGENTS closed entries.
    let total_closed = MAX_TANGENTS + MAX_CLOSED_TANGENTS + 10;
    let mut closed_ids = Vec::with_capacity(total_closed);
    for idx in 0..total_closed {
        let opened = tangents.open(open_req(idx)).unwrap();
        if idx % 2 == 0 {
            tangents.conclude(&opened.id, Some("done")).unwrap();
        } else {
            tangents.abandon(&opened.id).unwrap();
        }
        closed_ids.push(opened.id);
    }
    assert_eq!(tangents.list().len(), MAX_CLOSED_TANGENTS);
    let evicted_count = total_closed - MAX_CLOSED_TANGENTS;
    for evicted in closed_ids.iter().take(evicted_count) {
        assert!(tangents.get(evicted).is_none());
    }
    for retained in closed_ids.iter().skip(evicted_count) {
        assert!(tangents.get(retained).is_some());
    }

    // Focusing the oldest retained closed tangent clears focus when a new closure evicts it.
    let oldest_retained = closed_ids[evicted_count].clone();
    tangents.focus(&oldest_retained).unwrap();
    assert_eq!(tangents.focused(), Some(oldest_retained.clone()));
    let replacement = tangents.open(open_req(999)).unwrap();
    tangents.focus(&oldest_retained).unwrap();
    tangents
        .conclude(&replacement.id, Some("evict oldest"))
        .unwrap();
    assert!(tangents.get(&oldest_retained).is_none());
    assert_eq!(tangents.focused(), None);

    // Concurrent active tangents remain strictly capped at MAX_TANGENTS.
    for idx in 0..MAX_TANGENTS {
        tangents.open(open_req(2_000 + idx)).unwrap();
    }
    assert!(matches!(
        tangents.open(open_req(3_000)),
        Err(HubError::LimitReached {
            limit: MAX_TANGENTS,
            ..
        })
    ));
}
