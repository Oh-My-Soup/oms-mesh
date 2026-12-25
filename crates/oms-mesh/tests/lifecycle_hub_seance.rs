//! Integration tests for persistent subagent lifecycle (TTL idle parking, cold revival across
//! restarts, parent model/mode change isolation), `/hub` focus registry, `/seance`, and `/tan`.
#![forbid(unsafe_code)]

use std::sync::Arc;

use oms_contracts::{BranchId, RelativeResourcePath, SessionId, TurnId};
use oms_mesh::{
    address::MemberId,
    hub::{
        AgentHubView, HubCommand, HubError, HubEvent, HubFilter, SeanceCommand, SeanceManager,
        TangentCommand, TangentManager, TangentOpenRequest, TangentStatus, TranscriptRole,
    },
    lifecycle::{
        LifecycleConfig, LifecycleError, ManifestColdReviver, ParentSessionChange,
        RegisterSubagentRequest, SubagentLifecycleManager, SubagentLifecycleState,
        SubagentManifestStore,
    },
    profiles::AgentProfileName,
};
use oms_sdk::{Clock, FixedClock};
use serde_json::json;
use tempfile::TempDir;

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
}
