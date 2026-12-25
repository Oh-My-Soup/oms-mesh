//! Integration tests for sequential `steps[]` pipelines, batch fan-out (`WakePolicy::Each` vs
//! `WakePolicy::All`), `WorkPool` concurrency caps, and per-subagent request/runtime budgets.
#![forbid(unsafe_code)]

use std::{
    collections::BTreeSet,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_mesh::structured::{
    BatchExecutor, BatchItemStatus, BatchLaunchSpec, BatchTaskExecutionRequest, BatchTaskRunner,
    BatchTaskSpec, BatchTaskTurnOutput, BatchWakeEvent, BudgetDecision, BudgetExceededReason,
    BudgetTracker, MAX_STEP_TEXT_BYTES, MAX_WORKPOOL_NAME_BYTES, OutputSchemaMode,
    OutputSchemaSpec, StepExecutionRequest, StepPipelineExecutor, StepPipelineSpec, StepProgress,
    StepRunner, StepSpec, StepStatus, StepTurnOutput, StructuredError, SubagentBudget, WakePolicy,
    WorkPool, WorkPoolConfig, WorkPoolItemId, WorkPoolItemStatus, WorkPoolRunner, WorkPoolTask,
    WorkPoolTurnOutput, render_step_prompts,
};
use oms_sdk::{CancelSignal, FixedClock};
use serde_json::json;
use tokio::{
    sync::{Notify, mpsc},
    time::sleep,
};

struct SequentialMockStepRunner {
    fail_on_step: Option<usize>,
    clock: Arc<FixedClock>,
    advance_per_step_ms: u64,
}

#[async_trait]
impl StepRunner for SequentialMockStepRunner {
    async fn run_step(
        &self,
        request: StepExecutionRequest,
        _cancel: CancelSignal,
    ) -> Result<StepTurnOutput, StructuredError> {
        self.clock.advance_ms(self.advance_per_step_ms);
        if self.fail_on_step == Some(request.step_index) {
            return Err(StructuredError::ExecutionFailed {
                reason: format!("boom at step {}", request.step_index),
            });
        }
        let prior_count = request.previous_reports.len();
        Ok(StepTurnOutput {
            text: format!(
                "completed step {} (saw {prior_count} prior reports)",
                request.step_index + 1
            ),
            output: Some(json!({
                "step": request.step_index + 1,
                "prior": prior_count,
                "had_wrap_up": request.wrap_up_notice.is_some(),
            })),
        })
    }
}

#[tokio::test]
async fn step_pipeline_executes_stages_sequentially_forwards_reports_and_resumes_from_progress() {
    let clock = Arc::new(FixedClock::new(10_000));
    let runner = Arc::new(SequentialMockStepRunner {
        fail_on_step: None,
        clock: Arc::clone(&clock),
        advance_per_step_ms: 50,
    });
    let executor = StepPipelineExecutor::new(runner, Arc::clone(&clock) as Arc<dyn oms_sdk::Clock>);

    let step_schema = OutputSchemaSpec::from_json_value(json!({
        "type": "object",
        "required": ["step", "prior"],
        "properties": {
            "step": { "type": "integer", "minimum": 1 },
            "prior": { "type": "integer", "minimum": 0 }
        }
    }))
    .unwrap();

    let spec = StepPipelineSpec::new(
        vec![
            StepSpec::new("discover files".parse().unwrap())
                .with_title("discover".parse().unwrap())
                .with_output_schema(step_schema.clone(), OutputSchemaMode::Strict),
            StepSpec::new("implement fix".parse().unwrap())
                .with_title("implement".parse().unwrap())
                .with_output_schema(step_schema.clone(), OutputSchemaMode::Strict),
            StepSpec::new("verify tests".parse().unwrap())
                .with_title("verify".parse().unwrap())
                .with_output_schema(step_schema, OutputSchemaMode::Strict),
        ],
        SubagentBudget::with_limits(Some(2), Some(5_000)),
    )
    .unwrap();

    let mut observed_reports = Vec::new();
    let mut collect_report = |report: &oms_mesh::structured::StepReport| {
        observed_reports.push((report.step_index, report.summary.clone()));
    };
    let result = executor
        .execute(
            &spec,
            None,
            Some(&mut collect_report),
            CancelSignal::never(),
        )
        .await
        .unwrap();

    assert_eq!(result.status, StepStatus::Completed);
    assert_eq!(result.steps.len(), 3);
    assert_eq!(observed_reports.len(), 3);
    assert_eq!(result.progress.completed_steps, 3);
    assert_eq!(result.final_output.as_ref().unwrap()["step"], 3);
    assert_eq!(result.final_output.as_ref().unwrap()["prior"], 2);
    // Soft budget of 2 triggers wrap-up notice on request #2 (step index 1).
    assert_eq!(
        result.steps[1].output.as_ref().unwrap()["had_wrap_up"],
        true
    );
    assert_eq!(result.budget.requests_used, 3);

    // Resuming from completed_steps = 2 executes only the 3rd step.
    let resume_progress = StepProgress {
        prompts: result.progress.prompts.clone(),
        completed_steps: 2,
    };
    let resumed = executor
        .execute(&spec, Some(&resume_progress), None, CancelSignal::never())
        .await
        .unwrap();
    assert_eq!(resumed.status, StepStatus::Completed);
    assert_eq!(resumed.budget.requests_used, 1);
    assert_eq!(resumed.final_output.as_ref().unwrap()["step"], 3);
}

#[tokio::test]
async fn step_pipeline_halts_on_schema_violation_or_error_and_marks_trailing_steps_skipped() {
    let clock = Arc::new(FixedClock::new(1_000));
    let failing_runner = Arc::new(SequentialMockStepRunner {
        fail_on_step: Some(1),
        clock: Arc::clone(&clock),
        advance_per_step_ms: 10,
    });
    let executor = StepPipelineExecutor::new(failing_runner, clock.clone());
    let spec = StepPipelineSpec::new(
        vec![
            StepSpec::new("step one".parse().unwrap()),
            StepSpec::new("step two".parse().unwrap()),
            StepSpec::new("step three".parse().unwrap()),
        ],
        SubagentBudget::unlimited(),
    )
    .unwrap();

    let result = executor
        .execute(&spec, None, None, CancelSignal::never())
        .await
        .unwrap();
    assert_eq!(result.status, StepStatus::Failed);
    assert_eq!(result.steps[0].status, StepStatus::Completed);
    assert_eq!(result.steps[1].status, StepStatus::Failed);
    assert_eq!(result.steps[2].status, StepStatus::Skipped);
    assert_eq!(result.progress.completed_steps, 1);

    // Schema mismatch on step 0 halts pipeline immediately.
    let strict_schema = OutputSchemaSpec::from_json_value(json!({
        "type": "object",
        "required": ["missing_field"]
    }))
    .unwrap();
    let ok_runner = Arc::new(SequentialMockStepRunner {
        fail_on_step: None,
        clock: Arc::clone(&clock),
        advance_per_step_ms: 10,
    });
    let schema_executor = StepPipelineExecutor::new(ok_runner, clock);
    let schema_spec = StepPipelineSpec::new(
        vec![
            StepSpec::new("s1".parse().unwrap())
                .with_output_schema(strict_schema, OutputSchemaMode::Strict),
            StepSpec::new("s2".parse().unwrap()),
        ],
        SubagentBudget::unlimited(),
    )
    .unwrap();
    let schema_res = schema_executor
        .execute(&schema_spec, None, None, CancelSignal::never())
        .await
        .unwrap();
    assert_eq!(schema_res.status, StepStatus::Failed);
    assert_eq!(schema_res.steps[0].status, StepStatus::Failed);
    assert_eq!(schema_res.steps[1].status, StepStatus::Skipped);
}

#[test]
fn render_step_prompts_groups_many_steps_into_balanced_stages_and_preserves_lone_step() {
    let lone = render_step_prompts(&["  only step  ".to_owned()], true).unwrap();
    assert_eq!(lone, vec!["only step"]);

    // 5 steps -> 4 prompts with sizes [2, 1, 1, 1]
    let five: Vec<String> = (1..=5).map(|idx| format!("task {idx}")).collect();
    let grouped = render_step_prompts(&five, true).unwrap();
    assert_eq!(grouped.len(), 4);
    assert!(grouped[0].contains("Step 1/5:"));
    assert!(grouped[0].contains("Step 2/5:"));
    assert!(grouped[0].contains("step 3 will follow"));
    assert!(grouped[3].contains("Step 5/5:"));
    assert!(grouped[3].contains("Final stage."));
}

struct DelayingBatchRunner {
    in_flight: Arc<AtomicUsize>,
    max_observed: Arc<AtomicUsize>,
    delays_ms: Vec<u64>,
}

#[async_trait]
impl BatchTaskRunner for DelayingBatchRunner {
    async fn run_task(
        &self,
        request: BatchTaskExecutionRequest,
        cancel: CancelSignal,
    ) -> Result<BatchTaskTurnOutput, StructuredError> {
        let current = self.in_flight.fetch_add(1, Ordering::AcqRel) + 1;
        self.max_observed.fetch_max(current, Ordering::AcqRel);
        let delay = self.delays_ms.get(request.index).copied().unwrap_or(5);
        sleep(Duration::from_millis(delay)).await;
        self.in_flight.fetch_sub(1, Ordering::AcqRel);

        if cancel.is_cancelled() {
            return Err(StructuredError::Cancelled {
                reason: "cancelled mid-task".to_owned(),
            });
        }
        Ok(BatchTaskTurnOutput {
            text: format!("done:{}", request.prompt),
            output: Some(json!({
                "index": request.index,
                "context": request.context,
                "step": request.step_position.map(|(idx, _)| idx + 1),
            })),
        })
    }
}

#[tokio::test]
async fn batch_fanout_wake_each_notifies_parent_per_item_while_wake_all_batches_until_complete() {
    let clock = Arc::new(FixedClock::new(100));
    let runner = Arc::new(DelayingBatchRunner {
        in_flight: Arc::new(AtomicUsize::new(0)),
        max_observed: Arc::new(AtomicUsize::new(0)),
        // Index 2 finishes fastest, index 0 finishes last.
        delays_ms: vec![45, 25, 5],
    });
    let executor = BatchExecutor::new(runner, clock);

    let make_tasks = || {
        vec![
            BatchTaskSpec::prompt("slow-0".parse().unwrap()).with_name("worker-0".parse().unwrap()),
            BatchTaskSpec::prompt("mid-1".parse().unwrap()).with_name("worker-1".parse().unwrap()),
            BatchTaskSpec::prompt("fast-2".parse().unwrap()).with_name("worker-2".parse().unwrap()),
        ]
    };

    // WakePolicy::Each emits an ItemCompleted event per settled task before BatchCompleted.
    let each_spec = BatchLaunchSpec::new(make_tasks(), WakePolicy::Each, 3)
        .unwrap()
        .with_context("shared repo context")
        .unwrap();
    let (tx, mut rx) = mpsc::channel(8);
    let each_task = tokio::spawn({
        let exec = BatchExecutor::new(
            Arc::new(DelayingBatchRunner {
                in_flight: Arc::new(AtomicUsize::new(0)),
                max_observed: Arc::new(AtomicUsize::new(0)),
                delays_ms: vec![45, 25, 5],
            }),
            Arc::new(FixedClock::new(100)),
        );
        async move {
            exec.execute_with_wake_channel(each_spec, tx, CancelSignal::never())
                .await
        }
    });

    let mut each_events = Vec::new();
    while let Some(event) = rx.recv().await {
        each_events.push(event);
    }
    let each_report = each_task.await.unwrap().unwrap();
    assert_eq!(each_report.completed, 3);
    assert_eq!(each_events.len(), 4);
    assert!(matches!(each_events[0], BatchWakeEvent::ItemCompleted(_)));
    assert!(matches!(each_events[1], BatchWakeEvent::ItemCompleted(_)));
    assert!(matches!(each_events[2], BatchWakeEvent::ItemCompleted(_)));
    assert!(matches!(each_events[3], BatchWakeEvent::BatchCompleted(_)));
    // Outcomes in the report remain ordered by original task index 0..3.
    assert_eq!(
        each_report
            .outcomes
            .iter()
            .map(|item| item.index)
            .collect::<Vec<_>>(),
        vec![0, 1, 2]
    );

    // WakePolicy::All suppresses individual item wakes and sends only the final BatchCompleted.
    let all_spec = BatchLaunchSpec::new(make_tasks(), WakePolicy::All, 3).unwrap();
    let (all_report, all_events) = executor
        .execute(all_spec, CancelSignal::never())
        .await
        .unwrap();
    assert_eq!(all_report.completed, 3);
    assert_eq!(all_events.len(), 1);
    assert!(matches!(all_events[0], BatchWakeEvent::BatchCompleted(_)));
}

#[tokio::test]
async fn batch_fanout_enforces_max_concurrency_cap_and_supports_nested_steps_and_schemas() {
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_observed = Arc::new(AtomicUsize::new(0));
    let runner = Arc::new(DelayingBatchRunner {
        in_flight: Arc::clone(&in_flight),
        max_observed: Arc::clone(&max_observed),
        delays_ms: vec![20; 6],
    });
    let executor = BatchExecutor::new(runner, Arc::new(FixedClock::new(500)));

    let output_schema = OutputSchemaSpec::from_json_value(json!({
        "type": "object",
        "required": ["index"],
        "properties": { "index": { "type": "integer" } }
    }))
    .unwrap();

    let stepped = StepPipelineSpec::new(
        vec![
            StepSpec::new("stage a".parse().unwrap()),
            StepSpec::new("stage b".parse().unwrap()),
        ],
        SubagentBudget::unlimited(),
    )
    .unwrap();

    let mut tasks = Vec::new();
    tasks.push(
        BatchTaskSpec::steps(stepped)
            .with_output_schema(output_schema.clone(), OutputSchemaMode::Strict),
    );
    for idx in 1..6 {
        tasks.push(
            BatchTaskSpec::prompt(format!("item {idx}").parse().unwrap())
                .with_output_schema(output_schema.clone(), OutputSchemaMode::Strict),
        );
    }

    let spec = BatchLaunchSpec::new(tasks, WakePolicy::All, 2).unwrap();
    let (report, _) = executor.execute(spec, CancelSignal::never()).await.unwrap();
    assert_eq!(report.completed, 6);
    assert_eq!(report.failed, 0);
    assert!(
        max_observed.load(Ordering::Acquire) <= 2,
        "concurrency cap 2 exceeded: observed {}",
        max_observed.load(Ordering::Acquire)
    );
    assert_eq!(report.outcomes[0].steps.len(), 2);
    assert_eq!(report.outcomes[0].output.as_ref().unwrap()["step"], 2);
}

struct PendingFirstBatchRunner;

#[async_trait]
impl BatchTaskRunner for PendingFirstBatchRunner {
    async fn run_task(
        &self,
        request: BatchTaskExecutionRequest,
        _cancel: CancelSignal,
    ) -> Result<BatchTaskTurnOutput, StructuredError> {
        if request.index == 0 {
            std::future::pending::<()>().await;
        }
        Ok(BatchTaskTurnOutput {
            text: format!("done:{}", request.prompt),
            output: Some(json!({ "index": request.index })),
        })
    }
}

#[tokio::test]
async fn batch_fanout_enforces_request_and_wall_clock_budgets_and_cooperative_cancellation() {
    let runner = Arc::new(PendingFirstBatchRunner);
    let executor = BatchExecutor::new(runner, Arc::new(FixedClock::new(0)));

    let spec = BatchLaunchSpec::new(
        vec![
            // Task 0 pends forever -> wall-clock timeout 20ms fires deterministically.
            BatchTaskSpec::prompt("too-slow".parse().unwrap())
                .with_budget(SubagentBudget::with_limits(None, Some(20))),
            // 3 steps with hard request limit 2 -> BudgetExceeded on step 3.
            BatchTaskSpec::steps(
                StepPipelineSpec::new(
                    vec![
                        StepSpec::new("a".parse().unwrap()),
                        StepSpec::new("b".parse().unwrap()),
                        StepSpec::new("c".parse().unwrap()),
                    ],
                    SubagentBudget {
                        soft_request_budget: Some(1),
                        hard_request_limit: Some(2),
                        emit_wrap_up_notice: true,
                        max_runtime_ms: None,
                    },
                )
                .unwrap(),
            ),
        ],
        WakePolicy::All,
        2,
    )
    .unwrap();

    let (report, _) = executor.execute(spec, CancelSignal::never()).await.unwrap();
    assert_eq!(report.failed, 2);
    assert_eq!(report.outcomes[0].status, BatchItemStatus::BudgetExceeded);
    assert_eq!(
        report.outcomes[0].budget.exceeded,
        Some(BudgetExceededReason::WallClockExceeded {
            elapsed_ms: 20,
            limit_ms: 20,
        })
    );
    assert!(report.outcomes[0].budget.elapsed_ms >= 20);
    assert_eq!(report.outcomes[1].status, BatchItemStatus::BudgetExceeded);
    assert_eq!(
        report.outcomes[1].budget.exceeded,
        Some(BudgetExceededReason::RequestLimitExceeded { used: 3, limit: 2 })
    );

    // Pre-cancelled signal marks tasks Cancelled immediately.
    let (tx, sig) = CancelSignal::channel();
    tx.send(true).unwrap();
    let cancel_spec = BatchLaunchSpec::new(
        vec![BatchTaskSpec::prompt("never-runs".parse().unwrap())],
        WakePolicy::All,
        1,
    )
    .unwrap();
    let (cancel_report, _) = executor.execute(cancel_spec, sig).await.unwrap();
    assert_eq!(cancel_report.cancelled, 1);
    assert_eq!(cancel_report.outcomes[0].status, BatchItemStatus::Cancelled);
}

struct TrackingWorkPoolRunner {
    in_flight: Arc<AtomicUsize>,
    max_observed: Arc<AtomicUsize>,
    worker_ids_seen: Arc<Mutex<Vec<(String, u64)>>>,
    delay_ms: u64,
}

#[async_trait]
impl WorkPoolRunner for TrackingWorkPoolRunner {
    async fn run_item(
        &self,
        worker_id: &str,
        turn_index: u64,
        item_id: &WorkPoolItemId,
        task: &WorkPoolTask,
        _cancel: CancelSignal,
    ) -> Result<WorkPoolTurnOutput, StructuredError> {
        let active = self.in_flight.fetch_add(1, Ordering::AcqRel) + 1;
        self.max_observed.fetch_max(active, Ordering::AcqRel);
        self.worker_ids_seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((worker_id.to_owned(), turn_index));
        sleep(Duration::from_millis(self.delay_ms)).await;
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
        Ok(WorkPoolTurnOutput {
            text: format!("{worker_id} handled {item_id}"),
            output: Some(json!({
                "item": item_id.as_str(),
                "worker": worker_id,
                "prompt": task.prompt.as_str(),
            })),
        })
    }
}

#[tokio::test]
async fn workpool_enforces_worker_concurrency_cap_reuses_keep_alive_workers_and_drains_all_items() {
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_observed = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let runner = Arc::new(TrackingWorkPoolRunner {
        in_flight: Arc::clone(&in_flight),
        max_observed: Arc::clone(&max_observed),
        worker_ids_seen: Arc::clone(&seen),
        delay_ms: 15,
    });

    let config = WorkPoolConfig::new("audit", 3).unwrap();
    let pool = WorkPool::new(config, runner, Arc::new(FixedClock::new(1_000))).unwrap();
    assert_eq!(pool.name(), "audit");
    assert_eq!(pool.max_workers(), 3);

    let tasks: Vec<WorkPoolTask> = (1..=9)
        .map(|idx| WorkPoolTask::new(format!("check file {idx}").parse().unwrap()))
        .collect();
    let ids = pool.push(tasks).unwrap();
    assert_eq!(ids.len(), 9);
    assert_eq!(ids[0].as_str(), "audit#1");

    let report = pool.drain().await;
    assert_eq!(report.counts.completed, 9);
    assert_eq!(report.counts.failed, 0);
    assert_eq!(report.counts.queued, 0);
    assert_eq!(report.counts.running, 0);
    assert!(
        max_observed.load(Ordering::Acquire) <= 3,
        "workpool exceeded max_workers=3: observed {}",
        max_observed.load(Ordering::Acquire)
    );

    // Keep-alive mode reuses at most 3 workers across all 9 items.
    let distinct_workers: BTreeSet<String> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|(worker_id, _)| worker_id.clone())
        .collect();
    assert!(distinct_workers.len() <= 3, "{distinct_workers:?}");
    assert!(
        seen.lock().unwrap().iter().any(|(_, turn)| *turn >= 1),
        "expected keep-alive worker reuse across turns"
    );

    let peek = pool.peek();
    assert_eq!(peek.pending, 0);
    assert_eq!(peek.items.len(), 9);
}

#[tokio::test]
async fn workpool_fresh_worker_mode_spawns_distinct_workers_within_concurrency_cap() {
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_observed = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let runner = Arc::new(TrackingWorkPoolRunner {
        in_flight: Arc::clone(&in_flight),
        max_observed: Arc::clone(&max_observed),
        worker_ids_seen: Arc::clone(&seen),
        delay_ms: 15,
    });

    let mut config = WorkPoolConfig::new("fresh", 2).unwrap();
    config.fresh_workers = true;
    let pool = WorkPool::new(config, runner, Arc::new(FixedClock::new(2_000))).unwrap();

    let tasks: Vec<WorkPoolTask> = (1..=5)
        .map(|idx| WorkPoolTask::new(format!("isolated {idx}").parse().unwrap()))
        .collect();
    pool.push(tasks).unwrap();
    let report = pool.drain().await;

    assert_eq!(report.counts.completed, 5);
    assert!(max_observed.load(Ordering::Acquire) <= 2);
    let distinct_workers: BTreeSet<String> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|(worker_id, _)| worker_id.clone())
        .collect();
    assert_eq!(distinct_workers.len(), 5);
    assert!(seen.lock().unwrap().iter().all(|(_, turn)| *turn == 0));
}

struct GatedWorkPoolRunner {
    started: Arc<Notify>,
    release: Arc<Notify>,
}

#[async_trait]
impl WorkPoolRunner for GatedWorkPoolRunner {
    async fn run_item(
        &self,
        worker_id: &str,
        _turn_index: u64,
        item_id: &WorkPoolItemId,
        _task: &WorkPoolTask,
        _cancel: CancelSignal,
    ) -> Result<WorkPoolTurnOutput, StructuredError> {
        self.started.notify_one();
        self.release.notified().await;
        Ok(WorkPoolTurnOutput {
            text: format!("{worker_id} finished {item_id}"),
            output: Some(json!({ "item": item_id.as_str() })),
        })
    }
}

#[tokio::test]
async fn workpool_enforces_queue_cap_close_drops_queued_items_and_rejects_late_pushes() {
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let runner = Arc::new(GatedWorkPoolRunner {
        started: Arc::clone(&started),
        release: Arc::clone(&release),
    });
    let mut config = WorkPoolConfig::new("bounded", 1).unwrap();
    config.max_queue_len = 3;
    let pool = WorkPool::new(config, runner, Arc::new(FixedClock::new(0))).unwrap();

    // Pushing 4 items exceeds max_queue_len=3 fail-closed.
    let overflow: Vec<WorkPoolTask> = (1..=4)
        .map(|idx| WorkPoolTask::new(format!("task {idx}").parse().unwrap()))
        .collect();
    assert!(matches!(
        pool.push(overflow),
        Err(StructuredError::LimitReached { .. })
    ));

    let tasks: Vec<WorkPoolTask> = (1..=3)
        .map(|idx| WorkPoolTask::new(format!("task {idx}").parse().unwrap()))
        .collect();
    pool.push(tasks).unwrap();
    // Deterministically wait until the single worker is executing item #1, guaranteeing items
    // #2 and #3 remain queued when `close()` runs.
    started.notified().await;
    let dropped = pool.close();
    assert_eq!(dropped.len(), 2, "expected 2 queued items dropped on close");

    // Late push after close fails closed.
    assert!(matches!(
        pool.push(vec![WorkPoolTask::new("late".parse().unwrap())]),
        Err(StructuredError::Closed { .. })
    ));

    release.notify_waiters();
    let report = pool.drain().await;
    assert_eq!(report.counts.completed, 1);
    assert_eq!(report.counts.cancelled, 2);
    assert!(pool.status().closed);
}

#[test]
fn budget_tracker_emits_wrap_up_notice_at_soft_limit_and_stops_at_hard_and_runtime_caps() {
    let clock = Arc::new(FixedClock::new(1_000));
    let budget = SubagentBudget::with_limits(Some(2), Some(500));
    // Default hard limit for soft=2 is ceil(2 * 1.5) = 3.
    assert_eq!(budget.effective_hard_request_limit(), Some(3));

    let mut tracker =
        BudgetTracker::start(budget, Arc::clone(&clock) as Arc<dyn oms_sdk::Clock>).unwrap();
    assert_eq!(tracker.record_request(), BudgetDecision::Allow);
    assert!(matches!(
        tracker.record_request(),
        BudgetDecision::SoftLimitWrapUp {
            used: 2,
            soft_limit: 2,
            hard_limit: 3,
            ..
        }
    ));
    // Request #3 is the final allowed request (wrap-up notice already emitted once).
    assert_eq!(tracker.record_request(), BudgetDecision::Allow);
    // Request #4 exceeds hard limit 3.
    assert_eq!(
        tracker.record_request(),
        BudgetDecision::Exceeded(BudgetExceededReason::RequestLimitExceeded { used: 4, limit: 3 })
    );

    // Wall-clock expiry check via FixedClock.
    let mut rt_tracker = BudgetTracker::start(
        SubagentBudget::with_limits(None, Some(500)),
        Arc::clone(&clock) as Arc<dyn oms_sdk::Clock>,
    )
    .unwrap();
    assert_eq!(rt_tracker.check_runtime(), BudgetDecision::Allow);
    clock.advance_ms(500);
    assert_eq!(
        rt_tracker.check_runtime(),
        BudgetDecision::Exceeded(BudgetExceededReason::WallClockExceeded {
            elapsed_ms: 500,
            limit_ms: 500,
        })
    );
}

#[tokio::test]
async fn batch_fanout_intersects_step_pipeline_and_task_budgets_without_widening() {
    let executor = BatchExecutor::new(
        Arc::new(PendingFirstBatchRunner),
        Arc::new(FixedClock::new(0)),
    );

    // Item 0: pipeline has tight max_runtime_ms=20; task overrides only request budget (no runtime
    // cap). Intersection must preserve pipeline.budget.max_runtime_ms=20.
    let timed_pipeline = StepPipelineSpec::new(
        vec![StepSpec::new("hang".parse().unwrap())],
        SubagentBudget::with_limits(None, Some(20)),
    )
    .unwrap();
    let item_preserve_runtime = BatchTaskSpec::steps(timed_pipeline).with_budget(SubagentBudget {
        soft_request_budget: Some(5),
        hard_request_limit: Some(6),
        emit_wrap_up_notice: true,
        max_runtime_ms: None,
    });

    // Item 1: pipeline has tighter hard_request_limit=2; task asks for wider limit=6.
    // Intersection must keep tighter limit=2 and fail on step 3.
    let tight_req_pipeline = StepPipelineSpec::new(
        vec![
            StepSpec::new("s1".parse().unwrap()),
            StepSpec::new("s2".parse().unwrap()),
            StepSpec::new("s3".parse().unwrap()),
        ],
        SubagentBudget {
            soft_request_budget: Some(1),
            hard_request_limit: Some(2),
            emit_wrap_up_notice: true,
            max_runtime_ms: None,
        },
    )
    .unwrap();
    let item_keep_tight_req =
        BatchTaskSpec::steps(tight_req_pipeline).with_budget(SubagentBudget {
            soft_request_budget: Some(4),
            hard_request_limit: Some(6),
            emit_wrap_up_notice: true,
            max_runtime_ms: Some(5_000),
        });

    let spec = BatchLaunchSpec::new(
        vec![item_preserve_runtime, item_keep_tight_req],
        WakePolicy::All,
        2,
    )
    .unwrap();
    let (report, _) = executor.execute(spec, CancelSignal::never()).await.unwrap();
    assert_eq!(report.outcomes[0].status, BatchItemStatus::BudgetExceeded);
    assert_eq!(
        report.outcomes[0].budget.exceeded,
        Some(BudgetExceededReason::WallClockExceeded {
            elapsed_ms: 20,
            limit_ms: 20,
        })
    );
    assert_eq!(report.outcomes[1].status, BatchItemStatus::BudgetExceeded);
    assert_eq!(
        report.outcomes[1].budget.exceeded,
        Some(BudgetExceededReason::RequestLimitExceeded { used: 3, limit: 2 })
    );
}

struct PanickingWorkPoolRunner;

#[async_trait]
impl WorkPoolRunner for PanickingWorkPoolRunner {
    async fn run_item(
        &self,
        worker_id: &str,
        _turn_index: u64,
        item_id: &WorkPoolItemId,
        _task: &WorkPoolTask,
        _cancel: CancelSignal,
    ) -> Result<WorkPoolTurnOutput, StructuredError> {
        assert!(
            !item_id.as_str().ends_with("#1"),
            "simulated worker panic on item #1"
        );
        Ok(WorkPoolTurnOutput {
            text: format!("{worker_id} completed {item_id}"),
            output: Some(json!({ "ok": true })),
        })
    }
}

#[tokio::test]
async fn workpool_recovers_from_panicking_runner_without_deadlocking_drain() {
    let config = WorkPoolConfig::new("panic-pool", 1).unwrap();
    let pool = WorkPool::new(
        config,
        Arc::new(PanickingWorkPoolRunner),
        Arc::new(FixedClock::new(0)),
    )
    .unwrap();
    pool.push(vec![
        WorkPoolTask::new("item-1".parse().unwrap()),
        WorkPoolTask::new("item-2".parse().unwrap()),
        WorkPoolTask::new("item-3".parse().unwrap()),
    ])
    .unwrap();

    let report = tokio::time::timeout(Duration::from_secs(5), pool.drain())
        .await
        .expect("workpool drain must not deadlock after worker panic");
    assert_eq!(report.counts.failed, 1);
    assert_eq!(report.counts.completed, 2);
    assert_eq!(report.counts.running, 0);
    assert_eq!(report.counts.queued, 0);
    assert_eq!(report.results[0].status, WorkPoolItemStatus::Failed);
    assert!(
        report.results[0]
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("panicked")
    );
}

struct PanickingBatchRunner;

#[async_trait]
impl BatchTaskRunner for PanickingBatchRunner {
    async fn run_task(
        &self,
        request: BatchTaskExecutionRequest,
        _cancel: CancelSignal,
    ) -> Result<BatchTaskTurnOutput, StructuredError> {
        assert!(request.index != 0, "simulated batch runner panic");
        Ok(BatchTaskTurnOutput {
            text: "ok".to_owned(),
            output: Some(json!({ "ok": true })),
        })
    }
}

#[tokio::test]
async fn batch_fanout_classifies_panicking_task_as_failed_and_preserves_member_name() {
    let executor = BatchExecutor::new(Arc::new(PanickingBatchRunner), Arc::new(FixedClock::new(0)));
    let spec = BatchLaunchSpec::new(
        vec![
            BatchTaskSpec::prompt("boom".parse().unwrap()).with_name("panicker".parse().unwrap()),
            BatchTaskSpec::prompt("ok".parse().unwrap()).with_name("survivor".parse().unwrap()),
        ],
        WakePolicy::Each,
        2,
    )
    .unwrap();

    let (report, events) = executor.execute(spec, CancelSignal::never()).await.unwrap();
    assert_eq!(report.failed, 1);
    assert_eq!(report.cancelled, 0);
    assert_eq!(report.completed, 1);
    assert_eq!(report.outcomes[0].status, BatchItemStatus::Failed);
    assert_eq!(
        report.outcomes[0]
            .name
            .as_ref()
            .map(oms_mesh::address::MemberId::as_str),
        Some("panicker")
    );
    assert_eq!(report.outcomes[1].status, BatchItemStatus::Completed);
    // Two ItemCompleted events + final BatchCompleted event.
    assert_eq!(events.len(), 3);
}

struct PendingStepRunner;

#[async_trait]
impl StepRunner for PendingStepRunner {
    async fn run_step(
        &self,
        _request: StepExecutionRequest,
        _cancel: CancelSignal,
    ) -> Result<StepTurnOutput, StructuredError> {
        std::future::pending::<Result<StepTurnOutput, StructuredError>>().await
    }
}

#[tokio::test]
async fn step_pipeline_rejects_invalid_resume_progress_and_records_wall_clock_timeout_snapshot() {
    let clock = Arc::new(FixedClock::new(0));
    let executor = StepPipelineExecutor::new(Arc::new(PendingStepRunner), clock);
    let spec = StepPipelineSpec::new(
        vec![
            StepSpec::new("step one".parse().unwrap()),
            StepSpec::new("step two".parse().unwrap()),
        ],
        SubagentBudget::with_limits(None, Some(20)),
    )
    .unwrap();

    // Out-of-range completed_steps must fail closed instead of clamping.
    let bad_count = StepProgress {
        prompts: vec!["step one".to_owned(), "step two".to_owned()],
        completed_steps: 3,
    };
    assert!(matches!(
        executor
            .execute(&spec, Some(&bad_count), None, CancelSignal::never())
            .await,
        Err(StructuredError::Invalid { .. })
    ));

    // Mismatched prompts must fail closed.
    let bad_prompts = StepProgress {
        prompts: vec!["different".to_owned(), "step two".to_owned()],
        completed_steps: 1,
    };
    assert!(matches!(
        executor
            .execute(&spec, Some(&bad_prompts), None, CancelSignal::never())
            .await,
        Err(StructuredError::Invalid {
            field: "resume_from.prompts",
            ..
        })
    ));

    // Wall-clock timeout populates BudgetSnapshot.exceeded even under FixedClock.
    let timed_out = executor
        .execute(&spec, None, None, CancelSignal::never())
        .await
        .unwrap();
    assert_eq!(timed_out.status, StepStatus::BudgetExceeded);
    assert_eq!(
        timed_out.budget.exceeded,
        Some(BudgetExceededReason::WallClockExceeded {
            elapsed_ms: 20,
            limit_ms: 20,
        })
    );
    assert!(timed_out.budget.elapsed_ms >= 20);
}

#[test]
fn render_step_prompts_enforces_max_step_text_bytes_per_step() {
    let at_limit = "a".repeat(MAX_STEP_TEXT_BYTES);
    let over_limit = "a".repeat(MAX_STEP_TEXT_BYTES + 1);
    let padded_over_limit = format!("{}   ", "b".repeat(MAX_STEP_TEXT_BYTES));

    assert_eq!(
        render_step_prompts(std::slice::from_ref(&at_limit), true)
            .unwrap()
            .len(),
        1
    );
    assert!(matches!(
        render_step_prompts(std::slice::from_ref(&over_limit), true),
        Err(StructuredError::TooLarge {
            limit: MAX_STEP_TEXT_BYTES,
            ..
        })
    ));
    assert!(matches!(
        render_step_prompts(&[padded_over_limit], false),
        Err(StructuredError::TooLarge {
            limit: MAX_STEP_TEXT_BYTES,
            ..
        })
    ));
    assert!(matches!(
        render_step_prompts(&["ok step".to_owned(), over_limit], true),
        Err(StructuredError::TooLarge {
            limit: MAX_STEP_TEXT_BYTES,
            ..
        })
    ));
}

#[test]
fn workpool_item_id_validates_format_and_bounds_on_deserialization() {
    let valid: WorkPoolItemId = serde_json::from_str("\"audit_pool-1#42\"").unwrap();
    assert_eq!(valid.as_str(), "audit_pool-1#42");
    assert_eq!(
        serde_json::to_string(&valid).unwrap(),
        "\"audit_pool-1#42\""
    );

    let max_name_item = format!("{}#1", "a".repeat(MAX_WORKPOOL_NAME_BYTES));
    let roundtrip: WorkPoolItemId =
        serde_json::from_str(&serde_json::to_string(&max_name_item).unwrap()).unwrap();
    assert_eq!(roundtrip.as_str(), max_name_item);

    let too_long_pool = format!("{}#1", "a".repeat(MAX_WORKPOOL_NAME_BYTES + 1));
    let too_long_seq = format!("pool#{}", "9".repeat(65));
    let oversized_plain = "x".repeat(MAX_WORKPOOL_NAME_BYTES + 1);
    let invalid_inputs = [
        "",
        "   ",
        " audit#1",
        "audit#1 ",
        "audit #1",
        "audit#1\n",
        "audit#1\u{0000}",
        "\u{001b}[31maudit#1",
        "audit#0",
        "audit#01",
        "audit#abc",
        "audit#",
        "#1",
        "no-hash",
        "bad/pool#1",
        &too_long_pool,
        &too_long_seq,
        &oversized_plain,
    ];
    for raw in invalid_inputs {
        let json_raw = serde_json::to_string(raw).unwrap();
        assert!(
            serde_json::from_str::<WorkPoolItemId>(&json_raw).is_err(),
            "expected WorkPoolItemId deserialization to reject {raw:?}"
        );
    }
}
