//! Batch subagent fan-out (`BatchLaunchSpec`) with `WakePolicy::{Each, All}`, bounded
//! concurrency, per-task `steps[]`, `outputSchema` validation, and per-task budgets.

use std::{collections::BTreeSet, fmt, str::FromStr, sync::Arc, time::Duration};

use async_trait::async_trait;
use oms_sdk::{CancelSignal, Clock};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Semaphore, mpsc};

use crate::{
    address::MemberId,
    profiles::AgentProfileName,
    structured::{
        BudgetDecision, BudgetSnapshot, BudgetTracker, OutputSchemaMode, OutputSchemaSpec,
        StepExecutionRequest, StepOutcome, StepPipelineExecutor, StepPipelineSpec, StepRunner,
        StepStatus, StepTurnOutput, StructuredError, SubagentBudget, sanitize_and_redact,
    },
    text::Body,
};

/// Maximum tasks permitted in a single [`BatchLaunchSpec`] (`CS-37`).
pub const MAX_BATCH_TASKS: usize = 64;
/// Maximum concurrent subagents permitted inside one batch execution (`CS-37`).
pub const MAX_BATCH_CONCURRENCY: usize = 32;
/// Maximum UTF-8 byte length of shared batch context (`CS-37`).
pub const MAX_BATCH_CONTEXT_BYTES: usize = 64 * 1024;

/// Controls when the parent session is woken as tasks in a batch settle.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WakePolicy {
    /// Wake the parent as soon as each individual subagent completes, plus once at batch end.
    Each,
    /// Suppress per-item wakes and wake the parent once after every task in the batch settles.
    #[default]
    All,
}

impl WakePolicy {
    /// Canonical lowercase label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Each => "each",
            Self::All => "all",
        }
    }
}

impl fmt::Display for WakePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WakePolicy {
    type Err = StructuredError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "each" => Ok(Self::Each),
            "all" => Ok(Self::All),
            other => Err(StructuredError::invalid(
                "wake",
                format!("unknown wake policy `{other}`; expected `each` or `all`"),
            )),
        }
    }
}

/// Work payload of a single task within a [`BatchLaunchSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BatchTaskInput {
    /// Single-prompt task execution.
    Prompt { task: Body },
    /// Multi-step sequential pipeline execution (`steps[]`).
    Steps { pipeline: StepPipelineSpec },
}

/// Specification of one subagent task inside a [`BatchLaunchSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchTaskSpec {
    /// Optional explicit member name for this spawned subagent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<MemberId>,
    /// Optional specialist profile name (`scout`, `reviewer`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<AgentProfileName>,
    /// Prompt or sequential `steps[]` input.
    pub input: BatchTaskInput,
    /// Optional structured output schema enforced on this task's terminal output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<OutputSchemaSpec>,
    /// Strict rejection vs permissive override for `output_schema`.
    #[serde(default)]
    pub schema_mode: OutputSchemaMode,
    /// Per-subagent request-count and wall-clock runtime budget.
    #[serde(default)]
    pub budget: SubagentBudget,
    /// Optional per-item override of the parent batch's [`WakePolicy`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_override: Option<WakePolicy>,
}

impl BatchTaskSpec {
    /// Construct a single-prompt [`BatchTaskSpec`].
    pub fn prompt(task: Body) -> Self {
        Self {
            name: None,
            profile: None,
            input: BatchTaskInput::Prompt { task },
            output_schema: None,
            schema_mode: OutputSchemaMode::Strict,
            budget: SubagentBudget::unlimited(),
            wake_override: None,
        }
    }

    /// Construct a multi-step [`BatchTaskSpec`] from a [`StepPipelineSpec`].
    pub fn steps(pipeline: StepPipelineSpec) -> Self {
        let budget = pipeline.budget;
        Self {
            name: None,
            profile: None,
            input: BatchTaskInput::Steps { pipeline },
            output_schema: None,
            schema_mode: OutputSchemaMode::Strict,
            budget,
            wake_override: None,
        }
    }

    /// Assign an explicit [`MemberId`] to this task.
    pub fn with_name(mut self, name: MemberId) -> Self {
        self.name = Some(name);
        self
    }

    /// Assign an [`AgentProfileName`] to this task.
    pub fn with_profile(mut self, profile: AgentProfileName) -> Self {
        self.profile = Some(profile);
        self
    }

    /// Attach an [`OutputSchemaSpec`] and [`OutputSchemaMode`].
    pub fn with_output_schema(mut self, schema: OutputSchemaSpec, mode: OutputSchemaMode) -> Self {
        self.output_schema = Some(schema);
        self.schema_mode = mode;
        self
    }

    /// Attach a [`SubagentBudget`].
    pub fn with_budget(mut self, budget: SubagentBudget) -> Self {
        self.budget = budget;
        self
    }

    /// Override the batch's [`WakePolicy`] for this task.
    pub fn with_wake_override(mut self, wake: WakePolicy) -> Self {
        self.wake_override = Some(wake);
        self
    }
}

/// Validated fan-out specification launching N subagents under bounded concurrency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchLaunchSpec {
    /// Optional shared context prepended/supplied to every task in the batch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    /// Parent notification policy (`Each` vs `All`).
    #[serde(default)]
    pub wake: WakePolicy,
    /// Maximum concurrent tasks running simultaneously (`1..=MAX_BATCH_CONCURRENCY`).
    pub max_concurrency: usize,
    /// Bounded list of tasks (`1..=MAX_BATCH_TASKS`).
    pub tasks: Vec<BatchTaskSpec>,
}

impl BatchLaunchSpec {
    /// Validate and construct a [`BatchLaunchSpec`].
    pub fn new(
        tasks: Vec<BatchTaskSpec>,
        wake: WakePolicy,
        max_concurrency: usize,
    ) -> Result<Self, StructuredError> {
        let spec = Self {
            context: None,
            wake,
            max_concurrency,
            tasks,
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Attach shared context to this batch and validate its byte bound.
    pub fn with_context(mut self, context: impl Into<String>) -> Result<Self, StructuredError> {
        let text = context.into();
        if text.len() > MAX_BATCH_CONTEXT_BYTES {
            return Err(StructuredError::TooLarge {
                what: "batch context",
                size: text.len(),
                limit: MAX_BATCH_CONTEXT_BYTES,
            });
        }
        self.context = Some(text);
        Ok(self)
    }

    /// Validate task bounds, concurrency bounds, unique names, budgets, and step specs (`CS-34`, `CS-37`).
    pub fn validate(&self) -> Result<(), StructuredError> {
        if let Some(ctx) = &self.context {
            if ctx.len() > MAX_BATCH_CONTEXT_BYTES {
                return Err(StructuredError::TooLarge {
                    what: "batch context",
                    size: ctx.len(),
                    limit: MAX_BATCH_CONTEXT_BYTES,
                });
            }
        }
        if self.tasks.is_empty() {
            return Err(StructuredError::invalid(
                "tasks",
                "batch must contain at least one task",
            ));
        }
        if self.tasks.len() > MAX_BATCH_TASKS {
            return Err(StructuredError::LimitReached {
                what: "batch tasks",
                limit: MAX_BATCH_TASKS,
            });
        }
        if self.max_concurrency == 0 || self.max_concurrency > MAX_BATCH_CONCURRENCY {
            return Err(StructuredError::invalid(
                "max_concurrency",
                format!("must be in 1..={MAX_BATCH_CONCURRENCY}"),
            ));
        }
        let mut seen_names = BTreeSet::new();
        for task in &self.tasks {
            task.budget.validate()?;
            if let BatchTaskInput::Steps { pipeline } = &task.input {
                pipeline.validate()?;
            }
            if let Some(name) = &task.name {
                let lowered = name.as_str().to_ascii_lowercase();
                if !seen_names.insert(lowered) {
                    return Err(StructuredError::invalid(
                        "tasks.name",
                        format!("duplicate batch task member name `{name}`"),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Terminal classification for a single batch item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchItemStatus {
    Completed,
    Failed,
    SchemaViolation,
    BudgetExceeded,
    Cancelled,
}

/// Execution request supplied to [`BatchTaskRunner::run_task`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatchTaskExecutionRequest {
    /// 0-based index of the item within [`BatchLaunchSpec::tasks`].
    pub index: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<MemberId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<AgentProfileName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    /// Prompt text for this single task or step stage.
    pub prompt: String,
    /// Optional step index when running a `steps[]` task (`Some((step_index, total_steps))`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_position: Option<(usize, usize)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<OutputSchemaSpec>,
    pub schema_mode: OutputSchemaMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrap_up_notice: Option<String>,
}

/// Output produced by [`BatchTaskRunner::run_task`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatchTaskTurnOutput {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<Value>,
}

/// Outcome of one task inside [`BatchExecutionReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatchItemOutcome {
    pub index: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<MemberId>,
    pub status: BatchItemStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<Value>,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub steps: Vec<StepOutcome>,
    pub duration_ms: u64,
    pub budget: BudgetSnapshot,
}

/// Aggregate summary returned when every task in a [`BatchLaunchSpec`] settles.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatchExecutionReport {
    pub wake: WakePolicy,
    pub total: usize,
    pub completed: usize,
    pub failed: usize,
    pub cancelled: usize,
    /// Outcomes ordered by original task index `0..total`.
    pub outcomes: Vec<BatchItemOutcome>,
}

/// Wake notifications emitted to the parent session during batch execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum BatchWakeEvent {
    /// Emitted immediately upon item completion when `WakePolicy::Each` applies to that item.
    ItemCompleted(BatchItemOutcome),
    /// Emitted once after every item in the batch has settled.
    BatchCompleted(BatchExecutionReport),
}

/// Async task runner plugged into [`BatchExecutor`].
#[async_trait]
pub trait BatchTaskRunner: Send + Sync {
    /// Execute a single batch task (or one step of a stepped task).
    async fn run_task(
        &self,
        request: BatchTaskExecutionRequest,
        cancel: CancelSignal,
    ) -> Result<BatchTaskTurnOutput, StructuredError>;
}

/// Adapter bridging [`BatchTaskRunner`] to [`StepRunner`] for `BatchTaskInput::Steps`.
struct BatchStepAdapter {
    runner: Arc<dyn BatchTaskRunner>,
    index: usize,
    name: Option<MemberId>,
    profile: Option<AgentProfileName>,
    context: Option<String>,
}

#[async_trait]
impl StepRunner for BatchStepAdapter {
    async fn run_step(
        &self,
        request: StepExecutionRequest,
        cancel: CancelSignal,
    ) -> Result<StepTurnOutput, StructuredError> {
        let prompt = if request.previous_reports.is_empty() {
            request.prompt
        } else {
            let prior = request
                .previous_reports
                .iter()
                .map(|rep| {
                    format!(
                        "[Step {}/{}] {}",
                        rep.step_index.saturating_add(1),
                        rep.total_steps,
                        rep.summary
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            format!("Prior step deliverables:\n{prior}\n\n{}", request.prompt)
        };
        let out = self
            .runner
            .run_task(
                BatchTaskExecutionRequest {
                    index: self.index,
                    name: self.name.clone(),
                    profile: self.profile.clone(),
                    context: self.context.clone(),
                    prompt,
                    step_position: Some((request.step_index, request.total_steps)),
                    output_schema: request.output_schema,
                    schema_mode: request.schema_mode,
                    wrap_up_notice: request.wrap_up_notice,
                },
                cancel,
            )
            .await?;
        Ok(StepTurnOutput {
            text: out.text,
            output: out.output,
        })
    }
}

/// Bounded-concurrency fan-out executor for [`BatchLaunchSpec`].
pub struct BatchExecutor {
    runner: Arc<dyn BatchTaskRunner>,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for BatchExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchExecutor").finish_non_exhaustive()
    }
}

impl BatchExecutor {
    /// Construct a [`BatchExecutor`] backed by `runner` and `clock`.
    pub fn new(runner: Arc<dyn BatchTaskRunner>, clock: Arc<dyn Clock>) -> Self {
        Self { runner, clock }
    }

    /// Execute `spec`, streaming [`BatchWakeEvent`]s to `wake_tx` according to [`WakePolicy`].
    pub async fn execute_with_wake_channel(
        &self,
        spec: BatchLaunchSpec,
        wake_tx: mpsc::Sender<BatchWakeEvent>,
        cancel: CancelSignal,
    ) -> Result<BatchExecutionReport, StructuredError> {
        spec.validate()?;
        let semaphore = Arc::new(Semaphore::new(spec.max_concurrency));
        let total = spec.tasks.len();
        let batch_wake = spec.wake;
        let shared_context = spec.context.clone();

        let (result_tx, mut result_rx) = mpsc::channel::<(WakePolicy, BatchItemOutcome)>(total);
        let mut handles = Vec::with_capacity(total);

        for (index, task) in spec.tasks.into_iter().enumerate() {
            let permit_sem = Arc::clone(&semaphore);
            let runner = Arc::clone(&self.runner);
            let clock = Arc::clone(&self.clock);
            let context = shared_context.clone();
            let cancel_sig = cancel.clone();
            let tx = result_tx.clone();
            let effective_wake = task.wake_override.unwrap_or(batch_wake);
            let task_name = task.name.clone();
            let task_budget = task.budget;
            let panic_name = task.name.clone();

            let handle = tokio::spawn(async move {
                let mut guard = BatchTaskPanicGuard {
                    index,
                    name: panic_name,
                    budget: task_budget,
                    clock: Arc::clone(&clock),
                    started_ms: clock.now_unix_ms(),
                    wake: effective_wake,
                    tx: tx.clone(),
                    disarmed: false,
                };
                let outcome = match permit_sem.acquire_owned().await {
                    Ok(_permit) => {
                        run_single_batch_item(index, task, context, runner, clock, cancel_sig).await
                    }
                    Err(_) => cancelled_outcome(index, task.name, task.budget, &clock),
                };
                guard.disarmed = true;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "receiver is owned by execute_with_wake_channel until all tasks finish"
                )]
                let _ = tx.send((effective_wake, outcome)).await;
            });
            handles.push((task_name, task_budget, effective_wake, handle));
        }
        drop(result_tx);

        let mut indexed: Vec<Option<BatchItemOutcome>> = vec![None; total];
        while let Some((item_wake, outcome)) = result_rx.recv().await {
            if item_wake == WakePolicy::Each {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "wake subscriber may have dropped while batch finishes"
                )]
                let _ = wake_tx
                    .send(BatchWakeEvent::ItemCompleted(outcome.clone()))
                    .await;
            }
            if let Some(slot) = indexed.get_mut(outcome.index) {
                *slot = Some(outcome);
            }
        }

        let mut fallback_meta = Vec::with_capacity(total);
        for (idx, (task_name, task_budget, item_wake, handle)) in handles.into_iter().enumerate() {
            let panicked = match handle.await {
                Ok(()) => false,
                Err(join_err) => join_err.is_panic(),
            };
            fallback_meta.push((idx, task_name, task_budget, item_wake, panicked));
        }

        let mut outcomes = Vec::with_capacity(total);
        let mut completed = 0_usize;
        let mut failed = 0_usize;
        let mut cancelled = 0_usize;
        for (maybe_outcome, (idx, task_name, task_budget, item_wake, panicked)) in
            indexed.into_iter().zip(fallback_meta)
        {
            let outcome = if let Some(existing) = maybe_outcome {
                existing
            } else {
                let synthesized = if panicked {
                    panicked_outcome(idx, task_name, task_budget, &self.clock, 0)
                } else {
                    cancelled_outcome(idx, task_name, task_budget, &self.clock)
                };
                if item_wake == WakePolicy::Each {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "wake subscriber may have dropped while batch finishes"
                    )]
                    let _ = wake_tx
                        .send(BatchWakeEvent::ItemCompleted(synthesized.clone()))
                        .await;
                }
                synthesized
            };
            match outcome.status {
                BatchItemStatus::Completed => completed = completed.saturating_add(1),
                BatchItemStatus::Cancelled => cancelled = cancelled.saturating_add(1),
                BatchItemStatus::Failed
                | BatchItemStatus::SchemaViolation
                | BatchItemStatus::BudgetExceeded => failed = failed.saturating_add(1),
            }
            outcomes.push(outcome);
        }

        let report = BatchExecutionReport {
            wake: batch_wake,
            total,
            completed,
            failed,
            cancelled,
            outcomes,
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "wake subscriber may have dropped before final report"
        )]
        let _ = wake_tx
            .send(BatchWakeEvent::BatchCompleted(report.clone()))
            .await;
        Ok(report)
    }

    /// Execute `spec` and return both the aggregate [`BatchExecutionReport`] and all emitted
    /// [`BatchWakeEvent`]s in delivery order.
    pub async fn execute(
        &self,
        spec: BatchLaunchSpec,
        cancel: CancelSignal,
    ) -> Result<(BatchExecutionReport, Vec<BatchWakeEvent>), StructuredError> {
        let cap = spec.tasks.len().saturating_add(2);
        let (tx, mut rx) = mpsc::channel(cap);
        let report = self.execute_with_wake_channel(spec, tx, cancel).await?;
        let mut events = Vec::new();
        while let Some(event) = rx.recv().await {
            events.push(event);
        }
        Ok((report, events))
    }
}

async fn run_single_batch_item(
    index: usize,
    task: BatchTaskSpec,
    context: Option<String>,
    runner: Arc<dyn BatchTaskRunner>,
    clock: Arc<dyn Clock>,
    cancel: CancelSignal,
) -> BatchItemOutcome {
    let start_ms = clock.now_unix_ms();
    if cancel.is_cancelled() {
        return cancelled_outcome(index, task.name, task.budget, &clock);
    }

    match task.input {
        BatchTaskInput::Steps { mut pipeline } => {
            // Intersect item-level and pipeline-level budgets so limits only tighten.
            pipeline.budget = pipeline.budget.intersect(task.budget);
            let adapter = Arc::new(BatchStepAdapter {
                runner,
                index,
                name: task.name.clone(),
                profile: task.profile.clone(),
                context,
            });
            let executor = StepPipelineExecutor::new(adapter, Arc::clone(&clock));
            match executor.execute(&pipeline, None, None, cancel).await {
                Ok(res) => {
                    let duration_ms = clock.now_unix_ms().saturating_sub(start_ms);
                    let mut status = match res.status {
                        StepStatus::Completed => BatchItemStatus::Completed,
                        StepStatus::BudgetExceeded => BatchItemStatus::BudgetExceeded,
                        StepStatus::Cancelled => BatchItemStatus::Cancelled,
                        StepStatus::Failed | StepStatus::Skipped => BatchItemStatus::Failed,
                    };
                    let mut error = res.steps.iter().find_map(|step| step.error.clone());
                    if status == BatchItemStatus::Completed {
                        if let Some(schema) = &task.output_schema {
                            let val = res.final_output.as_ref().unwrap_or(&Value::Null);
                            let check = schema.validate(val);
                            if !check.is_valid() && task.schema_mode == OutputSchemaMode::Strict {
                                status = BatchItemStatus::SchemaViolation;
                                error = Some(format!(
                                    "pipeline final output violated outputSchema: {}",
                                    check.format_issues()
                                ));
                            }
                        }
                    }
                    BatchItemOutcome {
                        index,
                        name: task.name,
                        status,
                        output: res.final_output,
                        text: res.final_text,
                        error,
                        steps: res.steps,
                        duration_ms,
                        budget: res.budget,
                    }
                }
                Err(error) => {
                    let duration_ms = clock.now_unix_ms().saturating_sub(start_ms);
                    let snapshot = BudgetTracker::start(task.budget, Arc::clone(&clock))
                        .map_or_else(|_| empty_budget_snapshot(start_ms), |tr| tr.snapshot());
                    BatchItemOutcome {
                        index,
                        name: task.name,
                        status: BatchItemStatus::Failed,
                        output: None,
                        text: String::new(),
                        error: Some(sanitize_and_redact(&error.to_string(), 512)),
                        steps: Vec::new(),
                        duration_ms,
                        budget: snapshot,
                    }
                }
            }
        }
        BatchTaskInput::Prompt { task: prompt_body } => {
            let mut tracker = match BudgetTracker::start(task.budget, Arc::clone(&clock)) {
                Ok(tr) => tr,
                Err(error) => {
                    return BatchItemOutcome {
                        index,
                        name: task.name,
                        status: BatchItemStatus::Failed,
                        output: None,
                        text: String::new(),
                        error: Some(error.to_string()),
                        steps: Vec::new(),
                        duration_ms: 0,
                        budget: empty_budget_snapshot(start_ms),
                    };
                }
            };

            let wrap_up_notice = match tracker.record_request() {
                BudgetDecision::Allow => None,
                BudgetDecision::SoftLimitWrapUp { notice, .. } => Some(notice),
                BudgetDecision::Exceeded(reason) => {
                    return BatchItemOutcome {
                        index,
                        name: task.name,
                        status: BatchItemStatus::BudgetExceeded,
                        output: None,
                        text: String::new(),
                        error: Some(reason.to_string()),
                        steps: Vec::new(),
                        duration_ms: clock.now_unix_ms().saturating_sub(start_ms),
                        budget: tracker.snapshot(),
                    };
                }
            };

            let req = BatchTaskExecutionRequest {
                index,
                name: task.name.clone(),
                profile: task.profile.clone(),
                context,
                prompt: prompt_body.as_str().to_owned(),
                step_position: None,
                output_schema: task.output_schema.clone(),
                schema_mode: task.schema_mode,
                wrap_up_notice,
            };

            let run_result = if let Some(remaining_ms) = tracker.remaining_runtime_ms() {
                match tokio::time::timeout(
                    Duration::from_millis(remaining_ms),
                    runner.run_task(req, cancel),
                )
                .await
                {
                    Ok(res) => res,
                    Err(_) => Err(StructuredError::BudgetExceeded {
                        reason: tracker.record_wall_clock_timeout(),
                    }),
                }
            } else {
                runner.run_task(req, cancel).await
            };

            let duration_ms = clock.now_unix_ms().saturating_sub(start_ms);
            if let BudgetDecision::Exceeded(reason) = tracker.check_runtime() {
                return BatchItemOutcome {
                    index,
                    name: task.name,
                    status: BatchItemStatus::BudgetExceeded,
                    output: None,
                    text: String::new(),
                    error: Some(reason.to_string()),
                    steps: Vec::new(),
                    duration_ms,
                    budget: tracker.snapshot(),
                };
            }

            match run_result {
                Ok(turn) => {
                    if let Some(schema) = &task.output_schema {
                        let val = turn.output.as_ref().unwrap_or(&Value::Null);
                        let check = schema.validate(val);
                        if !check.is_valid() && task.schema_mode == OutputSchemaMode::Strict {
                            return BatchItemOutcome {
                                index,
                                name: task.name,
                                status: BatchItemStatus::SchemaViolation,
                                output: turn.output,
                                text: sanitize_and_redact(&turn.text, 2048),
                                error: Some(format!(
                                    "output violated outputSchema: {}",
                                    check.format_issues()
                                )),
                                steps: Vec::new(),
                                duration_ms,
                                budget: tracker.snapshot(),
                            };
                        }
                    }
                    BatchItemOutcome {
                        index,
                        name: task.name,
                        status: BatchItemStatus::Completed,
                        output: turn.output,
                        text: sanitize_and_redact(&turn.text, 4096),
                        error: None,
                        steps: Vec::new(),
                        duration_ms,
                        budget: tracker.snapshot(),
                    }
                }
                Err(StructuredError::Cancelled { reason }) => BatchItemOutcome {
                    index,
                    name: task.name,
                    status: BatchItemStatus::Cancelled,
                    output: None,
                    text: String::new(),
                    error: Some(sanitize_and_redact(&reason, 512)),
                    steps: Vec::new(),
                    duration_ms,
                    budget: tracker.snapshot(),
                },
                Err(StructuredError::BudgetExceeded { reason }) => {
                    tracker.record_exceeded(reason.clone());
                    BatchItemOutcome {
                        index,
                        name: task.name,
                        status: BatchItemStatus::BudgetExceeded,
                        output: None,
                        text: String::new(),
                        error: Some(reason.to_string()),
                        steps: Vec::new(),
                        duration_ms,
                        budget: tracker.snapshot(),
                    }
                }
                Err(error) => BatchItemOutcome {
                    index,
                    name: task.name,
                    status: BatchItemStatus::Failed,
                    output: None,
                    text: String::new(),
                    error: Some(sanitize_and_redact(&error.to_string(), 512)),
                    steps: Vec::new(),
                    duration_ms,
                    budget: tracker.snapshot(),
                },
            }
        }
    }
}

struct BatchTaskPanicGuard {
    index: usize,
    name: Option<MemberId>,
    budget: SubagentBudget,
    clock: Arc<dyn Clock>,
    started_ms: u64,
    wake: WakePolicy,
    tx: mpsc::Sender<(WakePolicy, BatchItemOutcome)>,
    disarmed: bool,
}

impl Drop for BatchTaskPanicGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        let duration_ms = self.clock.now_unix_ms().saturating_sub(self.started_ms);
        let outcome = panicked_outcome(
            self.index,
            self.name.take(),
            self.budget,
            &self.clock,
            duration_ms,
        );
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort panic delivery; channel has one slot per task"
        )]
        let _ = self.tx.try_send((self.wake, outcome));
    }
}

fn panicked_outcome(
    index: usize,
    name: Option<MemberId>,
    budget: SubagentBudget,
    clock: &Arc<dyn Clock>,
    duration_ms: u64,
) -> BatchItemOutcome {
    let now_ms = clock.now_unix_ms();
    let snapshot = BudgetTracker::start(budget, Arc::clone(clock))
        .map_or_else(|_| empty_budget_snapshot(now_ms), |tr| tr.snapshot());
    BatchItemOutcome {
        index,
        name,
        status: BatchItemStatus::Failed,
        output: None,
        text: String::new(),
        error: Some("batch task panicked during execution".to_owned()),
        steps: Vec::new(),
        duration_ms,
        budget: snapshot,
    }
}

fn cancelled_outcome(
    index: usize,
    name: Option<MemberId>,
    budget: SubagentBudget,
    clock: &Arc<dyn Clock>,
) -> BatchItemOutcome {
    let now_ms = clock.now_unix_ms();
    let snapshot = BudgetTracker::start(budget, Arc::clone(clock))
        .map_or_else(|_| empty_budget_snapshot(now_ms), |tr| tr.snapshot());
    BatchItemOutcome {
        index,
        name,
        status: BatchItemStatus::Cancelled,
        output: None,
        text: String::new(),
        error: Some("cancelled".to_owned()),
        steps: Vec::new(),
        duration_ms: 0,
        budget: snapshot,
    }
}

fn empty_budget_snapshot(started_at_ms: u64) -> BudgetSnapshot {
    BudgetSnapshot {
        started_at_ms,
        elapsed_ms: 0,
        requests_used: 0,
        soft_request_budget: None,
        hard_request_limit: None,
        max_runtime_ms: None,
        wrap_up_notice_emitted: false,
        exceeded: None,
    }
}
