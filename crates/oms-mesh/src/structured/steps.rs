//! Multi-step sequential subagent pipelines (`steps[]`).
//!
//! Executes ordered step prompts one stage at a time so a subagent completes and reports each
//! stage before receiving the next, with per-step optional [`OutputSchemaSpec`] validation,
//! shared [`BudgetTracker`] enforcement, cooperative cancellation, and serializable
//! [`StepProgress`] for crash/park resumption.

use std::{
    fmt::{self, Write as _},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use oms_sdk::{CancelSignal, Clock};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    structured::{
        BudgetDecision, BudgetSnapshot, BudgetTracker, OutputSchemaMode, OutputSchemaSpec,
        StructuredError, SubagentBudget, sanitize_and_redact,
    },
    text::{Body, Label},
};

/// Maximum number of steps permitted in a single [`StepPipelineSpec`] (`CS-37`).
pub const MAX_PIPELINE_STEPS: usize = 32;
/// Maximum number of grouped prompts emitted by [`render_step_prompts`] (matching `MAX_STEPS`).
pub const MAX_GROUPED_STEP_PROMPTS: usize = 4;
/// Maximum UTF-8 byte length of a single step prompt (`CS-37`).
pub const MAX_STEP_TEXT_BYTES: usize = 32 * 1024;

/// One stage inside a sequential [`StepPipelineSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepSpec {
    /// Optional single-line step label for progress reporting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<Label>,
    /// Instructions delivered to the subagent for this stage.
    pub prompt: Body,
    /// Optional structured output schema validated for this stage's deliverable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<OutputSchemaSpec>,
    /// Strict vs permissive schema validation mode for this stage.
    #[serde(default)]
    pub schema_mode: OutputSchemaMode,
}

impl StepSpec {
    /// Construct a plain prompt step without a per-step schema.
    pub fn new(prompt: Body) -> Self {
        Self {
            title: None,
            prompt,
            output_schema: None,
            schema_mode: OutputSchemaMode::Strict,
        }
    }

    /// Attach a display title to this step.
    pub fn with_title(mut self, title: Label) -> Self {
        self.title = Some(title);
        self
    }

    /// Attach a per-step [`OutputSchemaSpec`] and [`OutputSchemaMode`].
    pub fn with_output_schema(mut self, schema: OutputSchemaSpec, mode: OutputSchemaMode) -> Self {
        self.output_schema = Some(schema);
        self.schema_mode = mode;
        self
    }
}

/// Validated specification of a sequential multi-step subagent pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepPipelineSpec {
    /// Ordered steps executed sequentially from index `0` to `steps.len() - 1`.
    pub steps: Vec<StepSpec>,
    /// Shared request-count and wall-clock runtime budget across all steps.
    #[serde(default)]
    pub budget: SubagentBudget,
}

impl StepPipelineSpec {
    /// Validate and construct a [`StepPipelineSpec`] (`CS-34`, `CS-37`).
    pub fn new(steps: Vec<StepSpec>, budget: SubagentBudget) -> Result<Self, StructuredError> {
        let spec = Self { steps, budget };
        spec.validate()?;
        Ok(spec)
    }

    /// Validate step count, text lengths, and shared budget.
    pub fn validate(&self) -> Result<(), StructuredError> {
        if self.steps.is_empty() {
            return Err(StructuredError::invalid(
                "steps",
                "step pipeline must contain at least one step",
            ));
        }
        if self.steps.len() > MAX_PIPELINE_STEPS {
            return Err(StructuredError::LimitReached {
                what: "pipeline steps",
                limit: MAX_PIPELINE_STEPS,
            });
        }
        for step in &self.steps {
            if step.prompt.as_str().len() > MAX_STEP_TEXT_BYTES {
                return Err(StructuredError::TooLarge {
                    what: "step prompt",
                    size: step.prompt.as_str().len(),
                    limit: MAX_STEP_TEXT_BYTES,
                });
            }
        }
        self.budget.validate()?;
        Ok(())
    }
}

/// Serializable progress checkpoint enabling interrupted pipelines to resume cleanly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepProgress {
    /// Ordered step prompts recorded at pipeline start.
    pub prompts: Vec<String>,
    /// Number of leading steps already completed (`0..=prompts.len()`).
    pub completed_steps: usize,
}

impl StepProgress {
    /// Validate checkpoint bounds fail-closed (`CS-34`, `CS-37`).
    pub fn validate(&self) -> Result<(), StructuredError> {
        if self.prompts.is_empty() {
            return Err(StructuredError::invalid(
                "step_progress.prompts",
                "step progress must contain at least one prompt",
            ));
        }
        if self.prompts.len() > MAX_PIPELINE_STEPS {
            return Err(StructuredError::LimitReached {
                what: "step_progress.prompts",
                limit: MAX_PIPELINE_STEPS,
            });
        }
        if self.completed_steps > self.prompts.len() {
            return Err(StructuredError::invalid(
                "step_progress.completed_steps",
                format!(
                    "completed_steps ({}) exceeds total prompts ({})",
                    self.completed_steps,
                    self.prompts.len()
                ),
            ));
        }
        for prompt in &self.prompts {
            if prompt.trim().is_empty() {
                return Err(StructuredError::invalid(
                    "step_progress.prompts",
                    "step progress prompt must not be empty",
                ));
            }
            if prompt.len() > MAX_STEP_TEXT_BYTES {
                return Err(StructuredError::TooLarge {
                    what: "step_progress prompt",
                    size: prompt.len(),
                    limit: MAX_STEP_TEXT_BYTES,
                });
            }
        }
        Ok(())
    }
}

/// Terminal status of an individual step or an entire step pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Completed,
    Failed,
    Skipped,
    BudgetExceeded,
    Cancelled,
}

/// Progress report emitted after each earlier step so the spawner sees stage deliverables.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepReport {
    /// 0-based index of the completed step.
    pub step_index: usize,
    /// Total number of steps in the pipeline.
    pub total_steps: usize,
    /// Redacted summary delivered by this step.
    pub summary: String,
    /// Structured JSON payload delivered by this step, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<Value>,
}

/// Input supplied to [`StepRunner::run_step`] for a single stage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepExecutionRequest {
    /// 0-based index of the active step.
    pub step_index: usize,
    /// Total number of steps in the pipeline.
    pub total_steps: usize,
    /// Optional human-readable step title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<Label>,
    /// Prompt text for this step.
    pub prompt: String,
    /// Reports from all earlier completed steps in order.
    pub previous_reports: Vec<StepReport>,
    /// Optional structured output schema expected for this step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<OutputSchemaSpec>,
    /// Schema enforcement mode for this step.
    pub schema_mode: OutputSchemaMode,
    /// Optional soft-budget wrap-up notice injected when soft request budget is reached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrap_up_notice: Option<String>,
}

/// Output produced by [`StepRunner::run_step`] for one stage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepTurnOutput {
    /// Human-readable text summary of what the step produced.
    pub text: String,
    /// Optional structured JSON deliverable (validated when step declares `output_schema`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<Value>,
}

/// Recorded outcome of a single step within [`StepPipelineResult`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepOutcome {
    pub step_index: usize,
    pub status: StepStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<Value>,
    pub text_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub duration_ms: u64,
}

/// Aggregate result returned by [`StepPipelineExecutor::execute`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepPipelineResult {
    pub status: StepStatus,
    pub steps: Vec<StepOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_output: Option<Value>,
    pub final_text: String,
    pub progress: StepProgress,
    pub budget: BudgetSnapshot,
}

/// Async step execution callback implemented by the subagent runtime or tests.
#[async_trait]
pub trait StepRunner: Send + Sync {
    /// Execute a single step stage and return its text and optional structured JSON output.
    async fn run_step(
        &self,
        request: StepExecutionRequest,
        cancel: CancelSignal,
    ) -> Result<StepTurnOutput, StructuredError>;
}

/// Sequential executor driving [`StepPipelineSpec`] across a [`StepRunner`].
pub struct StepPipelineExecutor {
    runner: Arc<dyn StepRunner>,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for StepPipelineExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StepPipelineExecutor")
            .finish_non_exhaustive()
    }
}

impl StepPipelineExecutor {
    /// Create a pipeline executor using `runner` and `clock`.
    pub fn new(runner: Arc<dyn StepRunner>, clock: Arc<dyn Clock>) -> Self {
        Self { runner, clock }
    }

    /// Execute `spec` sequentially, optionally resuming after `resume_from.completed_steps`
    /// and forwarding each intermediate stage report to `on_report`.
    pub async fn execute(
        &self,
        spec: &StepPipelineSpec,
        resume_from: Option<&StepProgress>,
        mut on_report: Option<&mut (dyn FnMut(&StepReport) + Send)>,
        cancel: CancelSignal,
    ) -> Result<StepPipelineResult, StructuredError> {
        spec.validate()?;
        let mut tracker = BudgetTracker::start(spec.budget, Arc::clone(&self.clock))?;

        let total_steps = spec.steps.len();
        let prompts: Vec<String> = spec
            .steps
            .iter()
            .map(|step| step.prompt.as_str().to_owned())
            .collect();
        let start_index = if let Some(progress) = resume_from {
            progress.validate()?;
            if progress.prompts != prompts {
                return Err(StructuredError::invalid(
                    "resume_from.prompts",
                    "resume progress prompts do not match the step pipeline specification",
                ));
            }
            if progress.completed_steps > total_steps {
                return Err(StructuredError::invalid(
                    "resume_from.completed_steps",
                    format!(
                        "completed_steps ({}) exceeds total pipeline steps ({total_steps})",
                        progress.completed_steps
                    ),
                ));
            }
            progress.completed_steps
        } else {
            0
        };

        let mut outcomes = Vec::with_capacity(total_steps);
        let mut reports = Vec::with_capacity(total_steps);
        let mut completed_steps = start_index;

        for idx in 0..start_index {
            outcomes.push(StepOutcome {
                step_index: idx,
                status: StepStatus::Completed,
                output: None,
                text_summary: "resumed (already completed)".to_owned(),
                error: None,
                duration_ms: 0,
            });
        }

        let mut pipeline_status = StepStatus::Completed;
        let mut final_output = None;
        let mut final_text = String::new();

        for (step_index, step) in spec.steps.iter().enumerate().skip(start_index) {
            if cancel.is_cancelled() {
                pipeline_status = StepStatus::Cancelled;
                fill_remaining_skipped(
                    &mut outcomes,
                    step_index,
                    total_steps,
                    StepStatus::Cancelled,
                    "pipeline cancelled",
                );
                break;
            }

            let wrap_up_notice = match tracker.record_request() {
                BudgetDecision::Allow => None,
                BudgetDecision::SoftLimitWrapUp { notice, .. } => Some(notice),
                BudgetDecision::Exceeded(reason) => {
                    pipeline_status = StepStatus::BudgetExceeded;
                    fill_remaining_skipped(
                        &mut outcomes,
                        step_index,
                        total_steps,
                        StepStatus::BudgetExceeded,
                        &reason.to_string(),
                    );
                    break;
                }
            };

            let step_start_ms = self.clock.now_unix_ms();
            let request = StepExecutionRequest {
                step_index,
                total_steps,
                title: step.title.clone(),
                prompt: step.prompt.as_str().to_owned(),
                previous_reports: reports.clone(),
                output_schema: step.output_schema.clone(),
                schema_mode: step.schema_mode,
                wrap_up_notice,
            };

            let step_result = if let Some(remaining_ms) = tracker.remaining_runtime_ms() {
                match tokio::time::timeout(
                    Duration::from_millis(remaining_ms),
                    self.runner.run_step(request, cancel.clone()),
                )
                .await
                {
                    Ok(res) => res,
                    Err(_) => Err(StructuredError::BudgetExceeded {
                        reason: tracker.record_wall_clock_timeout(),
                    }),
                }
            } else {
                self.runner.run_step(request, cancel.clone()).await
            };

            let duration_ms = self.clock.now_unix_ms().saturating_sub(step_start_ms);

            // Also honor injected FixedClock advancement after step completion.
            if let BudgetDecision::Exceeded(reason) = tracker.check_runtime() {
                pipeline_status = StepStatus::BudgetExceeded;
                outcomes.push(StepOutcome {
                    step_index,
                    status: StepStatus::BudgetExceeded,
                    output: None,
                    text_summary: String::new(),
                    error: Some(reason.to_string()),
                    duration_ms,
                });
                push_skipped(&mut outcomes, step_index.saturating_add(1), total_steps);
                break;
            }

            match step_result {
                Ok(turn_output) => {
                    if let Some(schema) = &step.output_schema {
                        let candidate = turn_output.output.as_ref().unwrap_or(&Value::Null);
                        let validation = schema.validate(candidate);
                        if !validation.is_valid() && step.schema_mode == OutputSchemaMode::Strict {
                            let reason = format!(
                                "step {} failed outputSchema: {}",
                                step_index.saturating_add(1),
                                validation.format_issues()
                            );
                            pipeline_status = StepStatus::Failed;
                            outcomes.push(StepOutcome {
                                step_index,
                                status: StepStatus::Failed,
                                output: turn_output.output,
                                text_summary: sanitize_and_redact(&turn_output.text, 1024),
                                error: Some(reason),
                                duration_ms,
                            });
                            push_skipped(&mut outcomes, step_index.saturating_add(1), total_steps);
                            break;
                        }
                    }

                    let summary = sanitize_and_redact(&turn_output.text, 2048);
                    let report = StepReport {
                        step_index,
                        total_steps,
                        summary: summary.clone(),
                        output: turn_output.output.clone(),
                    };
                    if let Some(callback) = on_report.as_deref_mut() {
                        callback(&report);
                    }
                    reports.push(report);

                    final_output.clone_from(&turn_output.output);
                    final_text.clone_from(&summary);
                    completed_steps = step_index.saturating_add(1);
                    outcomes.push(StepOutcome {
                        step_index,
                        status: StepStatus::Completed,
                        output: turn_output.output,
                        text_summary: summary,
                        error: None,
                        duration_ms,
                    });
                }
                Err(StructuredError::Cancelled { reason }) => {
                    pipeline_status = StepStatus::Cancelled;
                    outcomes.push(StepOutcome {
                        step_index,
                        status: StepStatus::Cancelled,
                        output: None,
                        text_summary: String::new(),
                        error: Some(sanitize_and_redact(&reason, 512)),
                        duration_ms,
                    });
                    push_skipped(&mut outcomes, step_index.saturating_add(1), total_steps);
                    break;
                }
                Err(StructuredError::BudgetExceeded { reason }) => {
                    tracker.record_exceeded(reason.clone());
                    pipeline_status = StepStatus::BudgetExceeded;
                    outcomes.push(StepOutcome {
                        step_index,
                        status: StepStatus::BudgetExceeded,
                        output: None,
                        text_summary: String::new(),
                        error: Some(reason.to_string()),
                        duration_ms,
                    });
                    push_skipped(&mut outcomes, step_index.saturating_add(1), total_steps);
                    break;
                }
                Err(error) => {
                    pipeline_status = StepStatus::Failed;
                    outcomes.push(StepOutcome {
                        step_index,
                        status: StepStatus::Failed,
                        output: None,
                        text_summary: String::new(),
                        error: Some(sanitize_and_redact(&error.to_string(), 512)),
                        duration_ms,
                    });
                    push_skipped(&mut outcomes, step_index.saturating_add(1), total_steps);
                    break;
                }
            }
        }

        Ok(StepPipelineResult {
            status: pipeline_status,
            steps: outcomes,
            final_output,
            final_text,
            progress: StepProgress {
                prompts,
                completed_steps,
            },
            budget: tracker.snapshot(),
        })
    }
}

/// Group `steps` into at most [`MAX_GROUPED_STEP_PROMPTS`] evenly sized stage prompts
/// (e.g. 5 steps -> `[2, 1, 1, 1]`, 9 steps -> `[3, 2, 2, 2]`), keeping a lone step verbatim.
pub fn render_step_prompts(
    steps: &[String],
    structured: bool,
) -> Result<Vec<String>, StructuredError> {
    if steps.is_empty() {
        return Err(StructuredError::invalid(
            "steps",
            "at least one step is required",
        ));
    }
    if steps.len() > MAX_PIPELINE_STEPS {
        return Err(StructuredError::LimitReached {
            what: "pipeline steps",
            limit: MAX_PIPELINE_STEPS,
        });
    }
    for step_raw in steps {
        if step_raw.len() > MAX_STEP_TEXT_BYTES {
            return Err(StructuredError::TooLarge {
                what: "step prompt",
                size: step_raw.len(),
                limit: MAX_STEP_TEXT_BYTES,
            });
        }
        if step_raw.trim().is_empty() {
            return Err(StructuredError::invalid(
                "steps",
                "step text must not be empty",
            ));
        }
    }
    if steps.len() == 1 {
        let single = steps
            .first()
            .map_or_default(|text| text.trim().replace("\r\n", "\n"));
        return Ok(vec![single]);
    }

    let prompt_count = steps.len().min(MAX_GROUPED_STEP_PROMPTS);
    let base = steps.len().checked_div(prompt_count).unwrap_or(1);
    let larger = steps.len().checked_rem(prompt_count).unwrap_or(0);

    let mut rendered = Vec::with_capacity(prompt_count);
    let mut cursor = 0_usize;
    let total = steps.len();
    for group_idx in 0..prompt_count {
        let extra = usize::from(group_idx < larger);
        let size = base.saturating_add(extra);
        let end = cursor.saturating_add(size).min(total);
        let chunk = steps.get(cursor..end).unwrap_or_default();
        let is_last = group_idx.saturating_add(1) == prompt_count;
        let mut text = String::new();
        for (offset, step_raw) in chunk.iter().enumerate() {
            let trimmed = step_raw.trim().replace("\r\n", "\n");
            let num = cursor.saturating_add(offset).saturating_add(1);
            if !text.is_empty() {
                text.push_str("\n\n");
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "writing into a String cannot fail"
            )]
            let _ = write!(text, "Step {num}/{total}:\n{trimmed}");
        }
        let delivery = if structured {
            "Call `yield` when this stage is complete."
        } else {
            "Reply with your stage deliverable when complete."
        };
        if is_last {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "writing into a String cannot fail"
            )]
            let _ = write!(text, "\n\nFinal stage. {delivery}");
        } else {
            let next_step = end.saturating_add(1);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "writing into a String cannot fail"
            )]
            let _ = write!(
                text,
                "\n\nStop after this stage; step {next_step} will follow next. {delivery}"
            );
        }
        rendered.push(text);
        cursor = end;
    }
    Ok(rendered)
}

fn fill_remaining_skipped(
    outcomes: &mut Vec<StepOutcome>,
    failed_index: usize,
    total_steps: usize,
    failed_status: StepStatus,
    reason: &str,
) {
    outcomes.push(StepOutcome {
        step_index: failed_index,
        status: failed_status,
        output: None,
        text_summary: String::new(),
        error: Some(sanitize_and_redact(reason, 512)),
        duration_ms: 0,
    });
    push_skipped(outcomes, failed_index.saturating_add(1), total_steps);
}

fn push_skipped(outcomes: &mut Vec<StepOutcome>, from_index: usize, total_steps: usize) {
    for skipped_idx in from_index..total_steps {
        outcomes.push(StepOutcome {
            step_index: skipped_idx,
            status: StepStatus::Skipped,
            output: None,
            text_summary: String::new(),
            error: None,
            duration_ms: 0,
        });
    }
}
