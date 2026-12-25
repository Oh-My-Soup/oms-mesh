//! Structured subagents (`outputSchema` / `yield`), sequential `steps[]` pipelines,
//! batch fan-out (`WakePolicy::{Each, All}`), `WorkPool`, and per-subagent budgets.
//!
//! All data structures enforce explicit size, depth, queue, concurrency, and retry bounds
//! (`CS-37`), checked/saturating arithmetic (`CS-36`), fail-closed validation (`CS-34`), and
//! secret redaction (`CS-54`, `R19`).

mod batch;
mod budget;
mod schema;
mod steps;
mod workpool;
mod yield_tool;

use thiserror::Error;

pub use self::{
    batch::{
        BatchExecutionReport, BatchExecutor, BatchItemOutcome, BatchItemStatus, BatchLaunchSpec,
        BatchTaskExecutionRequest, BatchTaskInput, BatchTaskRunner, BatchTaskSpec,
        BatchTaskTurnOutput, BatchWakeEvent, MAX_BATCH_CONCURRENCY, MAX_BATCH_CONTEXT_BYTES,
        MAX_BATCH_TASKS, WakePolicy,
    },
    budget::{
        BudgetDecision, BudgetExceededReason, BudgetSnapshot, BudgetTracker,
        MAX_SUBAGENT_REQUEST_BUDGET, MAX_SUBAGENT_RUNTIME_MS, SubagentBudget,
    },
    schema::{
        JsonValueType, MAX_SCHEMA_BYTES, MAX_SCHEMA_DEPTH, MAX_SCHEMA_ENUM_LEN, MAX_SCHEMA_NODES,
        MAX_SCHEMA_PROPERTIES, MAX_VALIDATION_ISSUES, OutputSchemaMode, OutputSchemaSpec,
        SchemaValidationIssue, SchemaValidationResult, SectionShape,
    },
    steps::{
        MAX_GROUPED_STEP_PROMPTS, MAX_PIPELINE_STEPS, MAX_STEP_TEXT_BYTES, StepExecutionRequest,
        StepOutcome, StepPipelineExecutor, StepPipelineResult, StepPipelineSpec, StepProgress,
        StepReport, StepRunner, StepSpec, StepStatus, StepTurnOutput, render_step_prompts,
    },
    workpool::{
        MAX_WORKPOOL_NAME_BYTES, MAX_WORKPOOL_QUEUE, MAX_WORKPOOL_WORKERS, WorkPool,
        WorkPoolConfig, WorkPoolDrainReport, WorkPoolItemCounts, WorkPoolItemId,
        WorkPoolItemResult, WorkPoolItemStatus, WorkPoolPeekBatch, WorkPoolPeekResult,
        WorkPoolRunner, WorkPoolStatus, WorkPoolTask, WorkPoolTurnOutput, WorkPoolWorkerSnapshot,
        WorkPoolWorkerState,
    },
    yield_tool::{
        AssembledYield, DEFAULT_EMPTY_YIELD_RETRIES, DEFAULT_SCHEMA_REPAIR_RETRIES,
        MAX_EMPTY_YIELD_RETRIES, MAX_SCHEMA_REPAIR_RETRIES, MAX_YIELD_PAYLOAD_BYTES,
        WorkPoolYieldItem, YIELD_TOOL_ID, YieldRecord, YieldStatus, YieldTarget, YieldTool,
        YieldToolConfig,
    },
};

/// Errors produced by structured subagent schemas, `yield`, pipelines, batches, workpools,
/// and budget enforcement.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StructuredError {
    /// A configuration field, schema definition, or runtime input is invalid.
    #[error("invalid {field}: {reason}")]
    Invalid { field: &'static str, reason: String },

    /// An input, schema, or payload exceeds its configured byte limit (`CS-37`).
    #[error("{what} is {size} bytes, exceeding limit of {limit} bytes")]
    TooLarge {
        what: &'static str,
        size: usize,
        limit: usize,
    },

    /// A bounded collection, depth, queue, or worker limit was exceeded (`CS-37`).
    #[error("limit reached for {what}: at most {limit} allowed")]
    LimitReached { what: &'static str, limit: usize },

    /// Output failed schema validation after exhausting bounded repair retries.
    #[error("output schema violation: {reason}")]
    SchemaViolation { reason: String },

    /// A subagent exhausted its request or wall-clock runtime budget.
    #[error("subagent budget exceeded: {reason}")]
    BudgetExceeded { reason: BudgetExceededReason },

    /// A workpool or batch is already closed and cannot accept more items.
    #[error("{what} is closed")]
    Closed { what: &'static str },

    /// Execution was cancelled via cooperative [`oms_sdk::CancelSignal`].
    #[error("cancelled: {reason}")]
    Cancelled { reason: String },

    /// An execution step or worker failed during execution.
    #[error("execution failed: {reason}")]
    ExecutionFailed { reason: String },
}

impl StructuredError {
    pub(crate) fn invalid(field: &'static str, reason: impl Into<String>) -> Self {
        Self::Invalid {
            field,
            reason: reason.into(),
        }
    }
}

/// Sanitize control/bidi characters, redact invitations and common secret shapes, and truncate
/// safely at a UTF-8 character boundary (`CS-54`, `CS-56`, `R19`).
pub(crate) fn sanitize_and_redact(text: &str, max_bytes: usize) -> String {
    let cleaned = oms_sdk::sanitize_terminal_text(text);
    let invite_redacted = crate::invite::redact(&cleaned);
    let redacted = redact_common_secrets(&invite_redacted);
    if redacted.len() <= max_bytes {
        return redacted;
    }
    let end = redacted.floor_char_boundary(max_bytes);
    redacted.get(..end).unwrap_or_default().to_owned()
}

/// Redact common bearer/API key token formats from arbitrary text destined for snapshots or logs.
fn redact_common_secrets(text: &str) -> String {
    const SECRET_PREFIXES: &[&str] = &[
        "sk-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "AKIA",
    ];
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(after_bearer) = strip_ascii_prefix_ci(rest, "bearer ") {
            out.push_str("Bearer <redacted>");
            let token_len = after_bearer
                .find(|ch: char| ch.is_whitespace() || matches!(ch, '"' | '\'' | ',' | ';'))
                .unwrap_or(after_bearer.len());
            rest = after_bearer.get(token_len..).unwrap_or_default();
            continue;
        }
        if let Some(prefix) = SECRET_PREFIXES
            .iter()
            .copied()
            .find(|prefix| rest.starts_with(prefix))
        {
            let tail = rest.get(prefix.len()..).unwrap_or_default();
            let token_len = tail
                .find(|ch: char| {
                    !(ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '='))
                })
                .unwrap_or(tail.len());
            if token_len >= 8 {
                out.push_str(prefix);
                out.push_str("<redacted>");
                rest = tail.get(token_len..).unwrap_or_default();
                continue;
            }
        }
        let Some(ch) = rest.chars().next() else {
            break;
        };
        out.push(ch);
        rest = rest.get(ch.len_utf8()..).unwrap_or_default();
    }
    out
}

fn strip_ascii_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| text.get(prefix.len()..))
        .flatten()
}
