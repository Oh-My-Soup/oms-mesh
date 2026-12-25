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

use crate::text::Label;

impl StructuredError {
    fn invalid(field: &'static str, reason: impl Into<String>) -> Self {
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

/// Sanitize and redact a [`Label`] metadata value while preserving its single-line byte bound
/// (`CS-54`, `CS-56`, `R19`).
pub(crate) fn sanitize_and_redact_label(label: &Label) -> Label {
    let redacted = sanitize_and_redact(label.as_str(), Label::MAX_BYTES);
    redacted
        .parse::<Label>()
        .unwrap_or_else(|_| Label::shortened(&redacted))
}

/// Iteratively sanitize control/bidi characters and redact secrets across every string value and
/// object key inside a JSON [`serde_json::Value`] (`CS-54`, `CS-55`, `R19`).
pub(crate) fn sanitize_and_redact_json_value(
    value: &mut serde_json::Value,
    max_string_bytes: usize,
) {
    let mut stack = vec![value];
    while let Some(current) = stack.pop() {
        match current {
            serde_json::Value::String(text) => {
                *text = sanitize_and_redact(text, max_string_bytes);
            }
            serde_json::Value::Array(items) => {
                for item in items.iter_mut() {
                    stack.push(item);
                }
            }
            serde_json::Value::Object(map) => {
                let entries: Vec<(String, serde_json::Value)> =
                    std::mem::take(map).into_iter().collect();
                for (key, val) in entries {
                    let clean_key = sanitize_and_redact(&key, max_string_bytes);
                    map.insert(clean_key, val);
                }
                for val in map.values_mut() {
                    stack.push(val);
                }
            }
            serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            }
        }
    }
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
    let mut prev_char: Option<char> = None;
    while !rest.is_empty() {
        let at_boundary =
            prev_char.is_none_or(|ch| !(ch.is_alphanumeric() || matches!(ch, '_' | '-')));
        if at_boundary {
            if let Some(after_bearer_word) = strip_ascii_prefix_ci(rest, "bearer") {
                let ws_len = after_bearer_word
                    .bytes()
                    .take_while(|byte| matches!(byte, b' ' | b'\t'))
                    .count();
                if ws_len > 0 {
                    let after_ws = after_bearer_word.get(ws_len..).unwrap_or_default();
                    let token_len = after_ws
                        .find(|ch: char| {
                            ch.is_whitespace()
                                || matches!(ch, '"' | '\'' | '`' | ',' | ';' | ')' | ']' | '}')
                        })
                        .unwrap_or(after_ws.len());
                    if token_len > 0 {
                        out.push_str("Bearer <redacted>");
                        prev_char = Some('>');
                        rest = after_ws.get(token_len..).unwrap_or_default();
                        continue;
                    }
                }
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
                    prev_char = Some('>');
                    rest = tail.get(token_len..).unwrap_or_default();
                    continue;
                }
            }
        }
        let Some(ch) = rest.chars().next() else {
            break;
        };
        out.push(ch);
        prev_char = Some(ch);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_redaction_preserves_ordinary_identifiers_and_redacts_delimited_tokens_and_bearer_whitespace()
     {
        let benign = "task-12345678 disk-partition-01 flask-sqlalchemy cupbearer secret non-bearer tok my_sk-12345678";
        assert_eq!(sanitize_and_redact(benign, 512), benign);

        let multi_space = sanitize_and_redact("Authorization: Bearer  secret_value_123 done", 512);
        assert_eq!(multi_space, "Authorization: Bearer <redacted> done");

        let tab_sep = sanitize_and_redact("Authorization: Bearer\tsecret_value_456; next", 512);
        assert_eq!(tab_sep, "Authorization: Bearer <redacted>; next");

        let mixed_ws = sanitize_and_redact("bearer \t  jwt.payload.sig", 512);
        assert_eq!(mixed_ws, "Bearer <redacted>");

        let api_keys = sanitize_and_redact(
            "key=sk-1234567890ab \"AKIAIOSFODNN7EXAMPLE\" ghp_abcdef123456",
            512,
        );
        assert_eq!(
            api_keys,
            "key=sk-<redacted> \"AKIA<redacted>\" ghp_<redacted>"
        );

        // Idempotent under repeated redaction passes.
        assert_eq!(sanitize_and_redact(&multi_space, 512), multi_space);
        assert_eq!(sanitize_and_redact(&api_keys, 512), api_keys);

        // Label metadata helper redacts secrets and strips bidi control overrides.
        let dirty_label: Label = "\u{202E}check Bearer  tok_999 for task-12345678"
            .parse()
            .unwrap();
        let clean_label = sanitize_and_redact_label(&dirty_label);
        assert_eq!(
            clean_label.as_str(),
            "check Bearer <redacted> for task-12345678"
        );
    }
}
