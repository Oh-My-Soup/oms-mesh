//! `YieldTool` (`oms_sdk::Tool`) for validated terminal, incremental, and workpool subagent output.
//!
//! Enforces:
//! - Structured validation against an optional [`OutputSchemaSpec`]
//! - Bounded schema repair nudges on validation failure (`CS-37`)
//! - Strict fail-closed rejection vs permissive override once repair retries are exhausted
//! - Bounded empty-result retries so weak callers cannot loop indefinitely
//! - Incremental section accumulation (`type: ["section"]`) + data-less terminal finalization
//! - Keyed workpool item submission (`key: 1..=N`)

mod execute;

use std::{
    collections::BTreeSet,
    fmt,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, LogicalCallId, MountMode, SchedulingClass, SpeculationClass, ToolDescriptor,
    ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use self::execute::{assemble_records, execute_locked};
use crate::{
    runtime::lock,
    structured::{OutputSchemaMode, OutputSchemaSpec, StructuredError, sanitize_and_redact},
};

/// Canonical tool identifier for the subagent result-submission tool.
pub const YIELD_TOOL_ID: &str = "yield";
/// Default consecutive schema-validation repair nudges before terminal rejection/override.
pub const DEFAULT_SCHEMA_REPAIR_RETRIES: usize = 3;
/// Hard upper ceiling on schema-validation repair retries (`CS-37`).
pub const MAX_SCHEMA_REPAIR_RETRIES: usize = 8;
/// Default consecutive empty `{}` submissions before aborting the subagent.
pub const DEFAULT_EMPTY_YIELD_RETRIES: usize = 3;
/// Hard upper ceiling on empty-yield retries (`CS-37`).
pub const MAX_EMPTY_YIELD_RETRIES: usize = 8;
/// Maximum serialized byte size of a single `yield` payload (`CS-37`).
pub const MAX_YIELD_PAYLOAD_BYTES: usize = 512 * 1024;
/// Maximum stored yield records retained per tool instance (`CS-37`).
pub(super) const MAX_YIELD_RECORDS: usize = 256;
/// Maximum workpool items active in a single batch (`CS-37`).
const MAX_WORKPOOL_YIELD_ITEMS: usize = 256;

/// One 1-based item slot in a keyed workpool batch yield.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkPoolYieldItem {
    /// 1-based item index presented to the worker.
    pub index: usize,
    /// Stable pool item identifier (e.g. `pool#1`).
    pub id: String,
}

/// Classification of a recorded `yield` tool call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum YieldStatus {
    /// Validated payload accepted (or permissively overridden after retry exhaustion).
    Success,
    /// Subagent explicitly reported an abort/error or exhausted empty-result retries.
    Aborted,
    /// Output failed schema validation; repair nudge returned to the subagent.
    RepairRequired,
    /// Output failed schema validation in strict mode and exhausted repair retries.
    Rejected,
}

/// Target scope of a `yield` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum YieldTarget {
    /// Terminal yield closing the run (optionally carrying a label such as `"result"`).
    Terminal {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
    /// Incremental section submission (`type: ["findings"]`) assembled at finalization.
    Incremental { labels: Vec<String> },
    /// Keyed item submission inside a workpool batch.
    WorkPoolItem { key: usize, item_id: String },
}

/// Recorded outcome of one accepted or terminal `yield` invocation.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct YieldRecord {
    pub status: YieldStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub target: YieldTarget,
    #[serde(default)]
    pub complete: bool,
    #[serde(default)]
    pub schema_overridden: bool,
    pub logical_call_id: LogicalCallId,
}

impl fmt::Debug for YieldRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YieldRecord")
            .field("status", &self.status)
            .field("has_data", &self.data.is_some())
            .field(
                "error",
                &self
                    .error
                    .as_deref()
                    .map(|msg| sanitize_and_redact(msg, 256)),
            )
            .field("target", &self.target)
            .field("complete", &self.complete)
            .field("schema_overridden", &self.schema_overridden)
            .field("logical_call_id", &self.logical_call_id)
            .finish()
    }
}

/// Final assembled output produced by folding incremental sections and terminal yields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AssembledYield {
    /// Final assembled JSON payload.
    pub data: Value,
    /// `true` if any contributing yield bypassed schema validation in permissive mode.
    pub schema_overridden: bool,
}

/// Configuration for constructing a [`YieldTool`].
#[derive(Debug, Clone)]
pub struct YieldToolConfig {
    /// Optional compiled JSON Schema enforcing output structure.
    pub output_schema: Option<OutputSchemaSpec>,
    /// Strict rejection vs permissive override once repair retries are exhausted.
    pub schema_mode: OutputSchemaMode,
    /// Maximum consecutive schema-validation repair nudges (`<= MAX_SCHEMA_REPAIR_RETRIES`).
    pub max_repair_retries: usize,
    /// Maximum consecutive empty submissions before abort (`<= MAX_EMPTY_YIELD_RETRIES`).
    pub max_empty_retries: usize,
    /// Maximum serialized JSON byte size accepted per yield payload (`<= MAX_YIELD_PAYLOAD_BYTES`).
    pub max_payload_bytes: usize,
    /// Optional active workpool batch items enabling keyed workpool submission mode.
    pub workpool_items: Vec<WorkPoolYieldItem>,
}

impl Default for YieldToolConfig {
    fn default() -> Self {
        Self {
            output_schema: None,
            schema_mode: OutputSchemaMode::Strict,
            max_repair_retries: DEFAULT_SCHEMA_REPAIR_RETRIES,
            max_empty_retries: DEFAULT_EMPTY_YIELD_RETRIES,
            max_payload_bytes: MAX_YIELD_PAYLOAD_BYTES,
            workpool_items: Vec::new(),
        }
    }
}

impl YieldToolConfig {
    /// Validate configuration bounds fail-closed (`CS-34`, `CS-37`).
    pub fn validate(&self) -> Result<(), StructuredError> {
        if self.max_repair_retries > MAX_SCHEMA_REPAIR_RETRIES {
            return Err(StructuredError::LimitReached {
                what: "max_repair_retries",
                limit: MAX_SCHEMA_REPAIR_RETRIES,
            });
        }
        if self.max_empty_retries > MAX_EMPTY_YIELD_RETRIES {
            return Err(StructuredError::LimitReached {
                what: "max_empty_retries",
                limit: MAX_EMPTY_YIELD_RETRIES,
            });
        }
        if self.max_payload_bytes == 0 || self.max_payload_bytes > MAX_YIELD_PAYLOAD_BYTES {
            return Err(StructuredError::invalid(
                "max_payload_bytes",
                format!("must be in 1..={MAX_YIELD_PAYLOAD_BYTES}"),
            ));
        }
        validate_workpool_items(&self.workpool_items)?;
        Ok(())
    }
}

fn validate_workpool_items(items: &[WorkPoolYieldItem]) -> Result<(), StructuredError> {
    if items.len() > MAX_WORKPOOL_YIELD_ITEMS {
        return Err(StructuredError::LimitReached {
            what: "workpool_items",
            limit: MAX_WORKPOOL_YIELD_ITEMS,
        });
    }
    let mut seen_indices = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();
    for item in items {
        if item.index == 0 {
            return Err(StructuredError::invalid(
                "workpool_items.index",
                "workpool item keys are 1-based and must be >= 1",
            ));
        }
        if item.id.trim().is_empty() {
            return Err(StructuredError::invalid(
                "workpool_items.id",
                "workpool item id must not be empty",
            ));
        }
        if !seen_indices.insert(item.index) {
            return Err(StructuredError::invalid(
                "workpool_items.index",
                format!("duplicate workpool key {}", item.index),
            ));
        }
        if !seen_ids.insert(item.id.as_str()) {
            return Err(StructuredError::invalid(
                "workpool_items.id",
                format!("duplicate workpool item id `{}`", item.id),
            ));
        }
    }
    Ok(())
}

#[derive(Debug)]
pub(super) struct YieldToolState {
    pub(super) schema: Option<OutputSchemaSpec>,
    pub(super) schema_mode: OutputSchemaMode,
    pub(super) max_repair_retries: usize,
    pub(super) max_empty_retries: usize,
    pub(super) max_payload_bytes: usize,
    pub(super) workpool_items: Vec<WorkPoolYieldItem>,
    pub(super) submitted_workpool_ids: BTreeSet<String>,
    pub(super) records: Vec<YieldRecord>,
    pub(super) repair_failures: usize,
    pub(super) empty_failures: usize,
    pub(super) has_incremental_sections: bool,
    pub(super) terminated: bool,
}

/// Structured subagent `yield` tool implementing [`oms_sdk::Tool`].
///
/// Cloning shares the same internal validation/record state so both the tool registry and the
/// subagent supervisor can inspect accepted outputs, repair counts, and termination status.
#[derive(Clone)]
pub struct YieldTool {
    state: Arc<Mutex<YieldToolState>>,
}

impl fmt::Debug for YieldTool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = lock(&self.state);
        f.debug_struct("YieldTool")
            .field("has_schema", &guard.schema.is_some())
            .field("schema_mode", &guard.schema_mode)
            .field("repair_failures", &guard.repair_failures)
            .field("empty_failures", &guard.empty_failures)
            .field("records", &guard.records.len())
            .field("terminated", &guard.terminated)
            .finish()
    }
}

impl YieldTool {
    /// Create a [`YieldTool`] from a validated [`YieldToolConfig`].
    pub fn new(config: YieldToolConfig) -> Result<Self, StructuredError> {
        config.validate()?;
        Ok(Self {
            state: Arc::new(Mutex::new(YieldToolState {
                schema: config.output_schema,
                schema_mode: config.schema_mode,
                max_repair_retries: config.max_repair_retries,
                max_empty_retries: config.max_empty_retries,
                max_payload_bytes: config.max_payload_bytes,
                workpool_items: config.workpool_items,
                submitted_workpool_ids: BTreeSet::new(),
                records: Vec::new(),
                repair_failures: 0,
                empty_failures: 0,
                has_incremental_sections: false,
                terminated: false,
            })),
        })
    }

    /// Convenience constructor for strict schema-enforced terminal/incremental `yield`.
    pub fn with_schema(schema: OutputSchemaSpec) -> Self {
        Self {
            state: Arc::new(Mutex::new(YieldToolState {
                schema: Some(schema),
                schema_mode: OutputSchemaMode::Strict,
                max_repair_retries: DEFAULT_SCHEMA_REPAIR_RETRIES,
                max_empty_retries: DEFAULT_EMPTY_YIELD_RETRIES,
                max_payload_bytes: MAX_YIELD_PAYLOAD_BYTES,
                workpool_items: Vec::new(),
                submitted_workpool_ids: BTreeSet::new(),
                records: Vec::new(),
                repair_failures: 0,
                empty_failures: 0,
                has_incremental_sections: false,
                terminated: false,
            })),
        }
    }

    /// Convenience constructor for an unconstrained `yield` tool without an output schema.
    pub fn unconstrained() -> Self {
        Self {
            state: Arc::new(Mutex::new(YieldToolState {
                schema: None,
                schema_mode: OutputSchemaMode::Strict,
                max_repair_retries: DEFAULT_SCHEMA_REPAIR_RETRIES,
                max_empty_retries: DEFAULT_EMPTY_YIELD_RETRIES,
                max_payload_bytes: MAX_YIELD_PAYLOAD_BYTES,
                workpool_items: Vec::new(),
                submitted_workpool_ids: BTreeSet::new(),
                records: Vec::new(),
                repair_failures: 0,
                empty_failures: 0,
                has_incremental_sections: false,
                terminated: false,
            })),
        }
    }

    /// Clear per-turn retry counters and incremental section accumulators for a kept-alive turn.
    pub fn reset_turn_state(&self) {
        let mut guard = lock(&self.state);
        guard.repair_failures = 0;
        guard.empty_failures = 0;
        guard.has_incremental_sections = false;
        guard.terminated = false;
        guard.records.clear();
        guard.submitted_workpool_ids.clear();
    }

    /// Replace the active workpool batch items (resets per-batch submitted key tracking).
    pub fn set_workpool_items(&self, items: Vec<WorkPoolYieldItem>) -> Result<(), StructuredError> {
        validate_workpool_items(&items)?;
        let mut guard = lock(&self.state);
        guard.workpool_items = items;
        guard.submitted_workpool_ids.clear();
        guard.repair_failures = 0;
        guard.empty_failures = 0;
        guard.terminated = false;
        Ok(())
    }

    /// Snapshot all recorded yield items in submission order.
    pub fn records(&self) -> Vec<YieldRecord> {
        lock(&self.state).records.clone()
    }

    /// Returns `true` once a terminal yield, abort, strict rejection, or final workpool item settled.
    pub fn is_terminated(&self) -> bool {
        lock(&self.state).terminated
    }

    /// Number of consecutive schema validation repair failures currently counted.
    pub fn repair_failures(&self) -> usize {
        lock(&self.state).repair_failures
    }

    /// Number of consecutive empty-submission failures currently counted.
    pub fn empty_failures(&self) -> usize {
        lock(&self.state).empty_failures
    }

    /// Fold recorded incremental sections and terminal yields into the final assembled payload.
    pub fn assembled_output(&self) -> Option<AssembledYield> {
        let guard = lock(&self.state);
        assemble_records(&guard.records, guard.schema.as_ref())
    }
}

#[async_trait]
impl Tool for YieldTool {
    fn descriptor(&self) -> ToolDescriptor {
        let guard = lock(&self.state);
        let is_workpool = !guard.workpool_items.is_empty();
        let data_schema = guard.schema.as_ref().map_or_else(
            || {
                json!({
                    "description": "Structured JSON output payload"
                })
            },
            |spec| spec.to_json_schema().clone(),
        );
        let input_schema_json = if is_workpool {
            json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "key": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "1-based index of an item in the active workpool batch"
                    },
                    "data": data_schema,
                    "error": {
                        "type": "string",
                        "description": "Failure reason for this workpool item"
                    }
                },
                "required": ["key"]
            })
        } else {
            json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "type": {
                        "anyOf": [
                            { "type": "string" },
                            {
                                "type": "array",
                                "minItems": 1,
                                "items": { "type": "string" }
                            }
                        ],
                        "description": "Optional section label list for incremental yield, or terminal label"
                    },
                    "data": data_schema,
                    "error": {
                        "type": "string",
                        "description": "Failure reason; mutually exclusive with data"
                    }
                }
            })
        };
        let description = if is_workpool {
            "Submit one keyed workpool item result (`{\"key\": 1, \"data\": ...}` or `{\"key\": 1, \"error\": ...}`)."
        } else if guard.schema.is_some() {
            "Submit validated structured subagent output matching outputSchema (`{\"data\": ...}` or `{\"error\": ...}`)."
        } else {
            "Submit terminal subagent output (`{\"data\": ...}` or `{\"error\": ...}`)."
        };
        ToolDescriptor {
            tool_id: YIELD_TOOL_ID.to_owned(),
            description: description.to_owned(),
            input_schema_json,
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: Vec::new(),
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "yield execution cancelled before submission".to_owned(),
            ));
        }

        // Wait for earlier batch calls before settling a terminal yield so side-effecting sibling
        // calls finish first when the local runtime exposes batch settlement tracking.
        if ctx.earlier_settled.is_settled() == Some(false) {
            ctx.earlier_settled.wait().await?;
            if ctx.cancel.is_cancelled() {
                return Err(SdkError::Cancelled(
                    "yield execution cancelled while waiting for earlier calls".to_owned(),
                ));
            }
        }

        let mut guard = lock(&self.state);
        execute_locked(&mut guard, &invocation)
    }
}
