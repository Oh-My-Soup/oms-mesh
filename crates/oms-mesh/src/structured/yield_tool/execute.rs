//! Execution, schema-repair nudges, incremental assembly, and workpool keying for [`super::YieldTool`].

use std::collections::BTreeMap;

use oms_contracts::{ContentBlock, LogicalCallId, ToolInvocation, ToolOutput};
use oms_sdk::SdkError;
use serde_json::{Map, Value, json};

use super::{
    AssembledYield, MAX_YIELD_RECORDS, YieldRecord, YieldStatus, YieldTarget, YieldToolState,
};
use crate::structured::{
    OutputSchemaMode, OutputSchemaSpec, SchemaValidationResult, SectionShape, sanitize_and_redact,
};

/// Filler error strings that non-strict providers sometimes emit alongside valid `data`.
const PLACEHOLDER_YIELD_ERRORS: &[&str] = &[
    "ignore",
    "ignored",
    "n/a",
    "none",
    "not applicable",
    "null",
    "placeholder",
    "undefined",
    "unused",
];

pub(super) fn execute_locked(
    state: &mut YieldToolState,
    invocation: &ToolInvocation,
) -> Result<ToolOutput, SdkError> {
    if state.terminated {
        return Err(SdkError::InvalidArgument(
            "yield has already terminated for this turn; call reset_turn_state before submitting again"
                .to_owned(),
        ));
    }

    let Some(args) = invocation.arguments_json.as_object() else {
        return Err(SdkError::InvalidArgument(
            "yield arguments must be a JSON object".to_owned(),
        ));
    };

    let serialized_len = serde_json::to_vec(&invocation.arguments_json)
        .map_err(|error| SdkError::InvalidArgument(error.to_string()))?
        .len();
    if serialized_len > state.max_payload_bytes {
        return Ok(error_output(
            format!(
                "yield payload is {serialized_len} bytes, exceeding limit of {} bytes",
                state.max_payload_bytes
            ),
            json!({
                "status": YieldStatus::Rejected,
                "payload_too_large": true,
                "size_bytes": serialized_len,
                "limit_bytes": state.max_payload_bytes,
            }),
        ));
    }

    if !state.workpool_items.is_empty() {
        return execute_workpool_yield(state, args, invocation.logical_call_id);
    }

    check_supported_root_fields(args, &["type", "data", "error"])?;

    let raw_data = match args.get("data") {
        None | Some(Value::Null) => None,
        Some(value) => Some(value.clone()),
    };
    let error_msg = parse_yield_error(args.get("error"), raw_data.is_some())?;
    let yield_type = parse_yield_type(args.get("type"), state.schema.as_ref())?;

    if let (Some(_), Some(err_text)) = (&raw_data, &error_msg) {
        return Err(SdkError::InvalidArgument(format!(
            "yield arguments cannot specify both `data` and `error` (`{}`)",
            sanitize_and_redact(err_text, 128)
        )));
    }

    let is_incremental = matches!(&yield_type, Some(ParsedType::Incremental(_)));
    let finalizes_sections = error_msg.is_none()
        && raw_data.is_none()
        && matches!(&yield_type, Some(ParsedType::Terminal(_)))
        && state.has_incremental_sections;

    if error_msg.is_none() && raw_data.is_none() && !finalizes_sections {
        return Ok(handle_empty_yield(
            state,
            yield_type,
            invocation.logical_call_id,
        ));
    }

    if let Some(err_text) = error_msg {
        let sanitized = sanitize_and_redact(&err_text, 2048);
        let record = YieldRecord {
            status: YieldStatus::Aborted,
            data: None,
            error: Some(sanitized.clone()),
            target: match yield_type {
                Some(ParsedType::Incremental(labels)) => YieldTarget::Incremental { labels },
                Some(ParsedType::Terminal(label)) => YieldTarget::Terminal { label: Some(label) },
                None => YieldTarget::Terminal { label: None },
            },
            complete: true,
            schema_overridden: false,
            logical_call_id: invocation.logical_call_id,
        };
        push_record(state, record);
        state.empty_failures = 0;
        state.has_incremental_sections = false;
        state.terminated = true;
        return Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text {
                text: format!("Task aborted: {sanitized}"),
            }],
            details_json: json!({
                "status": YieldStatus::Aborted,
                "error": sanitized,
                "complete": true,
            }),
            is_error: false,
            artifacts: Vec::new(),
        });
    }

    if finalizes_sections {
        return Ok(finalize_incremental_sections(
            state,
            yield_type,
            invocation.logical_call_id,
        ));
    }

    let mut data = raw_data.unwrap_or(Value::Null);
    if is_incremental {
        let Some(ParsedType::Incremental(labels)) = yield_type else {
            return Err(SdkError::Internal(
                "expected incremental yield labels".to_owned(),
            ));
        };
        if let Some(schema) = &state.schema {
            if schema.rejects_unknown_sections() {
                let unknown: Vec<&str> = labels
                    .iter()
                    .filter(|label| !schema.is_known_section(label))
                    .map(String::as_str)
                    .collect();
                if !unknown.is_empty() {
                    return Err(SdkError::InvalidArgument(format!(
                        "unknown incremental yield label(s): {}; allowed labels: {}",
                        unknown.join(", "),
                        schema.known_section_labels().join(", ")
                    )));
                }
            }
        }
        let validation =
            validate_incremental_with_recovery(state.schema.as_ref(), &labels, &mut data);
        return Ok(settle_validated_yield(
            state,
            data,
            validation,
            YieldTarget::Incremental { labels },
            false,
            false,
            invocation.logical_call_id,
        ));
    }

    let terminal_label = match yield_type {
        Some(ParsedType::Terminal(label)) => Some(label),
        Some(ParsedType::Incremental(_)) | None => None,
    };
    let validation = validate_terminal_with_recovery(state.schema.as_ref(), &mut data);
    Ok(settle_validated_yield(
        state,
        data,
        validation,
        YieldTarget::Terminal {
            label: terminal_label,
        },
        true,
        false,
        invocation.logical_call_id,
    ))
}

fn execute_workpool_yield(
    state: &mut YieldToolState,
    args: &Map<String, Value>,
    logical_call_id: LogicalCallId,
) -> Result<ToolOutput, SdkError> {
    check_supported_root_fields(args, &["key", "data", "error"])?;
    let Some(raw_key) = args.get("key").and_then(Value::as_u64) else {
        return Err(SdkError::InvalidArgument(
            "workpool yield requires integer `key` >= 1".to_owned(),
        ));
    };
    let key = usize::try_from(raw_key)
        .map_err(|_| SdkError::InvalidArgument("workpool `key` is out of range".to_owned()))?;
    let Some(item) = state
        .workpool_items
        .iter()
        .find(|candidate| candidate.index == key)
        .cloned()
    else {
        let valid_keys = state
            .workpool_items
            .iter()
            .map(|candidate| candidate.index.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(SdkError::InvalidArgument(format!(
            "workpool key {key} is invalid; expected one of: {valid_keys}"
        )));
    };
    if state.submitted_workpool_ids.contains(&item.id) {
        return Err(SdkError::InvalidArgument(format!(
            "workpool item {} (`{}`) was already submitted",
            item.index, item.id
        )));
    }
    let raw_data = match args.get("data") {
        None | Some(Value::Null) => None,
        Some(value) => Some(value.clone()),
    };
    let error_msg = parse_yield_error(args.get("error"), raw_data.is_some())?;
    if raw_data.is_some() && error_msg.is_some() {
        return Err(SdkError::InvalidArgument(format!(
            "workpool item {} cannot specify both `data` and `error`",
            item.index
        )));
    }
    if raw_data.is_none() && error_msg.is_none() {
        return Err(SdkError::InvalidArgument(format!(
            "workpool item {} requires exactly one of `data` or `error`",
            item.index
        )));
    }

    let mut payload = raw_data;
    if let (Some(schema), Some(value)) = (&state.schema, payload.as_mut()) {
        let validation = validate_terminal_with_recovery(Some(schema), value);
        if let Some(failed) = validation.filter(|res| !res.is_valid()) {
            return Ok(handle_validation_failure(
                state,
                value.clone(),
                &failed,
                YieldTarget::WorkPoolItem {
                    key: item.index,
                    item_id: item.id.clone(),
                },
                false,
                logical_call_id,
            ));
        }
    }

    state.submitted_workpool_ids.insert(item.id.clone());
    let remaining: Vec<usize> = state
        .workpool_items
        .iter()
        .filter(|candidate| !state.submitted_workpool_ids.contains(&candidate.id))
        .map(|candidate| candidate.index)
        .collect();
    let complete = remaining.is_empty();
    let sanitized_error = error_msg.map(|msg| sanitize_and_redact(&msg, 2048));
    let record = YieldRecord {
        status: YieldStatus::Success,
        data: payload.or_else(|| sanitized_error.as_ref().map(|err| json!({ "error": err }))),
        error: sanitized_error.clone(),
        target: YieldTarget::WorkPoolItem {
            key: item.index,
            item_id: item.id.clone(),
        },
        complete,
        schema_overridden: false,
        logical_call_id,
    };
    push_record(state, record.clone());
    state.repair_failures = 0;
    state.empty_failures = 0;
    if complete {
        state.terminated = true;
    }

    let text = if complete {
        format!(
            "Item {} submitted. All workpool items are complete; ending this turn.",
            item.index
        )
    } else {
        let rem_str = remaining
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "Item {} submitted. Remaining item(s): {rem_str}.",
            item.index
        )
    };
    Ok(ToolOutput {
        content_blocks: vec![ContentBlock::Text { text }],
        details_json: json!({
            "status": YieldStatus::Success,
            "key": item.index,
            "item_id": item.id,
            "data": record.data,
            "error": sanitized_error,
            "complete": complete,
        }),
        is_error: false,
        artifacts: Vec::new(),
    })
}

fn handle_empty_yield(
    state: &mut YieldToolState,
    yield_type: Option<ParsedType>,
    logical_call_id: LogicalCallId,
) -> ToolOutput {
    if state.empty_failures >= state.max_empty_retries {
        let attempts = state.empty_failures.saturating_add(1);
        let message = format!(
            "yield remained empty after {attempts} consecutive attempt(s); aborting subagent."
        );
        let record = YieldRecord {
            status: YieldStatus::Aborted,
            data: None,
            error: Some(message.clone()),
            target: YieldTarget::Terminal { label: None },
            complete: true,
            schema_overridden: false,
            logical_call_id,
        };
        push_record(state, record);
        state.has_incremental_sections = false;
        state.terminated = true;
        return error_output(
            format!("Task aborted: {message}"),
            json!({
                "status": YieldStatus::Aborted,
                "error": message,
                "empty_retries_exhausted": true,
                "complete": true,
            }),
        );
    }

    state.empty_failures = state.empty_failures.saturating_add(1);
    let remaining = state.max_empty_retries.saturating_sub(state.empty_failures);
    let reason = match yield_type {
        Some(ParsedType::Incremental(labels)) => {
            format!("Incremental section `{}` carries no `data`.", labels.join(", "))
        }
        Some(ParsedType::Terminal(_)) => {
            "A data-less terminal `type` only finalizes prior incremental sections, and none were submitted.".to_owned()
        }
        None => "yield must supply either `data` or `error`.".to_owned(),
    };
    error_output(
        format!("{reason} Empty-result retries remaining before abort: {remaining}."),
        json!({
            "status": YieldStatus::RepairRequired,
            "reason": reason,
            "remaining_empty_retries": remaining,
        }),
    )
}

fn finalize_incremental_sections(
    state: &mut YieldToolState,
    yield_type: Option<ParsedType>,
    logical_call_id: LogicalCallId,
) -> ToolOutput {
    let label = match yield_type {
        Some(ParsedType::Terminal(lbl)) => Some(lbl),
        Some(ParsedType::Incremental(_)) | None => None,
    };
    let Some(assembled) = assemble_records(&state.records, state.schema.as_ref()) else {
        return handle_empty_yield(state, label.map(ParsedType::Terminal), logical_call_id);
    };
    let validation = state
        .schema
        .as_ref()
        .map(|schema| schema.validate(&assembled.data));
    settle_validated_yield(
        state,
        assembled.data,
        validation,
        YieldTarget::Terminal { label },
        true,
        assembled.schema_overridden,
        logical_call_id,
    )
}

fn settle_validated_yield(
    state: &mut YieldToolState,
    data: Value,
    validation: Option<SchemaValidationResult>,
    target: YieldTarget,
    is_terminal: bool,
    inherited_schema_overridden: bool,
    logical_call_id: LogicalCallId,
) -> ToolOutput {
    if let Some(failed) = validation.filter(|res| !res.is_valid()) {
        return handle_validation_failure(
            state,
            data,
            &failed,
            target,
            is_terminal,
            logical_call_id,
        );
    }

    let record = YieldRecord {
        status: YieldStatus::Success,
        data: Some(data.clone()),
        error: None,
        target: target.clone(),
        complete: is_terminal,
        schema_overridden: inherited_schema_overridden,
        logical_call_id,
    };
    push_record(state, record);
    state.repair_failures = 0;
    state.empty_failures = 0;
    match &target {
        YieldTarget::Incremental { .. } => {
            state.has_incremental_sections = true;
        }
        YieldTarget::Terminal { .. } => {
            state.has_incremental_sections = false;
            state.terminated = true;
        }
        YieldTarget::WorkPoolItem { .. } => {}
    }

    ToolOutput {
        content_blocks: vec![ContentBlock::Text {
            text: "Result submitted.".to_owned(),
        }],
        details_json: json!({
            "status": YieldStatus::Success,
            "data": data,
            "target": target,
            "complete": is_terminal,
            "schema_overridden": inherited_schema_overridden,
        }),
        is_error: false,
        artifacts: Vec::new(),
    }
}

fn handle_validation_failure(
    state: &mut YieldToolState,
    data: Value,
    failed: &SchemaValidationResult,
    target: YieldTarget,
    is_terminal: bool,
    logical_call_id: LogicalCallId,
) -> ToolOutput {
    state.empty_failures = 0;
    if state.repair_failures < state.max_repair_retries {
        state.repair_failures = state.repair_failures.saturating_add(1);
        let remaining = state
            .max_repair_retries
            .saturating_sub(state.repair_failures);
        let nudge = state.schema.as_ref().map_or_else(
            || {
                format!(
                    "Output failed validation: {}. Repair retries remaining: {remaining}.",
                    failed.format_issues()
                )
            },
            |schema| schema.format_repair_nudge(failed, remaining, state.schema_mode),
        );
        return error_output(
            nudge.clone(),
            json!({
                "status": YieldStatus::RepairRequired,
                "issues": failed.issues,
                "remaining_retries": remaining,
                "nudge": nudge,
                "mode": state.schema_mode,
            }),
        );
    }

    let attempts = state.repair_failures.saturating_add(1);
    match state.schema_mode {
        OutputSchemaMode::Strict => {
            let summary = format!(
                "Strict outputSchema validation rejected payload after {attempts} failure(s): {}",
                failed.format_issues()
            );
            let record = YieldRecord {
                status: YieldStatus::Rejected,
                data: Some(data),
                error: Some(summary.clone()),
                target,
                complete: true,
                schema_overridden: false,
                logical_call_id,
            };
            push_record(state, record);
            state.has_incremental_sections = false;
            state.terminated = true;
            error_output(
                summary.clone(),
                json!({
                    "status": YieldStatus::Rejected,
                    "schema_violation": true,
                    "retries_exhausted": true,
                    "issues": failed.issues,
                    "error": summary,
                    "complete": true,
                }),
            )
        }
        OutputSchemaMode::Permissive => {
            state.repair_failures = 0;
            state.empty_failures = 0;
            if let YieldTarget::WorkPoolItem { key, ref item_id } = target {
                state.submitted_workpool_ids.insert(item_id.clone());
                let remaining: Vec<usize> = state
                    .workpool_items
                    .iter()
                    .filter(|candidate| !state.submitted_workpool_ids.contains(&candidate.id))
                    .map(|candidate| candidate.index)
                    .collect();
                let complete = remaining.is_empty();
                let record = YieldRecord {
                    status: YieldStatus::Success,
                    data: Some(data.clone()),
                    error: None,
                    target: target.clone(),
                    complete,
                    schema_overridden: true,
                    logical_call_id,
                };
                push_record(state, record);
                if complete {
                    state.terminated = true;
                }
                let message = if complete {
                    format!(
                        "Item {key} accepted with permissive schema override after {attempts} validation failure(s). All workpool items are complete; ending this turn."
                    )
                } else {
                    let rem_str = remaining
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!(
                        "Item {key} accepted with permissive schema override after {attempts} validation failure(s). Remaining item(s): {rem_str}."
                    )
                };
                return ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text: message }],
                    details_json: json!({
                        "status": YieldStatus::Success,
                        "key": key,
                        "item_id": item_id,
                        "data": data,
                        "target": target,
                        "complete": complete,
                        "schema_overridden": true,
                        "issues": failed.issues,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                };
            }

            let record = YieldRecord {
                status: YieldStatus::Success,
                data: Some(data.clone()),
                error: None,
                target: target.clone(),
                complete: is_terminal,
                schema_overridden: true,
                logical_call_id,
            };
            push_record(state, record);
            if is_terminal {
                state.has_incremental_sections = false;
                state.terminated = true;
            } else if matches!(target, YieldTarget::Incremental { .. }) {
                state.has_incremental_sections = true;
            }
            let message = format!(
                "Result accepted with permissive schema override after {attempts} validation failure(s)."
            );
            ToolOutput {
                content_blocks: vec![ContentBlock::Text { text: message }],
                details_json: json!({
                    "status": YieldStatus::Success,
                    "data": data,
                    "target": target,
                    "complete": is_terminal,
                    "schema_overridden": true,
                    "issues": failed.issues,
                }),
                is_error: false,
                artifacts: Vec::new(),
            }
        }
    }
}

fn validate_terminal_with_recovery(
    schema: Option<&OutputSchemaSpec>,
    data: &mut Value,
) -> Option<SchemaValidationResult> {
    let schema = schema?;
    let initial = schema.validate(data);
    if initial.is_valid() {
        return Some(initial);
    }
    if let Value::String(raw_str) = data {
        if let Ok(decoded) = serde_json::from_str::<Value>(raw_str) {
            if !decoded.is_null() {
                let rechecked = schema.validate(&decoded);
                if rechecked.is_valid() {
                    *data = decoded;
                    return Some(rechecked);
                }
            }
        }
    }
    Some(initial)
}

fn validate_incremental_labels(
    schema: &OutputSchemaSpec,
    labels: &[String],
    value: &Value,
) -> Option<SchemaValidationResult> {
    for label in labels {
        if let Some(res) = schema.validate_section(label, value) {
            if !res.is_valid() {
                return Some(res);
            }
        }
    }
    None
}

fn validate_incremental_with_recovery(
    schema: Option<&OutputSchemaSpec>,
    labels: &[String],
    data: &mut Value,
) -> Option<SchemaValidationResult> {
    let schema = schema?;
    let Some(first_failure) = validate_incremental_labels(schema, labels, data) else {
        return Some(SchemaValidationResult::ok());
    };
    if let Value::String(raw_str) = data {
        if let Ok(decoded) = serde_json::from_str::<Value>(raw_str) {
            if !decoded.is_null() && validate_incremental_labels(schema, labels, &decoded).is_none()
            {
                *data = decoded;
                return Some(SchemaValidationResult::ok());
            }
        }
    }
    Some(first_failure)
}

pub(super) fn assemble_records(
    records: &[YieldRecord],
    schema: Option<&OutputSchemaSpec>,
) -> Option<AssembledYield> {
    if records.is_empty() {
        return None;
    }
    if records
        .iter()
        .any(|rec| matches!(rec.status, YieldStatus::Aborted | YieldStatus::Rejected))
    {
        return None;
    }
    let last_terminal_idx = records.iter().rposition(|rec| {
        rec.status == YieldStatus::Success
            && matches!(rec.target, YieldTarget::Terminal { .. })
            && rec.data.is_some()
    });

    let start_idx = last_terminal_idx.map_or(0, |idx| idx.saturating_add(1));
    let mut sections = Map::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut has_sections = false;
    let mut schema_overridden = false;

    if let Some(tail) = records.get(start_idx..) {
        for rec in tail {
            if rec.status != YieldStatus::Success {
                continue;
            }
            let YieldTarget::Incremental { labels } = &rec.target else {
                continue;
            };
            let Some(val) = &rec.data else {
                continue;
            };
            has_sections = true;
            schema_overridden |= rec.schema_overridden;
            for label in labels {
                let shape = schema.and_then(|spec| spec.section_shape(label));
                let count = counts.get(label).copied().unwrap_or(0);
                if shape == Some(SectionShape::Scalar) {
                    sections.insert(label.clone(), val.clone());
                } else if count == 0 {
                    let initial = if shape == Some(SectionShape::Array) {
                        Value::Array(vec![val.clone()])
                    } else {
                        val.clone()
                    };
                    sections.insert(label.clone(), initial);
                } else {
                    let existing = sections.remove(label);
                    match existing {
                        Some(Value::Array(mut arr)) => {
                            arr.push(val.clone());
                            sections.insert(label.clone(), Value::Array(arr));
                        }
                        Some(prev) => {
                            sections.insert(label.clone(), Value::Array(vec![prev, val.clone()]));
                        }
                        None => {
                            sections.insert(label.clone(), Value::Array(vec![val.clone()]));
                        }
                    }
                }
                counts.insert(label.clone(), count.saturating_add(1));
            }
        }
    }

    if has_sections {
        return Some(AssembledYield {
            data: Value::Object(sections),
            schema_overridden,
        });
    }

    let idx = last_terminal_idx?;
    let terminal = records.get(idx)?;
    Some(AssembledYield {
        data: terminal.data.clone()?,
        schema_overridden: terminal.schema_overridden,
    })
}

fn push_record(state: &mut YieldToolState, record: YieldRecord) {
    if state.records.len() >= MAX_YIELD_RECORDS {
        state.records.remove(0);
    }
    state.records.push(record);
}

fn check_supported_root_fields(
    args: &Map<String, Value>,
    allowed: &[&str],
) -> Result<(), SdkError> {
    let unsupported: Vec<&str> = args
        .iter()
        .filter(|(key, val)| !val.is_null() && !allowed.contains(&key.as_str()))
        .map(|(key, _)| key.as_str())
        .collect();
    if unsupported.is_empty() {
        return Ok(());
    }
    Err(SdkError::InvalidArgument(format!(
        "yield arguments carry unsupported root field(s): {}; allowed fields: {}",
        unsupported.join(", "),
        allowed.join(", ")
    )))
}

fn parse_yield_error(value: Option<&Value>, has_data: bool) -> Result<Option<String>, SdkError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            if has_data
                && PLACEHOLDER_YIELD_ERRORS
                    .iter()
                    .any(|filler| trimmed.eq_ignore_ascii_case(filler))
            {
                return Ok(None);
            }
            Ok(Some(trimmed.to_owned()))
        }
        Some(_) => Err(SdkError::InvalidArgument(
            "`error` field must be a string".to_owned(),
        )),
    }
}

enum ParsedType {
    Terminal(String),
    Incremental(Vec<String>),
}

fn parse_yield_type(
    value: Option<&Value>,
    schema: Option<&OutputSchemaSpec>,
) -> Result<Option<ParsedType>, SdkError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(label)) => {
            let trimmed = label.trim();
            if trimmed.is_empty() {
                return Err(SdkError::InvalidArgument(
                    "`type` string must not be empty".to_owned(),
                ));
            }
            Ok(Some(ParsedType::Terminal(trimmed.to_owned())))
        }
        Some(Value::Array(items)) => {
            if items.is_empty() {
                return Err(SdkError::InvalidArgument(
                    "`type` array must not be empty".to_owned(),
                ));
            }
            let mut labels = Vec::with_capacity(items.len());
            for item in items {
                let Some(text) = item.as_str() else {
                    return Err(SdkError::InvalidArgument(
                        "`type` array elements must be non-empty strings".to_owned(),
                    ));
                };
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    return Err(SdkError::InvalidArgument(
                        "`type` array elements must not be empty".to_owned(),
                    ));
                }
                labels.push(trimmed.to_owned());
            }
            if labels.len() == 1
                && labels.first().map(String::as_str) == Some("result")
                && !schema.is_some_and(|spec| {
                    spec.known_section_labels()
                        .iter()
                        .any(|known| known == "result")
                })
            {
                return Ok(Some(ParsedType::Terminal("result".to_owned())));
            }
            Ok(Some(ParsedType::Incremental(labels)))
        }
        Some(_) => Err(SdkError::InvalidArgument(
            "`type` must be a string or non-empty array of strings".to_owned(),
        )),
    }
}

fn error_output(text: String, details_json: Value) -> ToolOutput {
    ToolOutput {
        content_blocks: vec![ContentBlock::Text { text }],
        details_json,
        is_error: true,
        artifacts: Vec::new(),
    }
}
