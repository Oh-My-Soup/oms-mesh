//! Integration tests for `OutputSchemaSpec` validation and `YieldTool` (`oms_sdk::Tool`)
//! terminal, incremental, workpool, repair-nudge, and secret-redaction behavior.
#![forbid(unsafe_code)]

use std::sync::Arc;

use oms_contracts::{BranchId, LogicalCallId, SessionId, ToolInvocation, TurnId};
use oms_mesh::structured::{
    MAX_SCHEMA_DEPTH, MAX_SCHEMA_REPAIR_RETRIES, OutputSchemaMode, OutputSchemaSpec,
    StructuredError, WorkPoolYieldItem, YIELD_TOOL_ID, YieldStatus, YieldTool, YieldToolConfig,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, ProgressReporter, SdkError, Tool,
    ToolExecutionContext,
};
use serde_json::{Value, json};

fn make_ctx(cancel: CancelSignal) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("yield requires no host caps")),
        progress: ProgressReporter::noop(LogicalCallId::initial()),
        cancel,
        earlier_settled: EarlierSettled::default(),
    }
}

fn make_invocation(call_num: u64, arguments_json: Value) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::new(call_num),
        tool_id: YIELD_TOOL_ID.to_owned(),
        arguments_json,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: Vec::new(),
    }
}

#[cfg(test)]
fn review_schema() -> OutputSchemaSpec {
    OutputSchemaSpec::from_json_value(json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["verdict", "score", "findings"],
        "properties": {
            "verdict": {
                "type": "string",
                "enum": ["approve", "request_changes", "comment"]
            },
            "score": {
                "type": "integer",
                "minimum": 0,
                "maximum": 100
            },
            "confidence": {
                "type": "number",
                "exclusiveMinimum": 0.0,
                "exclusiveMaximum": 1.0
            },
            "passed": {
                "type": "boolean"
            },
            "summary": {
                "type": "string",
                "minLength": 3,
                "maxLength": 40
            },
            "findings": {
                "type": "array",
                "minItems": 0,
                "maxItems": 4,
                "uniqueItems": true,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["path", "severity"],
                    "properties": {
                        "path": { "type": "string", "minLength": 1 },
                        "severity": { "type": "string", "enum": ["low", "medium", "high"] },
                        "line": { "type": "integer", "minimum": 1, "multipleOf": 1 }
                    }
                }
            }
        }
    }))
    .unwrap()
}

#[test]
fn output_schema_validates_objects_arrays_primitives_required_enum_properties_and_bounds() {
    let schema = review_schema();
    assert_eq!(schema.required_fields(), &["verdict", "score", "findings"]);
    assert!(schema.rejects_unknown_sections());
    assert!(schema.is_known_section("findings"));
    assert!(!schema.is_known_section("unknown_section"));

    let valid = json!({
        "verdict": "approve",
        "score": 95,
        "confidence": 0.85,
        "passed": true,
        "summary": "Looks clean and well tested",
        "findings": [
            { "path": "src/lib.rs", "severity": "low", "line": 42 }
        ]
    });
    assert!(schema.validate(&valid).is_valid());

    // Missing required field, enum mismatch, integer bound violation, float exclusive bound,
    // duplicate array items, string length bound, and unexpected additional property.
    let invalid = json!({
        "verdict": "ship_it",
        "score": 150,
        "confidence": 1.0,
        "passed": "yes",
        "summary": "no",
        "extra_key": 123,
        "findings": [
            { "path": "a.rs", "severity": "high", "line": 0 },
            { "path": "a.rs", "severity": "high", "line": 0 }
        ]
    });
    let result = schema.validate(&invalid);
    assert!(!result.is_valid());
    let keywords: Vec<&str> = result
        .issues
        .iter()
        .map(|issue| issue.keyword.as_str())
        .collect();
    assert!(keywords.contains(&"enum"), "{keywords:?}");
    assert!(keywords.contains(&"maximum"), "{keywords:?}");
    assert!(keywords.contains(&"exclusiveMaximum"), "{keywords:?}");
    assert!(keywords.contains(&"type"), "{keywords:?}");
    assert!(keywords.contains(&"minLength"), "{keywords:?}");
    assert!(keywords.contains(&"additionalProperties"), "{keywords:?}");
    assert!(keywords.contains(&"uniqueItems"), "{keywords:?}");
    assert!(keywords.contains(&"minimum"), "{keywords:?}");

    // Float with fractional part fails `integer` check.
    let float_for_int = json!({
        "verdict": "comment",
        "score": 42.5,
        "findings": []
    });
    let int_check = schema.validate(&float_for_int);
    assert!(!int_check.is_valid());
    assert_eq!(int_check.issues[0].path, "score");
    assert_eq!(int_check.issues[0].keyword, "type");
}

#[test]
fn output_schema_rejects_refs_unknown_keywords_inverted_bounds_and_excessive_depth() {
    let invalid_schemas = [
        json!(false),
        json!("string_schema"),
        json!({ "$ref": "#/definitions/Foo" }),
        json!({ "type": "unknown_primitive" }),
        json!({ "type": "string", "minLength": 10, "maxLength": 5 }),
        json!({ "type": "number", "minimum": 10, "maximum": 2 }),
        json!({ "type": "number", "multipleOf": 0 }),
        json!({ "type": "array", "minItems": 5, "maxItems": 2 }),
        json!({ "type": "object", "minProperties": 4, "maxProperties": 1 }),
        json!({ "type": "string", "enum": [] }),
        json!({ "type": "object", "unsupportedKeyword": true }),
    ];

    for bad in invalid_schemas {
        assert!(
            OutputSchemaSpec::from_json_value(bad.clone()).is_err(),
            "expected fail-closed rejection for schema {bad}"
        );
    }

    // Build a schema deeper than MAX_SCHEMA_DEPTH.
    let mut deep = json!({ "type": "string" });
    for _ in 0..=MAX_SCHEMA_DEPTH {
        deep = json!({
            "type": "object",
            "properties": { "next": deep }
        });
    }
    assert!(matches!(
        OutputSchemaSpec::from_json_value(deep),
        Err(StructuredError::LimitReached { .. })
    ));
}

#[test]
fn output_schema_validates_combinators_and_roundtrips_through_serde() {
    let schema = OutputSchemaSpec::from_json_value(json!({
        "oneOf": [
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["ok", "value"],
                "properties": {
                    "ok": { "const": true },
                    "value": { "type": "integer", "multipleOf": 5 }
                }
            },
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["ok", "reason"],
                "properties": {
                    "ok": { "const": false },
                    "reason": { "type": "string", "minLength": 1 }
                }
            }
        ]
    }))
    .unwrap();

    let encoded = serde_json::to_string(&schema).unwrap();
    let decoded: OutputSchemaSpec = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, schema);

    assert!(
        decoded
            .validate(&json!({ "ok": true, "value": 15 }))
            .is_valid()
    );
    assert!(
        decoded
            .validate(&json!({ "ok": false, "reason": "blocked" }))
            .is_valid()
    );
    assert!(
        !decoded
            .validate(&json!({ "ok": true, "value": 7 }))
            .is_valid()
    );
    assert!(
        !decoded
            .validate(&json!({ "ok": false, "reason": "" }))
            .is_valid()
    );
}

#[tokio::test]
async fn yield_tool_accepts_valid_terminal_payload_and_recovers_json_encoded_string() {
    let tool = YieldTool::with_schema(review_schema());
    let desc = tool.descriptor();
    assert_eq!(desc.tool_id, YIELD_TOOL_ID);
    assert_eq!(desc.required_capabilities.len(), 0);

    // Submit a JSON-encoded string matching the schema (lossless recovery path).
    let encoded_payload = serde_json::to_string(&json!({
        "verdict": "approve",
        "score": 100,
        "findings": []
    }))
    .unwrap();
    let out = tool
        .execute(
            make_invocation(1, json!({ "data": encoded_payload, "error": "none" })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();

    assert!(!out.is_error);
    assert!(tool.is_terminated());
    assert_eq!(tool.repair_failures(), 0);
    let assembled = tool.assembled_output().unwrap();
    assert!(!assembled.schema_overridden);
    assert_eq!(assembled.data["verdict"], "approve");
    assert_eq!(assembled.data["score"], 100);
}

#[tokio::test]
async fn yield_tool_emits_bounded_repair_nudges_and_strictly_rejects_when_exhausted() {
    let config = YieldToolConfig {
        output_schema: Some(review_schema()),
        schema_mode: OutputSchemaMode::Strict,
        max_repair_retries: 2,
        ..YieldToolConfig::default()
    };
    let tool = YieldTool::new(config).unwrap();

    // First failure -> repair nudge with 1 retry remaining.
    let first = tool
        .execute(
            make_invocation(1, json!({ "data": { "verdict": "approve" } })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(first.is_error);
    assert!(!tool.is_terminated());
    assert_eq!(
        first.details_json["status"],
        json!(YieldStatus::RepairRequired)
    );
    assert_eq!(first.details_json["remaining_retries"], 1);
    assert_eq!(tool.repair_failures(), 1);

    // Second failure -> repair nudge with 0 retries remaining.
    let second = tool
        .execute(
            make_invocation(
                2,
                json!({ "data": { "verdict": "invalid", "score": 10, "findings": [] } }),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(second.is_error);
    assert!(!tool.is_terminated());
    assert_eq!(
        second.details_json["status"],
        json!(YieldStatus::RepairRequired)
    );
    assert_eq!(second.details_json["remaining_retries"], 0);
    assert_eq!(tool.repair_failures(), 2);

    // Third failure exhausts the bounded retry budget -> strict fail-closed terminal rejection.
    let third = tool
        .execute(
            make_invocation(
                3,
                json!({ "data": { "verdict": "invalid", "score": -1, "findings": [] } }),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(third.is_error);
    assert!(tool.is_terminated());
    assert_eq!(third.details_json["status"], json!(YieldStatus::Rejected));
    assert_eq!(third.details_json["schema_violation"], true);
    assert_eq!(third.details_json["retries_exhausted"], true);
    assert!(tool.assembled_output().is_none());

    // Config exceeding MAX_SCHEMA_REPAIR_RETRIES fails closed.
    let bad_cfg = YieldToolConfig {
        max_repair_retries: MAX_SCHEMA_REPAIR_RETRIES + 1,
        ..YieldToolConfig::default()
    };
    assert!(matches!(
        YieldTool::new(bad_cfg),
        Err(StructuredError::LimitReached { .. })
    ));
}

#[tokio::test]
async fn yield_tool_permissive_mode_overrides_after_exhausting_repair_nudges() {
    let config = YieldToolConfig {
        output_schema: Some(review_schema()),
        schema_mode: OutputSchemaMode::Permissive,
        max_repair_retries: 1,
        ..YieldToolConfig::default()
    };
    let tool = YieldTool::new(config).unwrap();

    let first = tool
        .execute(
            make_invocation(1, json!({ "data": { "verdict": "nope" } })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(first.is_error);
    assert!(!tool.is_terminated());

    let second = tool
        .execute(
            make_invocation(2, json!({ "data": { "verdict": "nope" } })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(!second.is_error);
    assert!(tool.is_terminated());
    assert_eq!(second.details_json["schema_overridden"], true);
    let assembled = tool.assembled_output().unwrap();
    assert!(assembled.schema_overridden);
    assert_eq!(assembled.data["verdict"], "nope");
}

#[tokio::test]
async fn yield_tool_assembles_incremental_sections_and_validates_on_terminal_finalize() {
    let tool = YieldTool::with_schema(review_schema());

    // Unknown section rejected fail-closed under `additionalProperties: false`.
    let unknown_err = tool
        .execute(
            make_invocation(1, json!({ "type": ["nonexistent"], "data": "x" })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(unknown_err, SdkError::InvalidArgument(_)));

    // Submit incremental sections.
    let s1 = tool
        .execute(
            make_invocation(2, json!({ "type": ["verdict"], "data": "request_changes" })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(!s1.is_error);
    assert!(!tool.is_terminated());

    let s2 = tool
        .execute(
            make_invocation(3, json!({ "type": ["score"], "data": 70 })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(!s2.is_error);

    let s3 = tool
        .execute(
            make_invocation(
                4,
                json!({
                    "type": ["findings"],
                    "data": { "path": "src/main.rs", "severity": "high", "line": 12 }
                }),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(!s3.is_error);
    assert!(!tool.is_terminated());

    // Finalize incremental sections with data-less terminal label.
    let finalized = tool
        .execute(
            make_invocation(5, json!({ "type": "result" })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(!finalized.is_error);
    assert!(tool.is_terminated());

    let assembled = tool.assembled_output().unwrap();
    assert_eq!(assembled.data["verdict"], "request_changes");
    assert_eq!(assembled.data["score"], 70);
    assert_eq!(assembled.data["findings"].as_array().unwrap().len(), 1);
    assert_eq!(assembled.data["findings"][0]["path"], "src/main.rs");

    // Resetting turn state clears accumulated records for a follow-up turn.
    tool.reset_turn_state();
    assert!(!tool.is_terminated());
    assert_eq!(tool.records().len(), 0);
}

#[tokio::test]
async fn yield_tool_aborts_after_exhausting_empty_submission_retries_and_rejects_data_error_conflict()
 {
    let config = YieldToolConfig {
        max_empty_retries: 2,
        ..YieldToolConfig::default()
    };
    let tool = YieldTool::new(config).unwrap();

    // Conflict between data and genuine error fails immediately.
    let conflict = tool
        .execute(
            make_invocation(1, json!({ "data": { "x": 1 }, "error": "disk full" })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(conflict, SdkError::InvalidArgument(_)));

    // Unsupported root field fails closed.
    let extra = tool
        .execute(
            make_invocation(2, json!({ "data": { "x": 1 }, "rogue": true })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(extra, SdkError::InvalidArgument(_)));

    // Two empty retries produce repair nudges; third aborts the subagent.
    let e1 = tool
        .execute(
            make_invocation(3, json!({})),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(e1.is_error);
    assert!(!tool.is_terminated());
    assert_eq!(tool.empty_failures(), 1);

    let e2 = tool
        .execute(
            make_invocation(4, json!({})),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(e2.is_error);
    assert!(!tool.is_terminated());
    assert_eq!(tool.empty_failures(), 2);

    let e3 = tool
        .execute(
            make_invocation(5, json!({})),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(e3.is_error);
    assert!(tool.is_terminated());
    assert_eq!(e3.details_json["status"], json!(YieldStatus::Aborted));
    assert_eq!(e3.details_json["empty_retries_exhausted"], true);
}

#[tokio::test]
async fn yield_tool_workpool_keyed_mode_tracks_remaining_items_and_blocks_duplicate_keys() {
    let config = YieldToolConfig {
        workpool_items: vec![
            WorkPoolYieldItem {
                index: 1,
                id: "pool#1".to_owned(),
            },
            WorkPoolYieldItem {
                index: 2,
                id: "pool#2".to_owned(),
            },
        ],
        ..YieldToolConfig::default()
    };
    let tool = YieldTool::new(config).unwrap();

    // Unknown key rejected.
    assert!(matches!(
        tool.execute(
            make_invocation(1, json!({ "key": 9, "data": "x" })),
            make_ctx(CancelSignal::never()),
        )
        .await,
        Err(SdkError::InvalidArgument(_))
    ));

    let first = tool
        .execute(
            make_invocation(2, json!({ "key": 1, "data": { "done": true } })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(!first.is_error);
    assert_eq!(first.details_json["complete"], false);
    assert!(!tool.is_terminated());

    // Duplicate key submission rejected.
    assert!(matches!(
        tool.execute(
            make_invocation(3, json!({ "key": 1, "data": { "done": true } })),
            make_ctx(CancelSignal::never()),
        )
        .await,
        Err(SdkError::InvalidArgument(_))
    ));

    let second = tool
        .execute(
            make_invocation(4, json!({ "key": 2, "error": "timeout fetching URL" })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(!second.is_error);
    assert_eq!(second.details_json["complete"], true);
    assert!(tool.is_terminated());
}

#[tokio::test]
async fn yield_tool_enforces_payload_size_limit_cancellation_and_redacts_secrets_in_debug() {
    let config = YieldToolConfig {
        max_payload_bytes: 128,
        ..YieldToolConfig::default()
    };
    let tool = YieldTool::new(config).unwrap();

    // Cancelled execution fails immediately before mutating state.
    let (cancel_tx, cancel_sig) = CancelSignal::channel();
    cancel_tx.send(true).unwrap();
    let cancelled = tool
        .execute(
            make_invocation(1, json!({ "data": "ok" })),
            make_ctx(cancel_sig),
        )
        .await
        .unwrap_err();
    assert!(matches!(cancelled, SdkError::Cancelled(_)));
    assert!(!tool.is_terminated());

    // Oversized payload fails closed.
    let oversized = tool
        .execute(
            make_invocation(2, json!({ "data": "x".repeat(256) })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(oversized.is_error);
    assert_eq!(oversized.details_json["payload_too_large"], true);

    // Explicit abort redacts secrets/invitations in records and Debug output.
    let secret_tool = YieldTool::unconstrained();
    let secret_msg = "failed with Bearer supersecretvalue123 and sk-abcdefghijklmnopqrstuvwxyz";
    let aborted = secret_tool
        .execute(
            make_invocation(3, json!({ "error": secret_msg })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(!aborted.is_error);
    let record_debug = format!("{:?}", secret_tool.records());
    assert!(
        !record_debug.contains("supersecretvalue123"),
        "{record_debug}"
    );
    assert!(
        !record_debug.contains("abcdefghijklmnopqrstuvwxyz"),
        "{record_debug}"
    );
}

#[tokio::test]
async fn yield_tool_workpool_permissive_override_tracks_submitted_keys_resets_retries_and_completes_batch()
 {
    let config = YieldToolConfig {
        output_schema: Some(review_schema()),
        schema_mode: OutputSchemaMode::Permissive,
        max_repair_retries: 1,
        workpool_items: vec![
            WorkPoolYieldItem {
                index: 1,
                id: "pool#1".to_owned(),
            },
            WorkPoolYieldItem {
                index: 2,
                id: "pool#2".to_owned(),
            },
        ],
        ..YieldToolConfig::default()
    };
    let tool = YieldTool::new(config).unwrap();

    // Item 1: first invalid attempt requests repair; second exhausts retries and overrides.
    let item1_nudge = tool
        .execute(
            make_invocation(1, json!({ "key": 1, "data": { "verdict": "bad" } })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(item1_nudge.is_error);
    assert_eq!(
        item1_nudge.details_json["status"],
        json!(YieldStatus::RepairRequired)
    );
    assert_eq!(tool.repair_failures(), 1);

    let item1_override = tool
        .execute(
            make_invocation(2, json!({ "key": 1, "data": { "verdict": "still-bad" } })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(!item1_override.is_error);
    assert_eq!(item1_override.details_json["schema_overridden"], true);
    assert_eq!(item1_override.details_json["complete"], false);
    assert_eq!(item1_override.details_json["item_id"], "pool#1");
    assert!(!tool.is_terminated());
    assert_eq!(tool.repair_failures(), 0);

    // Duplicate key 1 must still be blocked after permissive override.
    assert!(matches!(
        tool.execute(
            make_invocation(3, json!({ "key": 1, "data": { "verdict": "dup" } })),
            make_ctx(CancelSignal::never()),
        )
        .await,
        Err(SdkError::InvalidArgument(_))
    ));

    // Item 2 gets a fresh repair retry budget before permissive override completes the batch.
    let item2_nudge = tool
        .execute(
            make_invocation(4, json!({ "key": 2, "data": { "verdict": "bad2" } })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(item2_nudge.is_error);
    assert_eq!(
        item2_nudge.details_json["status"],
        json!(YieldStatus::RepairRequired)
    );
    assert_eq!(tool.repair_failures(), 1);

    let item2_override = tool
        .execute(
            make_invocation(5, json!({ "key": 2, "data": { "verdict": "still-bad2" } })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(!item2_override.is_error);
    assert_eq!(item2_override.details_json["schema_overridden"], true);
    assert_eq!(item2_override.details_json["complete"], true);
    assert!(tool.is_terminated());
    assert_eq!(tool.repair_failures(), 0);
}

#[tokio::test]
async fn yield_tool_incremental_permissive_override_resets_retries_and_preserves_override_on_finalize()
 {
    let config = YieldToolConfig {
        output_schema: Some(review_schema()),
        schema_mode: OutputSchemaMode::Permissive,
        max_repair_retries: 1,
        ..YieldToolConfig::default()
    };
    let tool = YieldTool::new(config).unwrap();

    // Section 1 fails once (nudge) then overrides permissively and resets repair_failures.
    let nudge1 = tool
        .execute(
            make_invocation(1, json!({ "type": ["score"], "data": "not-an-int" })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(nudge1.is_error);
    let override1 = tool
        .execute(
            make_invocation(2, json!({ "type": ["score"], "data": "still-not-an-int" })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(!override1.is_error);
    assert_eq!(override1.details_json["schema_overridden"], true);
    assert_eq!(tool.repair_failures(), 0);

    // Next section still receives a repair nudge (repair_failures was reset).
    let nudge2 = tool
        .execute(
            make_invocation(3, json!({ "type": ["verdict"], "data": "bogus" })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(nudge2.is_error);
    assert_eq!(
        nudge2.details_json["status"],
        json!(YieldStatus::RepairRequired)
    );

    // Supply valid sections so the finalized object passes full validation, yet the prior
    // permissive override must remain recorded on the finalized terminal yield.
    assert!(
        !tool
            .execute(
                make_invocation(4, json!({ "type": ["verdict"], "data": "approve" })),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap()
            .is_error
    );
    assert!(
        !tool
            .execute(
                make_invocation(5, json!({ "type": ["score"], "data": 90 })),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap()
            .is_error
    );
    assert!(
        !tool
            .execute(
                make_invocation(
                    6,
                    json!({
                        "type": ["findings"],
                        "data": { "path": "src/lib.rs", "severity": "low" }
                    }),
                ),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap()
            .is_error
    );

    let finalized = tool
        .execute(
            make_invocation(7, json!({ "type": "result" })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(!finalized.is_error);
    assert_eq!(finalized.details_json["schema_overridden"], true);
    let assembled = tool.assembled_output().unwrap();
    assert!(assembled.schema_overridden);
}

#[tokio::test]
async fn yield_tool_rejects_subsequent_yields_after_strict_rejection_or_abort() {
    let strict_tool = YieldTool::new(YieldToolConfig {
        output_schema: Some(review_schema()),
        schema_mode: OutputSchemaMode::Strict,
        max_repair_retries: 0,
        ..YieldToolConfig::default()
    })
    .unwrap();

    let rejected = strict_tool
        .execute(
            make_invocation(1, json!({ "data": { "verdict": "invalid" } })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert_eq!(
        rejected.details_json["status"],
        json!(YieldStatus::Rejected)
    );
    assert!(strict_tool.is_terminated());

    // Subsequent valid yield must fail closed once terminated.
    let after_reject = strict_tool
        .execute(
            make_invocation(
                2,
                json!({ "data": { "verdict": "approve", "score": 99, "findings": [] } }),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await;
    assert!(matches!(after_reject, Err(SdkError::InvalidArgument(_))));
    assert!(strict_tool.assembled_output().is_none());

    // Aborted yield also blocks subsequent submissions until reset_turn_state.
    let aborted_tool = YieldTool::unconstrained();
    aborted_tool
        .execute(
            make_invocation(1, json!({ "error": "cannot continue" })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(aborted_tool.is_terminated());
    assert!(matches!(
        aborted_tool
            .execute(
                make_invocation(2, json!({ "data": { "ok": true } })),
                make_ctx(CancelSignal::never()),
            )
            .await,
        Err(SdkError::InvalidArgument(_))
    ));
    assert!(aborted_tool.assembled_output().is_none());
}

#[tokio::test]
async fn output_schema_validate_section_allows_arbitrary_elements_for_untyped_array_sections() {
    let schema = OutputSchemaSpec::from_json_value(json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["notes"],
        "properties": {
            "notes": { "type": "array" }
        }
    }))
    .unwrap();

    assert!(
        schema
            .validate_section("notes", &json!("scalar"))
            .unwrap()
            .is_valid()
    );
    assert!(
        schema
            .validate_section("notes", &json!({ "detail": 42 }))
            .unwrap()
            .is_valid()
    );

    let tool = YieldTool::with_schema(schema);
    assert!(
        !tool
            .execute(
                make_invocation(1, json!({ "type": ["notes"], "data": "first note" })),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap()
            .is_error
    );
    assert!(
        !tool
            .execute(
                make_invocation(2, json!({ "type": ["notes"], "data": { "k": "v" } })),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap()
            .is_error
    );
    let finalized = tool
        .execute(
            make_invocation(3, json!({ "type": "result" })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(!finalized.is_error);
    assert_eq!(
        tool.assembled_output().unwrap().data,
        json!({ "notes": ["first note", { "k": "v" }] })
    );
}

#[test]
fn output_schema_preserves_large_integer_precision_and_validates_unique_arrays_linearly() {
    let const_schema = OutputSchemaSpec::from_json_value(json!({
        "const": 9_007_199_254_740_992_u64
    }))
    .unwrap();
    assert!(
        const_schema
            .validate(&json!(9_007_199_254_740_992_u64))
            .is_valid()
    );
    assert!(
        const_schema
            .validate(&json!(9_007_199_254_740_992.0_f64))
            .is_valid()
    );
    assert!(
        !const_schema
            .validate(&json!(9_007_199_254_740_993_u64))
            .is_valid()
    );

    let enum_schema = OutputSchemaSpec::from_json_value(json!({
        "enum": [9_007_199_254_740_992_u64, -9_007_199_254_740_992_i64]
    }))
    .unwrap();
    assert!(
        enum_schema
            .validate(&json!(9_007_199_254_740_992_u64))
            .is_valid()
    );
    assert!(
        !enum_schema
            .validate(&json!(9_007_199_254_740_993_u64))
            .is_valid()
    );
    assert!(
        !enum_schema
            .validate(&json!(-9_007_199_254_740_993_i64))
            .is_valid()
    );

    let unique_schema = OutputSchemaSpec::from_json_value(json!({
        "type": "array",
        "uniqueItems": true
    }))
    .unwrap();
    assert!(
        unique_schema
            .validate(&json!([
                9_007_199_254_740_992_u64,
                9_007_199_254_740_993_u64
            ]))
            .is_valid()
    );
    assert!(
        unique_schema
            .validate(&json!([u64::MAX, 18_446_744_073_709_551_616.0_f64]))
            .is_valid()
    );
    assert!(
        !unique_schema
            .validate(&json!([
                9_007_199_254_740_992_u64,
                9_007_199_254_740_992.0_f64
            ]))
            .is_valid()
    );
    assert!(
        !unique_schema
            .validate(&json!([i64::MIN, -9_223_372_036_854_775_808.0_f64]))
            .is_valid()
    );
    assert!(!unique_schema.validate(&json!([0, -0.0])).is_valid());

    // Large distinct array validates in linear time without quadratic blowup.
    let mut large_unique: Vec<Value> = (0_u64..10_000).map(|val| json!(val)).collect();
    assert!(
        unique_schema
            .validate(&Value::Array(large_unique.clone()))
            .is_valid()
    );
    large_unique.push(json!(9_999_u64));
    let dup = unique_schema.validate(&Value::Array(large_unique));
    assert!(!dup.is_valid());
    assert_eq!(dup.issues[0].keyword, "uniqueItems");
}

#[tokio::test]
async fn yield_tool_assembled_output_returns_none_after_incremental_strict_rejection_or_abort() {
    // Incremental section succeeds, then a second incremental section exhausts strict repair retries.
    let inc_reject_tool = YieldTool::new(YieldToolConfig {
        output_schema: Some(review_schema()),
        schema_mode: OutputSchemaMode::Strict,
        max_repair_retries: 0,
        ..YieldToolConfig::default()
    })
    .unwrap();
    assert!(
        !inc_reject_tool
            .execute(
                make_invocation(1, json!({ "type": ["verdict"], "data": "approve" })),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap()
            .is_error
    );
    let inc_rejected = inc_reject_tool
        .execute(
            make_invocation(2, json!({ "type": ["score"], "data": "not-an-integer" })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert_eq!(
        inc_rejected.details_json["status"],
        json!(YieldStatus::Rejected)
    );
    assert!(inc_reject_tool.is_terminated());
    assert!(inc_reject_tool.assembled_output().is_none());

    // Incremental section succeeds, then terminal finalize fails strict full-schema validation.
    let finalize_reject_tool = YieldTool::new(YieldToolConfig {
        output_schema: Some(review_schema()),
        schema_mode: OutputSchemaMode::Strict,
        max_repair_retries: 0,
        ..YieldToolConfig::default()
    })
    .unwrap();
    assert!(
        !finalize_reject_tool
            .execute(
                make_invocation(1, json!({ "type": ["verdict"], "data": "approve" })),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap()
            .is_error
    );
    let finalize_rejected = finalize_reject_tool
        .execute(
            make_invocation(2, json!({ "type": "result" })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert_eq!(
        finalize_rejected.details_json["status"],
        json!(YieldStatus::Rejected)
    );
    assert!(finalize_reject_tool.is_terminated());
    assert!(finalize_reject_tool.assembled_output().is_none());

    // Incremental section succeeds, then explicit abort terminates the turn.
    let abort_tool = YieldTool::with_schema(review_schema());
    assert!(
        !abort_tool
            .execute(
                make_invocation(1, json!({ "type": ["verdict"], "data": "comment" })),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap()
            .is_error
    );
    let aborted = abort_tool
        .execute(
            make_invocation(2, json!({ "type": ["score"], "error": "cannot score" })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert_eq!(aborted.details_json["status"], json!(YieldStatus::Aborted));
    assert!(abort_tool.is_terminated());
    assert!(abort_tool.assembled_output().is_none());

    // Incremental section succeeds, then empty-yield exhaustion aborts the turn.
    let empty_abort_tool = YieldTool::new(YieldToolConfig {
        output_schema: Some(review_schema()),
        max_empty_retries: 0,
        ..YieldToolConfig::default()
    })
    .unwrap();
    assert!(
        !empty_abort_tool
            .execute(
                make_invocation(1, json!({ "type": ["verdict"], "data": "approve" })),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap()
            .is_error
    );
    let exhausted = empty_abort_tool
        .execute(
            make_invocation(2, json!({})),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert_eq!(
        exhausted.details_json["status"],
        json!(YieldStatus::Aborted)
    );
    assert!(empty_abort_tool.is_terminated());
    assert!(empty_abort_tool.assembled_output().is_none());

    // Resetting turn state clears prior rejection/abort records for a clean follow-up turn.
    finalize_reject_tool.reset_turn_state();
    assert!(!finalize_reject_tool.is_terminated());
    assert!(
        !finalize_reject_tool
            .execute(
                make_invocation(
                    3,
                    json!({ "data": { "verdict": "approve", "score": 90, "findings": [] } }),
                ),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap()
            .is_error
    );
    assert_eq!(
        finalize_reject_tool.assembled_output().unwrap().data["score"],
        90
    );
}

#[tokio::test]
async fn yield_tool_multi_label_incremental_recovery_revalidates_all_labels() {
    let schema = OutputSchemaSpec::from_json_value(json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "summary": { "type": "string" },
            "score": { "type": "integer" },
            "count": { "type": "integer" }
        }
    }))
    .unwrap();
    let tool = YieldTool::new(YieldToolConfig {
        output_schema: Some(schema),
        schema_mode: OutputSchemaMode::Strict,
        max_repair_retries: 2,
        ..YieldToolConfig::default()
    })
    .unwrap();

    // "42" matches `summary` (string), decodes to `42` for `score` (integer), which violates
    // `summary`: recovery must reject in either label order without mutating and accepting.
    let mismatch_forward = tool
        .execute(
            make_invocation(1, json!({ "type": ["summary", "score"], "data": "42" })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(mismatch_forward.is_error);
    assert_eq!(
        mismatch_forward.details_json["status"],
        json!(YieldStatus::RepairRequired)
    );

    let mismatch_reverse = tool
        .execute(
            make_invocation(2, json!({ "type": ["score", "summary"], "data": "42" })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(mismatch_reverse.is_error);
    assert_eq!(
        mismatch_reverse.details_json["status"],
        json!(YieldStatus::RepairRequired)
    );
    assert!(tool.assembled_output().is_none());

    // When decoded `42` satisfies every label (`score` and `count`), recovery succeeds cleanly.
    let recovered = tool
        .execute(
            make_invocation(3, json!({ "type": ["score", "count"], "data": "42" })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(!recovered.is_error);
    let finalized = tool
        .execute(
            make_invocation(4, json!({ "type": "result" })),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(!finalized.is_error);
    assert_eq!(
        tool.assembled_output().unwrap().data,
        json!({ "score": 42, "count": 42 })
    );
}

#[test]
fn output_schema_multiple_of_enforces_exact_decimal_divisibility() {
    let billion_schema = OutputSchemaSpec::from_json_value(json!({
        "type": "number",
        "multipleOf": 1_000_000_000
    }))
    .unwrap();
    assert!(!billion_schema.validate(&json!(1_000_000_001)).is_valid());
    assert!(billion_schema.validate(&json!(2_000_000_000)).is_valid());
    assert!(billion_schema.validate(&json!(0)).is_valid());

    let unit_schema = OutputSchemaSpec::from_json_value(json!({
        "type": "number",
        "multipleOf": 1
    }))
    .unwrap();
    assert!(!unit_schema.validate(&json!(1e-10)).is_valid());
    assert!(!unit_schema.validate(&json!(1.000_000_000_5)).is_valid());
    assert!(unit_schema.validate(&json!(42.0)).is_valid());

    let tenth_schema = OutputSchemaSpec::from_json_value(json!({
        "type": "number",
        "multipleOf": 0.1
    }))
    .unwrap();
    assert!(tenth_schema.validate(&json!(0.3)).is_valid());
    assert!(!tenth_schema.validate(&json!(0.35)).is_valid());

    let cent_schema = OutputSchemaSpec::from_json_value(json!({
        "type": "number",
        "multipleOf": 0.01
    }))
    .unwrap();
    assert!(cent_schema.validate(&json!(1.15)).is_valid());
    assert!(cent_schema.validate(&json!(-0.0)).is_valid());
    assert!(!cent_schema.validate(&json!(1.155)).is_valid());

    let quarter_schema = OutputSchemaSpec::from_json_value(json!({
        "type": "number",
        "multipleOf": 0.25
    }))
    .unwrap();
    assert!(quarter_schema.validate(&json!(1.0)).is_valid());
    assert!(!quarter_schema.validate(&json!(0.3)).is_valid());

    let even_schema = OutputSchemaSpec::from_json_value(json!({
        "type": "integer",
        "multipleOf": 2
    }))
    .unwrap();
    assert!(
        even_schema
            .validate(&json!(9_007_199_254_740_992_u64))
            .is_valid()
    );
    assert!(
        !even_schema
            .validate(&json!(9_007_199_254_740_993_u64))
            .is_valid()
    );
}
