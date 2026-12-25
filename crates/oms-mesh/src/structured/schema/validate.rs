//! Runtime JSON value validator against compiled [`SchemaNode`] trees.

use std::cmp::Ordering;

use serde_json::{Map, Number, Value};

use super::{
    AdditionalProperties, JsonValueType, MAX_SCHEMA_DEPTH, MAX_VALIDATION_ISSUES, SchemaNode,
    SchemaValidationIssue,
};

pub(super) fn validate_node(
    node: &SchemaNode,
    value: &Value,
    path: &str,
    depth: usize,
    issues: &mut Vec<SchemaValidationIssue>,
) {
    if issues.len() >= MAX_VALIDATION_ISSUES {
        return;
    }
    if depth > MAX_SCHEMA_DEPTH {
        push_issue(
            issues,
            path,
            "depth",
            format!("value nesting exceeds maximum schema depth {MAX_SCHEMA_DEPTH}"),
        );
        return;
    }

    if !node.types.is_empty() && !node.types.iter().any(|kind| kind.matches(value)) {
        let expected = node
            .types
            .iter()
            .copied()
            .map(JsonValueType::as_str)
            .collect::<Vec<_>>()
            .join(" | ");
        push_issue(
            issues,
            path,
            "type",
            format!("expected {expected}, got {}", value_kind_label(value)),
        );
        return;
    }

    if let Some(expected_const) = &node.const_value {
        if !json_values_equal(value, expected_const) {
            push_issue(
                issues,
                path,
                "const",
                format!("value must equal {expected_const}"),
            );
        }
    }

    if let Some(allowed) = &node.enum_values {
        if !allowed
            .iter()
            .any(|candidate| json_values_equal(value, candidate))
        {
            let rendered = allowed
                .iter()
                .take(8)
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            push_issue(
                issues,
                path,
                "enum",
                format!("value must be one of [{rendered}]"),
            );
        }
    }

    match value {
        Value::String(text) => validate_string(node, text, path, issues),
        Value::Number(num) => validate_number(node, num, path, issues),
        Value::Array(items) => validate_array(node, items, path, depth, issues),
        Value::Object(map) => validate_object(node, map, path, depth, issues),
        Value::Null | Value::Bool(_) => {}
    }

    validate_combinators(node, value, path, depth, issues);
}

fn validate_string(
    node: &SchemaNode,
    text: &str,
    path: &str,
    issues: &mut Vec<SchemaValidationIssue>,
) {
    let char_len = text.chars().count();
    if let Some(min_len) = node.min_length {
        if char_len < min_len {
            push_issue(
                issues,
                path,
                "minLength",
                format!("string length {char_len} is less than minLength {min_len}"),
            );
        }
    }
    if let Some(max_len) = node.max_length {
        if char_len > max_len {
            push_issue(
                issues,
                path,
                "maxLength",
                format!("string length {char_len} exceeds maxLength {max_len}"),
            );
        }
    }
}

fn validate_number(
    node: &SchemaNode,
    num: &Number,
    path: &str,
    issues: &mut Vec<SchemaValidationIssue>,
) {
    let Some(val) = num.as_f64().filter(|val| val.is_finite()) else {
        push_issue(issues, path, "type", "number is not finite");
        return;
    };
    if let Some(min_val) = node.minimum {
        if val < min_val {
            push_issue(
                issues,
                path,
                "minimum",
                format!("value {val} is less than minimum {min_val}"),
            );
        }
    }
    if let Some(max_val) = node.maximum {
        if val > max_val {
            push_issue(
                issues,
                path,
                "maximum",
                format!("value {val} exceeds maximum {max_val}"),
            );
        }
    }
    if let Some(min_val) = node.exclusive_minimum {
        if val <= min_val {
            push_issue(
                issues,
                path,
                "exclusiveMinimum",
                format!("value {val} must be strictly greater than {min_val}"),
            );
        }
    }
    if let Some(max_val) = node.exclusive_maximum {
        if val >= max_val {
            push_issue(
                issues,
                path,
                "exclusiveMaximum",
                format!("value {val} must be strictly less than {max_val}"),
            );
        }
    }
    if let Some(divisor) = node.multiple_of {
        if !is_multiple_of(val, divisor) {
            push_issue(
                issues,
                path,
                "multipleOf",
                format!("value {val} is not a multiple of {divisor}"),
            );
        }
    }
}

fn validate_array(
    node: &SchemaNode,
    items: &[Value],
    path: &str,
    depth: usize,
    issues: &mut Vec<SchemaValidationIssue>,
) {
    if let Some(min_items) = node.min_items {
        if items.len() < min_items {
            push_issue(
                issues,
                path,
                "minItems",
                format!(
                    "array has {} items, fewer than minItems {min_items}",
                    items.len()
                ),
            );
        }
    }
    if let Some(max_items) = node.max_items {
        if items.len() > max_items {
            push_issue(
                issues,
                path,
                "maxItems",
                format!(
                    "array has {} items, exceeding maxItems {max_items}",
                    items.len()
                ),
            );
        }
    }
    if node.unique_items {
        'dup: for (idx, item) in items.iter().enumerate() {
            if let Some(rest) = items.get(idx.saturating_add(1)..) {
                for other in rest {
                    if json_values_equal(item, other) {
                        push_issue(
                            issues,
                            path,
                            "uniqueItems",
                            "array contains duplicate items",
                        );
                        break 'dup;
                    }
                }
            }
        }
    }
    if let Some(item_schema) = &node.items {
        for (idx, item) in items.iter().enumerate() {
            if issues.len() >= MAX_VALIDATION_ISSUES {
                break;
            }
            let child_path = join_path(path, &idx.to_string());
            validate_node(
                item_schema,
                item,
                &child_path,
                depth.saturating_add(1),
                issues,
            );
        }
    }
}

fn validate_object(
    node: &SchemaNode,
    map: &Map<String, Value>,
    path: &str,
    depth: usize,
    issues: &mut Vec<SchemaValidationIssue>,
) {
    if let Some(min_props) = node.min_properties {
        if map.len() < min_props {
            push_issue(
                issues,
                path,
                "minProperties",
                format!(
                    "object has {} properties, fewer than minProperties {min_props}",
                    map.len()
                ),
            );
        }
    }
    if let Some(max_props) = node.max_properties {
        if map.len() > max_props {
            push_issue(
                issues,
                path,
                "maxProperties",
                format!(
                    "object has {} properties, exceeding maxProperties {max_props}",
                    map.len()
                ),
            );
        }
    }

    for req_key in &node.required {
        if issues.len() >= MAX_VALIDATION_ISSUES {
            break;
        }
        if !map.contains_key(req_key) {
            let child_path = join_path(path, req_key);
            push_issue(
                issues,
                &child_path,
                "required",
                format!("missing required property `{req_key}`"),
            );
        }
    }

    for (key, prop_value) in map {
        if issues.len() >= MAX_VALIDATION_ISSUES {
            break;
        }
        let child_path = join_path(path, key);
        if let Some(prop_schema) = node.properties.get(key) {
            validate_node(
                prop_schema,
                prop_value,
                &child_path,
                depth.saturating_add(1),
                issues,
            );
        } else {
            match &node.additional_properties {
                AdditionalProperties::Allow => {}
                AdditionalProperties::Forbid => {
                    push_issue(
                        issues,
                        &child_path,
                        "additionalProperties",
                        format!("unexpected property `{key}` is not allowed"),
                    );
                }
                AdditionalProperties::Schema(extra_schema) => {
                    validate_node(
                        extra_schema,
                        prop_value,
                        &child_path,
                        depth.saturating_add(1),
                        issues,
                    );
                }
            }
        }
    }
}

fn validate_combinators(
    node: &SchemaNode,
    value: &Value,
    path: &str,
    depth: usize,
    issues: &mut Vec<SchemaValidationIssue>,
) {
    for branch in &node.all_of {
        if issues.len() >= MAX_VALIDATION_ISSUES {
            break;
        }
        validate_node(branch, value, path, depth.saturating_add(1), issues);
    }

    if !node.any_of.is_empty() {
        let matched = node.any_of.iter().any(|branch| {
            let mut sub_issues = Vec::new();
            validate_node(
                branch,
                value,
                path,
                depth.saturating_add(1),
                &mut sub_issues,
            );
            sub_issues.is_empty()
        });
        if !matched {
            push_issue(
                issues,
                path,
                "anyOf",
                "value did not match any allowed schema variant",
            );
        }
    }

    if !node.one_of.is_empty() {
        let match_count = node
            .one_of
            .iter()
            .filter(|branch| {
                let mut sub_issues = Vec::new();
                validate_node(
                    branch,
                    value,
                    path,
                    depth.saturating_add(1),
                    &mut sub_issues,
                );
                sub_issues.is_empty()
            })
            .count();
        if match_count != 1 {
            push_issue(
                issues,
                path,
                "oneOf",
                format!("value matched {match_count} schema variants, expected exactly 1"),
            );
        }
    }
}

fn push_issue(
    issues: &mut Vec<SchemaValidationIssue>,
    path: &str,
    keyword: &str,
    message: impl Into<String>,
) {
    if issues.len() < MAX_VALIDATION_ISSUES {
        issues.push(SchemaValidationIssue {
            path: path.to_owned(),
            keyword: keyword.to_owned(),
            message: message.into(),
        });
    }
}

fn join_path(parent: &str, segment: &str) -> String {
    if parent.is_empty() {
        segment.to_owned()
    } else {
        format!("{parent}/{segment}")
    }
}

fn value_kind_label(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(num) if is_json_integer_num(num) => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

pub(super) fn is_json_integer(value: &Value) -> bool {
    value.as_number().is_some_and(is_json_integer_num)
}

fn is_json_integer_num(num: &Number) -> bool {
    num.is_i64()
        || num.is_u64()
        || num
            .as_f64()
            .is_some_and(|val| val.is_finite() && val.fract().total_cmp(&0.0) == Ordering::Equal)
}

fn is_multiple_of(val: f64, divisor: f64) -> bool {
    if !val.is_finite() || !divisor.is_finite() || divisor <= 0.0 {
        return false;
    }
    let quotient = val / divisor;
    if !quotient.is_finite() {
        return false;
    }
    let residual = (quotient - quotient.round()).abs();
    residual <= 1e-9
}

fn normalize_zero(val: f64) -> f64 {
    if val.to_bits() == (-0.0_f64).to_bits() {
        0.0
    } else {
        val
    }
}

/// JSON Schema equality treats numerically equal numbers (e.g. `1` and `1.0`) as equal.
fn json_values_equal(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Number(lhs), Value::Number(rhs)) => {
            if lhs == rhs {
                return true;
            }
            match (lhs.as_f64(), rhs.as_f64()) {
                (Some(lf), Some(rf)) => {
                    lf.is_finite()
                        && rf.is_finite()
                        && normalize_zero(lf).total_cmp(&normalize_zero(rf)) == Ordering::Equal
                }
                _ => false,
            }
        }
        (Value::Array(lhs), Value::Array(rhs)) => {
            lhs.len() == rhs.len()
                && lhs
                    .iter()
                    .zip(rhs.iter())
                    .all(|(l_item, r_item)| json_values_equal(l_item, r_item))
        }
        (Value::Object(lhs), Value::Object(rhs)) => {
            lhs.len() == rhs.len()
                && lhs.iter().all(|(key, l_val)| {
                    rhs.get(key)
                        .is_some_and(|r_val| json_values_equal(l_val, r_val))
                })
        }
        _ => left == right,
    }
}
