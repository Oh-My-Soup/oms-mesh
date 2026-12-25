//! Runtime JSON value validator against compiled [`SchemaNode`] trees.

use std::{
    cmp::Ordering,
    collections::{HashSet, hash_map::DefaultHasher},
    hash::{Hash, Hasher},
};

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
    if let Some(divisor) = &node.multiple_of {
        if !is_multiple_of(num, divisor) {
            push_issue(
                issues,
                path,
                "multipleOf",
                format!("value {num} is not a multiple of {divisor}"),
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
    if node.unique_items && items.len() > 1 {
        let mut seen = HashSet::with_capacity(items.len().min(1024));
        for item in items {
            if !seen.insert(CanonicalJsonRef(item)) {
                push_issue(
                    issues,
                    path,
                    "uniqueItems",
                    "array contains duplicate items",
                );
                break;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExactDecimal {
    /// Unsigned integer significand with all trailing decimal zeros stripped (`0` iff value is 0).
    mantissa: u128,
    /// Base-10 exponent such that `|value| == mantissa * 10^exponent`.
    exponent: i64,
}

fn parse_exact_decimal(num: &Number) -> Option<ExactDecimal> {
    let text = num.to_string();
    let unsigned = text
        .strip_prefix('-')
        .or_else(|| text.strip_prefix('+'))
        .unwrap_or(&text);
    let (mantissa_str, exp_part) = match unsigned.find(['e', 'E']) {
        Some(idx) => {
            let head = unsigned.get(..idx)?;
            let tail = unsigned.get(idx.checked_add(1)?..)?;
            (head, Some(tail))
        }
        None => (unsigned, None),
    };
    let mut exponent = match exp_part {
        Some(raw_exp) => raw_exp.parse::<i64>().ok()?,
        None => 0_i64,
    };

    let (int_raw, frac_raw) = match mantissa_str.split_once('.') {
        Some((head, tail)) => {
            if tail.contains('.') {
                return None;
            }
            (head, tail)
        }
        None => (mantissa_str, ""),
    };
    if int_raw.is_empty() && frac_raw.is_empty() {
        return None;
    }
    if !int_raw.bytes().all(|byte| byte.is_ascii_digit())
        || !frac_raw.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }

    let int_trimmed = int_raw.trim_start_matches('0');
    let frac_trimmed = frac_raw.trim_end_matches('0');
    exponent = exponent.checked_sub(i64::try_from(frac_trimmed.len()).ok()?)?;

    let int_significant = if frac_trimmed.is_empty() {
        let stripped = int_trimmed.trim_end_matches('0');
        let trailing_zeros = int_trimmed.len().saturating_sub(stripped.len());
        exponent = exponent.checked_add(i64::try_from(trailing_zeros).ok()?)?;
        stripped
    } else {
        int_trimmed
    };

    let mut mantissa = 0_u128;
    for byte in int_significant.bytes().chain(frac_trimmed.bytes()) {
        let digit = u128::from(byte.checked_sub(b'0')?);
        mantissa = mantissa.checked_mul(10)?.checked_add(digit)?;
    }

    if mantissa == 0 {
        return Some(ExactDecimal {
            mantissa: 0,
            exponent: 0,
        });
    }
    Some(ExactDecimal { mantissa, exponent })
}

fn gcd_u128(mut lhs: u128, mut rhs: u128) -> u128 {
    while let Some(rem) = lhs.checked_rem(rhs) {
        lhs = rhs;
        rhs = rem;
    }
    lhs
}

fn is_exact_decimal_multiple(val: ExactDecimal, divisor: ExactDecimal) -> bool {
    if divisor.mantissa == 0 {
        return false;
    }
    if val.mantissa == 0 {
        return true;
    }
    // Because both mantissas have all trailing decimal zeros stripped, a negative exponent
    // difference would require a factor of 10 to divide `val.mantissa`, which is impossible.
    if val.exponent < divisor.exponent {
        return false;
    }
    let exp_delta = val.exponent.abs_diff(divisor.exponent);
    let gcd = gcd_u128(val.mantissa, divisor.mantissa);
    let Some(mut reduced) = divisor.mantissa.checked_div(gcd) else {
        return false;
    };

    let mut twos = 0_u64;
    while reduced.is_multiple_of(2) {
        let Some(next) = reduced.checked_div(2) else {
            return false;
        };
        reduced = next;
        twos = twos.saturating_add(1);
    }
    let mut fives = 0_u64;
    while reduced.is_multiple_of(5) {
        let Some(next) = reduced.checked_div(5) else {
            return false;
        };
        reduced = next;
        fives = fives.saturating_add(1);
    }
    reduced == 1 && twos <= exp_delta && fives <= exp_delta
}

fn is_multiple_of(num: &Number, divisor: &Number) -> bool {
    if let (Some(val_dec), Some(div_dec)) = (parse_exact_decimal(num), parse_exact_decimal(divisor))
    {
        return is_exact_decimal_multiple(val_dec, div_dec);
    }
    let Some(val) = num.as_f64().filter(|val| val.is_finite()) else {
        return false;
    };
    let Some(div) = divisor.as_f64().filter(|div| div.is_finite() && *div > 0.0) else {
        return false;
    };
    let quotient = val / div;
    if !quotient.is_finite() {
        return false;
    }
    let reconstructed = quotient.round() * div;
    let scale = val.abs().max(div);
    (val - reconstructed).abs() <= 4.0 * f64::EPSILON * scale
}

fn normalize_zero(val: f64) -> f64 {
    if val.to_bits() == (-0.0_f64).to_bits() {
        0.0
    } else {
        val
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum CanonicalNumber {
    /// Any exact integer in `i64::MIN..=u64::MAX`, covering all `i64`/`u64` numbers and all
    /// finite `f64` values that represent an exact integer in that range.
    Int(i128),
    /// Any finite `f64` that is fractional or strictly outside `i64::MIN..=u64::MAX`.
    FloatBits(u64),
}

fn f64_to_exact_int_in_64bit_range(val: f64) -> Option<i128> {
    const MANTISSA_BITS: u32 = 52;
    const EXPONENT_BIAS: u32 = 1023;
    const MAX_EXPONENT: u32 = 63;
    const SIGN_BIT: u64 = 1_u64 << 63;
    const EXPONENT_MASK: u64 = 0x7ff;
    const IMPLICIT_BIT: u64 = 1_u64 << MANTISSA_BITS;
    const FRACTION_MASK: u64 = IMPLICIT_BIT.saturating_sub(1);
    const ABS_I64_MIN: u128 = 1_u128 << 63;

    if !val.is_finite() {
        return None;
    }
    let bits = val.to_bits();
    let negative = (bits & SIGN_BIT) != 0;
    let raw_exp = u32::try_from((bits.checked_shr(MANTISSA_BITS)?) & EXPONENT_MASK).ok()?;
    let frac = bits & FRACTION_MASK;
    if raw_exp == 0 {
        return (frac == 0).then_some(0_i128);
    }
    let exp = raw_exp.checked_sub(EXPONENT_BIAS)?;
    let significand = u128::from(IMPLICIT_BIT | frac);
    let magnitude = if exp < MANTISSA_BITS {
        let shift = MANTISSA_BITS.saturating_sub(exp);
        let frac_mask = 1_u128.checked_shl(shift)?.saturating_sub(1);
        if (significand & frac_mask) != 0 {
            return None;
        }
        significand.checked_shr(shift)?
    } else if exp <= MAX_EXPONENT {
        let shift = exp.saturating_sub(MANTISSA_BITS);
        significand.checked_shl(shift)?
    } else {
        return None;
    };

    if negative {
        if magnitude > ABS_I64_MIN {
            return None;
        }
        if magnitude == ABS_I64_MIN {
            Some(i128::from(i64::MIN))
        } else {
            i128::try_from(magnitude).ok().and_then(i128::checked_neg)
        }
    } else {
        i128::try_from(magnitude).ok()
    }
}

fn canonical_number(num: &Number) -> Option<CanonicalNumber> {
    if let Some(int_val) = num.as_i64() {
        return Some(CanonicalNumber::Int(i128::from(int_val)));
    }
    if let Some(uint_val) = num.as_u64() {
        return Some(CanonicalNumber::Int(i128::from(uint_val)));
    }
    let float_val = num.as_f64().filter(|val| val.is_finite())?;
    if let Some(exact_int) = f64_to_exact_int_in_64bit_range(float_val) {
        Some(CanonicalNumber::Int(exact_int))
    } else {
        Some(CanonicalNumber::FloatBits(
            normalize_zero(float_val).to_bits(),
        ))
    }
}

#[derive(Clone, Copy)]
struct CanonicalJsonRef<'a>(&'a Value);

impl PartialEq for CanonicalJsonRef<'_> {
    fn eq(&self, other: &Self) -> bool {
        json_values_equal(self.0, other.0)
    }
}

impl Eq for CanonicalJsonRef<'_> {}

impl Hash for CanonicalJsonRef<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        hash_json_value(self.0, 0, state);
    }
}

fn hash_json_value<H: Hasher>(value: &Value, depth: usize, state: &mut H) {
    match value {
        Value::Null => 0_u8.hash(state),
        Value::Bool(flag) => {
            1_u8.hash(state);
            flag.hash(state);
        }
        Value::Number(num) => {
            2_u8.hash(state);
            canonical_number(num).hash(state);
        }
        Value::String(text) => {
            3_u8.hash(state);
            text.hash(state);
        }
        Value::Array(items) => {
            4_u8.hash(state);
            items.len().hash(state);
            if depth < MAX_SCHEMA_DEPTH {
                let next_depth = depth.saturating_add(1);
                for item in items {
                    hash_json_value(item, next_depth, state);
                }
            }
        }
        Value::Object(map) => {
            5_u8.hash(state);
            map.len().hash(state);
            if depth < MAX_SCHEMA_DEPTH {
                let next_depth = depth.saturating_add(1);
                let mut acc_xor = 0_u64;
                let mut acc_sum = 0_u64;
                for (key, val) in map {
                    let mut entry_hasher = DefaultHasher::new();
                    key.hash(&mut entry_hasher);
                    hash_json_value(val, next_depth, &mut entry_hasher);
                    let entry_hash = entry_hasher.finish();
                    acc_xor ^= entry_hash;
                    acc_sum = acc_sum.wrapping_add(entry_hash);
                }
                acc_xor.hash(state);
                acc_sum.hash(state);
            }
        }
    }
}

/// JSON Schema equality treats numerically equal numbers (e.g. `1` and `1.0`) as equal while
/// preserving full 64-bit integer precision above `2^53`.
fn json_values_equal(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Number(lhs), Value::Number(rhs)) => {
            match (canonical_number(lhs), canonical_number(rhs)) {
                (Some(l_canon), Some(r_canon)) => l_canon == r_canon,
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
