//! Fail-closed JSON Schema subset compiler (`CS-34`, `CS-37`).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Number, Value};

use super::{
    AdditionalProperties, JsonValueType, MAX_SCHEMA_DEPTH, MAX_SCHEMA_ENUM_LEN, MAX_SCHEMA_NODES,
    MAX_SCHEMA_PROPERTIES, SchemaNode,
};
use crate::structured::StructuredError;

/// Non-validating JSON Schema metadata keywords accepted without failing closed.
const ANNOTATION_KEYWORDS: &[&str] = &[
    "$comment",
    "$id",
    "$schema",
    "default",
    "deprecated",
    "description",
    "examples",
    "readOnly",
    "title",
    "writeOnly",
];

/// Supported validating JSON Schema keywords (sorted for binary search).
const SUPPORTED_KEYWORDS: &[&str] = &[
    "additionalProperties",
    "allOf",
    "anyOf",
    "const",
    "enum",
    "exclusiveMaximum",
    "exclusiveMinimum",
    "items",
    "maxItems",
    "maxLength",
    "maxProperties",
    "maximum",
    "minItems",
    "minLength",
    "minProperties",
    "minimum",
    "multipleOf",
    "oneOf",
    "properties",
    "required",
    "type",
    "uniqueItems",
];

pub(super) fn compile_node(
    raw: &Value,
    depth: usize,
    node_count: &mut usize,
) -> Result<SchemaNode, StructuredError> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(StructuredError::LimitReached {
            what: "outputSchema recursion depth",
            limit: MAX_SCHEMA_DEPTH,
        });
    }
    *node_count = node_count
        .checked_add(1)
        .ok_or(StructuredError::LimitReached {
            what: "outputSchema nodes",
            limit: MAX_SCHEMA_NODES,
        })?;
    if *node_count > MAX_SCHEMA_NODES {
        return Err(StructuredError::LimitReached {
            what: "outputSchema nodes",
            limit: MAX_SCHEMA_NODES,
        });
    }

    let Some(map) = raw.as_object() else {
        return Err(StructuredError::invalid(
            "outputSchema",
            "schema node must be a JSON object",
        ));
    };

    for key in map.keys() {
        if key == "$ref" {
            return Err(StructuredError::invalid(
                "outputSchema",
                "`$ref` is not permitted in bounded output schemas",
            ));
        }
        if ANNOTATION_KEYWORDS.binary_search(&key.as_str()).is_err()
            && SUPPORTED_KEYWORDS.binary_search(&key.as_str()).is_err()
        {
            return Err(StructuredError::invalid(
                "outputSchema",
                format!("unsupported JSON Schema keyword `{key}`"),
            ));
        }
    }

    let types = parse_types(map.get("type"))?;
    let required = parse_required(map.get("required"))?;
    let properties = parse_properties(map.get("properties"), depth, node_count)?;
    let additional_properties =
        parse_additional_properties(map.get("additionalProperties"), depth, node_count)?;
    let min_properties = parse_non_neg_usize(map.get("minProperties"), "minProperties")?;
    let max_properties = parse_non_neg_usize(map.get("maxProperties"), "maxProperties")?;
    check_usize_bounds(
        "minProperties",
        min_properties,
        "maxProperties",
        max_properties,
    )?;

    let items = match map.get("items") {
        Some(item_schema) => Some(Box::new(compile_node(
            item_schema,
            depth.saturating_add(1),
            node_count,
        )?)),
        None => None,
    };
    let min_items = parse_non_neg_usize(map.get("minItems"), "minItems")?;
    let max_items = parse_non_neg_usize(map.get("maxItems"), "maxItems")?;
    check_usize_bounds("minItems", min_items, "maxItems", max_items)?;
    let unique_items = match map.get("uniqueItems") {
        None => false,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => {
            return Err(StructuredError::invalid(
                "outputSchema.uniqueItems",
                "must be a boolean",
            ));
        }
    };

    let min_length = parse_non_neg_usize(map.get("minLength"), "minLength")?;
    let max_length = parse_non_neg_usize(map.get("maxLength"), "maxLength")?;
    check_usize_bounds("minLength", min_length, "maxLength", max_length)?;

    let minimum = parse_finite_f64(map.get("minimum"), "minimum")?;
    let maximum = parse_finite_f64(map.get("maximum"), "maximum")?;
    if let (Some(min_val), Some(max_val)) = (minimum, maximum) {
        if min_val > max_val {
            return Err(StructuredError::invalid(
                "outputSchema.minimum",
                "minimum must not exceed maximum",
            ));
        }
    }
    let exclusive_minimum = parse_finite_f64(map.get("exclusiveMinimum"), "exclusiveMinimum")?;
    let exclusive_maximum = parse_finite_f64(map.get("exclusiveMaximum"), "exclusiveMaximum")?;
    if let (Some(min_val), Some(max_val)) = (exclusive_minimum, exclusive_maximum) {
        if min_val >= max_val {
            return Err(StructuredError::invalid(
                "outputSchema.exclusiveMinimum",
                "exclusiveMinimum must be strictly less than exclusiveMaximum",
            ));
        }
    }
    let multiple_of = parse_positive_number(map.get("multipleOf"), "multipleOf")?;

    let enum_values = parse_enum(map.get("enum"))?;
    let const_value = map.get("const").cloned();
    let all_of = parse_combinator(map.get("allOf"), "allOf", depth, node_count)?;
    let any_of = parse_combinator(map.get("anyOf"), "anyOf", depth, node_count)?;
    let one_of = parse_combinator(map.get("oneOf"), "oneOf", depth, node_count)?;

    Ok(SchemaNode {
        types,
        required,
        properties,
        additional_properties,
        min_properties,
        max_properties,
        items,
        min_items,
        max_items,
        unique_items,
        min_length,
        max_length,
        minimum,
        maximum,
        exclusive_minimum,
        exclusive_maximum,
        multiple_of,
        enum_values,
        const_value,
        all_of,
        any_of,
        one_of,
    })
}

fn parse_types(raw: Option<&Value>) -> Result<Vec<JsonValueType>, StructuredError> {
    match raw {
        None => Ok(Vec::new()),
        Some(Value::String(name)) => Ok(vec![JsonValueType::parse(name)?]),
        Some(Value::Array(items)) => {
            if items.is_empty() {
                return Err(StructuredError::invalid(
                    "outputSchema.type",
                    "type array must not be empty",
                ));
            }
            let mut seen = BTreeSet::new();
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(name) = item.as_str() else {
                    return Err(StructuredError::invalid(
                        "outputSchema.type",
                        "type array elements must be strings",
                    ));
                };
                let parsed = JsonValueType::parse(name)?;
                if seen.insert(parsed) {
                    out.push(parsed);
                }
            }
            Ok(out)
        }
        Some(_) => Err(StructuredError::invalid(
            "outputSchema.type",
            "must be a type string or array of type strings",
        )),
    }
}

fn parse_required(raw: Option<&Value>) -> Result<Vec<String>, StructuredError> {
    let Some(value) = raw else {
        return Ok(Vec::new());
    };
    let Some(items) = value.as_array() else {
        return Err(StructuredError::invalid(
            "outputSchema.required",
            "must be an array of property names",
        ));
    };
    if items.len() > MAX_SCHEMA_PROPERTIES {
        return Err(StructuredError::LimitReached {
            what: "outputSchema.required",
            limit: MAX_SCHEMA_PROPERTIES,
        });
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(name) = item.as_str() else {
            return Err(StructuredError::invalid(
                "outputSchema.required",
                "required entries must be strings",
            ));
        };
        if seen.insert(name.to_owned()) {
            out.push(name.to_owned());
        }
    }
    Ok(out)
}

fn parse_properties(
    raw: Option<&Value>,
    depth: usize,
    node_count: &mut usize,
) -> Result<BTreeMap<String, SchemaNode>, StructuredError> {
    let Some(value) = raw else {
        return Ok(BTreeMap::new());
    };
    let Some(map) = value.as_object() else {
        return Err(StructuredError::invalid(
            "outputSchema.properties",
            "must be a JSON object mapping property names to schemas",
        ));
    };
    if map.len() > MAX_SCHEMA_PROPERTIES {
        return Err(StructuredError::LimitReached {
            what: "outputSchema.properties",
            limit: MAX_SCHEMA_PROPERTIES,
        });
    }
    let mut out = BTreeMap::new();
    for (key, sub_schema) in map {
        let compiled = compile_node(sub_schema, depth.saturating_add(1), node_count)?;
        out.insert(key.clone(), compiled);
    }
    Ok(out)
}

fn parse_additional_properties(
    raw: Option<&Value>,
    depth: usize,
    node_count: &mut usize,
) -> Result<AdditionalProperties, StructuredError> {
    match raw {
        None | Some(Value::Bool(true)) => Ok(AdditionalProperties::Allow),
        Some(Value::Bool(false)) => Ok(AdditionalProperties::Forbid),
        Some(schema @ Value::Object(_)) => Ok(AdditionalProperties::Schema(Box::new(
            compile_node(schema, depth.saturating_add(1), node_count)?,
        ))),
        Some(_) => Err(StructuredError::invalid(
            "outputSchema.additionalProperties",
            "must be a boolean or schema object",
        )),
    }
}

fn parse_enum(raw: Option<&Value>) -> Result<Option<Vec<Value>>, StructuredError> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let Some(items) = value.as_array() else {
        return Err(StructuredError::invalid(
            "outputSchema.enum",
            "must be a non-empty array",
        ));
    };
    if items.is_empty() {
        return Err(StructuredError::invalid(
            "outputSchema.enum",
            "enum array must not be empty",
        ));
    }
    if items.len() > MAX_SCHEMA_ENUM_LEN {
        return Err(StructuredError::LimitReached {
            what: "outputSchema.enum",
            limit: MAX_SCHEMA_ENUM_LEN,
        });
    }
    Ok(Some(items.clone()))
}

fn parse_combinator(
    raw: Option<&Value>,
    keyword: &'static str,
    depth: usize,
    node_count: &mut usize,
) -> Result<Vec<SchemaNode>, StructuredError> {
    let Some(value) = raw else {
        return Ok(Vec::new());
    };
    let Some(branches) = value.as_array() else {
        return Err(StructuredError::invalid(
            keyword,
            "combinator must be a non-empty array of schemas",
        ));
    };
    if branches.is_empty() {
        return Err(StructuredError::invalid(
            keyword,
            "combinator array must not be empty",
        ));
    }
    if branches.len() > MAX_SCHEMA_PROPERTIES {
        return Err(StructuredError::LimitReached {
            what: keyword,
            limit: MAX_SCHEMA_PROPERTIES,
        });
    }
    let mut out = Vec::with_capacity(branches.len());
    for branch in branches {
        out.push(compile_node(branch, depth.saturating_add(1), node_count)?);
    }
    Ok(out)
}

fn parse_non_neg_usize(
    raw: Option<&Value>,
    field: &'static str,
) -> Result<Option<usize>, StructuredError> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let Some(num) = value.as_u64() else {
        return Err(StructuredError::invalid(
            field,
            "must be a non-negative integer",
        ));
    };
    let parsed = usize::try_from(num)
        .map_err(|_| StructuredError::invalid(field, "integer bound exceeds platform usize"))?;
    Ok(Some(parsed))
}

fn parse_finite_f64(
    raw: Option<&Value>,
    field: &'static str,
) -> Result<Option<f64>, StructuredError> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let Some(num) = value.as_f64().filter(|val| val.is_finite()) else {
        return Err(StructuredError::invalid(field, "must be a finite number"));
    };
    Ok(Some(num))
}

fn parse_positive_number(
    raw: Option<&Value>,
    field: &'static str,
) -> Result<Option<Number>, StructuredError> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let Some(num) = value.as_number() else {
        return Err(StructuredError::invalid(field, "must be a finite number"));
    };
    let Some(float_val) = num.as_f64().filter(|val| val.is_finite()) else {
        return Err(StructuredError::invalid(field, "must be a finite number"));
    };
    if float_val <= 0.0 {
        return Err(StructuredError::invalid(
            "outputSchema.multipleOf",
            "multipleOf must be strictly positive",
        ));
    }
    Ok(Some(num.clone()))
}

fn check_usize_bounds(
    min_name: &'static str,
    min_val: Option<usize>,
    max_name: &'static str,
    max_val: Option<usize>,
) -> Result<(), StructuredError> {
    if let (Some(min_bound), Some(max_bound)) = (min_val, max_val) {
        if min_bound > max_bound {
            return Err(StructuredError::invalid(
                min_name,
                format!("{min_name} ({min_bound}) must not exceed {max_name} ({max_bound})"),
            ));
        }
    }
    Ok(())
}
