//! Bounded JSON Schema subset compiler and validator for structured subagent outputs.
//!
//! Supports `object`, `array`, `string`, `number`, `integer`, `boolean`, `null`, `required`,
//! `enum`, `const`, `properties`, `additionalProperties`, `items`, string/array/object/numeric
//! bounds (`minLength`, `maxLength`, `minItems`, `maxItems`, `uniqueItems`, `minProperties`,
//! `maxProperties`, `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `multipleOf`),
//! and bounded `allOf` / `anyOf` / `oneOf` combinators.
//!
//! Fails closed (`CS-34`) on `$ref`, boolean `false` schemas, unrecognized validation keywords,
//! invalid bounds, or schemas exceeding size, depth, or node limits (`CS-37`).

mod compile;
mod validate;

use std::{collections::BTreeMap, fmt};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Number, Value};

use self::{compile::compile_node, validate::validate_node};
use crate::structured::StructuredError;

/// Maximum UTF-8 byte length of a serialized JSON Schema (`CS-37`).
pub const MAX_SCHEMA_BYTES: usize = 64 * 1024;
/// Maximum recursion depth permitted inside a JSON Schema or validated payload (`CS-37`).
pub const MAX_SCHEMA_DEPTH: usize = 16;
/// Maximum total schema nodes compiled in a single [`OutputSchemaSpec`] (`CS-37`).
pub const MAX_SCHEMA_NODES: usize = 512;
/// Maximum number of `properties` or `required` entries in one object schema (`CS-37`).
pub const MAX_SCHEMA_PROPERTIES: usize = 128;
/// Maximum number of `enum` variants in one schema node (`CS-37`).
pub const MAX_SCHEMA_ENUM_LEN: usize = 128;
/// Maximum validation issues collected in a single [`SchemaValidationResult`] (`CS-37`).
pub const MAX_VALIDATION_ISSUES: usize = 32;

/// Enforcement mode when bounded schema repair retries are exhausted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputSchemaMode {
    /// Reject terminal output fail-closed when repair retries are exhausted (`CS-34`).
    #[default]
    Strict,
    /// Record payload with `schema_overridden = true` after exhausting repair retries.
    Permissive,
}

impl fmt::Display for OutputSchemaMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Strict => "strict",
            Self::Permissive => "permissive",
        })
    }
}

/// JSON Schema primitive/container type names supported by [`OutputSchemaSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsonValueType {
    Object,
    Array,
    String,
    Number,
    Integer,
    Boolean,
    Null,
}

impl JsonValueType {
    /// Parse a canonical JSON Schema type name.
    pub fn parse(raw: &str) -> Result<Self, StructuredError> {
        match raw {
            "object" => Ok(Self::Object),
            "array" => Ok(Self::Array),
            "string" => Ok(Self::String),
            "number" => Ok(Self::Number),
            "integer" => Ok(Self::Integer),
            "boolean" => Ok(Self::Boolean),
            "null" => Ok(Self::Null),
            other => Err(StructuredError::invalid(
                "outputSchema.type",
                format!("unsupported JSON Schema type `{other}`"),
            )),
        }
    }

    /// Canonical lowercase JSON Schema type name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Object => "object",
            Self::Array => "array",
            Self::String => "string",
            Self::Number => "number",
            Self::Integer => "integer",
            Self::Boolean => "boolean",
            Self::Null => "null",
        }
    }

    pub(super) fn matches(self, value: &Value) -> bool {
        match self {
            Self::Object => value.is_object(),
            Self::Array => value.is_array(),
            Self::String => value.is_string(),
            Self::Number => value.as_f64().is_some_and(f64::is_finite),
            Self::Integer => validate::is_json_integer(value),
            Self::Boolean => value.is_boolean(),
            Self::Null => value.is_null(),
        }
    }
}

impl fmt::Display for JsonValueType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Top-level incremental section shape inferred from a schema's `properties`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SectionShape {
    /// Incremental yields accumulate into a JSON array.
    Array,
    /// Incremental yields keep the latest scalar/object value.
    Scalar,
}

/// One schema validation failure anchored at a JSON Pointer-style path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaValidationIssue {
    /// Path to the failing value (`""` for root, `"items/0/name"` for nested fields).
    pub path: String,
    /// Schema keyword that failed (e.g. `"type"`, `"required"`, `"minimum"`, `"enum"`).
    pub keyword: String,
    /// Human- and model-readable diagnostic message.
    pub message: String,
}

impl fmt::Display for SchemaValidationIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            write!(f, "(root): {}", self.message)
        } else {
            write!(f, "{}: {}", self.path, self.message)
        }
    }
}

/// Outcome of validating a JSON value against an [`OutputSchemaSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaValidationResult {
    /// `true` iff zero validation issues were found.
    pub valid: bool,
    /// Bounded list of validation issues (empty when `valid` is `true`).
    pub issues: Vec<SchemaValidationIssue>,
}

impl SchemaValidationResult {
    /// Construct a valid result.
    pub fn ok() -> Self {
        Self {
            valid: true,
            issues: Vec::new(),
        }
    }

    /// Returns `true` when the value satisfied every constraint in the schema.
    pub const fn is_valid(&self) -> bool {
        self.valid
    }

    /// Format all collected issues into a compact semicolon-separated summary for repair nudges.
    pub fn format_issues(&self) -> String {
        if self.issues.is_empty() {
            return "unknown schema validation error".to_owned();
        }
        self.issues
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// Return the first issue as a single-line headline, if any.
    pub fn headline(&self) -> Option<String> {
        self.issues.first().map(ToString::to_string)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum AdditionalProperties {
    Allow,
    Forbid,
    Schema(Box<SchemaNode>),
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct SchemaNode {
    pub(super) types: Vec<JsonValueType>,
    pub(super) required: Vec<String>,
    pub(super) properties: BTreeMap<String, SchemaNode>,
    pub(super) additional_properties: AdditionalProperties,
    pub(super) min_properties: Option<usize>,
    pub(super) max_properties: Option<usize>,
    pub(super) items: Option<Box<SchemaNode>>,
    pub(super) min_items: Option<usize>,
    pub(super) max_items: Option<usize>,
    pub(super) unique_items: bool,
    pub(super) min_length: Option<usize>,
    pub(super) max_length: Option<usize>,
    pub(super) minimum: Option<f64>,
    pub(super) maximum: Option<f64>,
    pub(super) exclusive_minimum: Option<f64>,
    pub(super) exclusive_maximum: Option<f64>,
    pub(super) multiple_of: Option<Number>,
    pub(super) enum_values: Option<Vec<Value>>,
    pub(super) const_value: Option<Value>,
    pub(super) all_of: Vec<SchemaNode>,
    pub(super) any_of: Vec<SchemaNode>,
    pub(super) one_of: Vec<SchemaNode>,
}

/// Validated, compiled JSON Schema specification for terminal and incremental subagent `yield`.
#[derive(Debug, Clone, PartialEq)]
pub struct OutputSchemaSpec {
    raw: Value,
    root: SchemaNode,
    section_shapes: BTreeMap<String, SectionShape>,
    known_sections: Vec<String>,
    reject_unknown_sections: bool,
}

impl Eq for OutputSchemaSpec {}

impl Serialize for OutputSchemaSpec {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.raw.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for OutputSchemaSpec {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Value::deserialize(deserializer)?;
        Self::from_json_value(raw).map_err(serde::de::Error::custom)
    }
}

impl OutputSchemaSpec {
    /// Parse and compile a JSON Schema from a UTF-8 JSON string (`CS-34`, `CS-37`).
    pub fn from_json_str(raw: &str) -> Result<Self, StructuredError> {
        if raw.len() > MAX_SCHEMA_BYTES {
            return Err(StructuredError::TooLarge {
                what: "outputSchema",
                size: raw.len(),
                limit: MAX_SCHEMA_BYTES,
            });
        }
        let value: Value = serde_json::from_str(raw)
            .map_err(|error| StructuredError::invalid("outputSchema", error.to_string()))?;
        Self::from_json_value(value)
    }

    /// Validate and compile a JSON Schema from a [`serde_json::Value`] (`CS-34`, `CS-37`).
    pub fn from_json_value(raw: Value) -> Result<Self, StructuredError> {
        let encoded = serde_json::to_vec(&raw)
            .map_err(|error| StructuredError::invalid("outputSchema", error.to_string()))?;
        if encoded.len() > MAX_SCHEMA_BYTES {
            return Err(StructuredError::TooLarge {
                what: "outputSchema",
                size: encoded.len(),
                limit: MAX_SCHEMA_BYTES,
            });
        }
        let mut node_count = 0_usize;
        let root = compile_node(&raw, 0, &mut node_count)?;
        let mut section_shapes = BTreeMap::new();
        let mut known_sections = Vec::with_capacity(root.properties.len());
        for (name, prop_node) in &root.properties {
            let shape = if prop_node.types.len() == 1
                && prop_node.types.first() == Some(&JsonValueType::Array)
            {
                SectionShape::Array
            } else {
                SectionShape::Scalar
            };
            section_shapes.insert(name.clone(), shape);
            known_sections.push(name.clone());
        }
        let reject_unknown_sections =
            matches!(root.additional_properties, AdditionalProperties::Forbid);
        Ok(Self {
            raw,
            root,
            section_shapes,
            known_sections,
            reject_unknown_sections,
        })
    }

    /// Return the underlying validated JSON Schema value.
    pub fn to_json_schema(&self) -> &Value {
        &self.raw
    }

    /// Required top-level property names, if the root schema declares an object.
    pub fn required_fields(&self) -> &[String] {
        &self.root.required
    }

    /// Known top-level section labels declared in root `properties`.
    pub fn known_section_labels(&self) -> &[String] {
        &self.known_sections
    }

    /// Whether unknown incremental section labels must be rejected (`additionalProperties: false`).
    pub const fn rejects_unknown_sections(&self) -> bool {
        self.reject_unknown_sections
    }

    /// Returns `true` if incremental section `label` is accepted by the root schema.
    pub fn is_known_section(&self, label: &str) -> bool {
        !self.reject_unknown_sections || self.root.properties.contains_key(label)
    }

    /// Return the inferred [`SectionShape`] for a declared top-level property.
    pub fn section_shape(&self, label: &str) -> Option<SectionShape> {
        self.section_shapes.get(label).copied()
    }

    /// Validate a terminal output payload against the full compiled schema.
    pub fn validate(&self, value: &Value) -> SchemaValidationResult {
        let mut issues = Vec::new();
        validate_node(&self.root, value, "", 0, &mut issues);
        SchemaValidationResult {
            valid: issues.is_empty(),
            issues,
        }
    }

    /// Validate a single incremental section payload against the matching top-level property.
    ///
    /// For array-typed properties with an `items` subschema, validates a single submitted item.
    /// For untyped array properties omitting `items`, any element value is permitted.
    pub fn validate_section(&self, label: &str, value: &Value) -> Option<SchemaValidationResult> {
        let prop = self.root.properties.get(label)?;
        let target = if self.section_shape(label) == Some(SectionShape::Array) {
            let Some(item_schema) = prop.items.as_deref() else {
                return Some(SchemaValidationResult::ok());
            };
            item_schema
        } else {
            prop
        };
        let mut issues = Vec::new();
        validate_node(target, value, label, 0, &mut issues);
        Some(SchemaValidationResult {
            valid: issues.is_empty(),
            issues,
        })
    }

    /// Format an actionable repair nudge telling a subagent what failed and how many retries remain.
    pub fn format_repair_nudge(
        &self,
        result: &SchemaValidationResult,
        remaining_retries: usize,
        mode: OutputSchemaMode,
    ) -> String {
        let mode_note = match mode {
            OutputSchemaMode::Strict => {
                "Strict schema mode is active: the run will be rejected if retries are exhausted."
            }
            OutputSchemaMode::Permissive => {
                "Fix every issue listed above and resubmit via `yield`."
            }
        };
        format!(
            "Output does not match required outputSchema: {}. Repair retries remaining: {remaining_retries}. {mode_note}",
            result.format_issues()
        )
    }
}
