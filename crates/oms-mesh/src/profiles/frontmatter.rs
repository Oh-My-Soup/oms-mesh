//! Markdown frontmatter extraction and typed [`AgentProfile`] field decoding.

use oms_contracts::ModelRole;

use super::yaml::{YamlValue, parse_yaml_entries};
use crate::{
    address::printable,
    profiles::{
        AgentProfile, AgentProfileName, AgentProfileSource, Allowlist,
        DEFAULT_MAX_GENERATIONS_BELOW, MAX_FRONTMATTER_BYTES, MAX_FRONTMATTER_LINES,
        MAX_PROFILE_FILE_BYTES, MAX_SPAWN_DEPTH_CAP, ModelOverride, ModelSelection, ProfileError,
        SkillAllowlist, SkillSelector, SpawnTargets, ToolAllowlist, ToolName, validate_description,
        validate_system_prompt,
    },
};

#[derive(Debug)]
struct SplitFrontmatter<'a> {
    lines: Vec<(usize, &'a str)>,
    body: &'a str,
}

#[derive(Debug, Default)]
struct ParsedFields {
    name: Option<AgentProfileName>,
    description: Option<String>,
    model: Option<ModelSelection>,
    tool_allowlist: Option<ToolAllowlist>,
    read_only: Option<bool>,
    max_generations_below: Option<u8>,
    allowed_spawn_targets: Option<SpawnTargets>,
    skill_allowlist: Option<SkillAllowlist>,
}

/// Parse an [`AgentProfile`] from a Markdown document with leading YAML frontmatter.
///
/// Enforces all size bounds (`CS-37`) and fails closed (`CS-34`) on missing or malformed
/// frontmatter, unknown/duplicate fields, or invalid values.
pub fn parse_profile_markdown(
    content: &str,
    source: AgentProfileSource,
) -> Result<AgentProfile, ProfileError> {
    if content.len() > MAX_PROFILE_FILE_BYTES {
        return Err(ProfileError::TooLarge {
            what: "agent profile file",
            size: content.len(),
            limit: MAX_PROFILE_FILE_BYTES,
        });
    }
    if content.bytes().any(|byte| byte == 0) {
        return Err(ProfileError::MalformedFrontmatter {
            line: 1,
            reason: "file must not contain NUL bytes".to_owned(),
        });
    }

    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let split = split_frontmatter(content)?;
    let entries = parse_yaml_entries(&split.lines)?;
    let fields = decode_fields(entries)?;

    let name = fields.name.ok_or(ProfileError::MissingField("name"))?;
    let description = fields
        .description
        .ok_or(ProfileError::MissingField("description"))?;
    validate_description(&description)?;

    let trimmed_body = split.body.trim();
    validate_system_prompt(trimmed_body)?;

    let tool_allowlist = fields.tool_allowlist.unwrap_or(ToolAllowlist::All);
    let read_only = fields
        .read_only
        .unwrap_or_else(|| tool_allowlist.is_empty());
    let allowed_spawn_targets = fields
        .allowed_spawn_targets
        .unwrap_or_else(SpawnTargets::none);
    let max_generations_below = fields.max_generations_below.unwrap_or_else(|| {
        if allowed_spawn_targets.is_empty() {
            0
        } else {
            DEFAULT_MAX_GENERATIONS_BELOW
        }
    });
    let skill_allowlist = fields.skill_allowlist.unwrap_or(SkillAllowlist::All);

    let profile = AgentProfile {
        name,
        description,
        system_prompt: trimmed_body.to_owned(),
        model: fields.model,
        tool_allowlist,
        read_only,
        max_generations_below,
        allowed_spawn_targets,
        skill_allowlist,
        source,
    };
    profile.validate()?;
    Ok(profile)
}

/// Split leading `--- ... ---` frontmatter lines from the Markdown body.
fn split_frontmatter(content: &str) -> Result<SplitFrontmatter<'_>, ProfileError> {
    let mut offset: usize = 0;
    let mut line_no: usize = 0;
    let mut frontmatter_bytes: usize = 0;
    let mut frontmatter_lines = Vec::new();
    let mut saw_opening = false;

    for raw_line in content.split_inclusive('\n') {
        line_no = line_no
            .checked_add(1)
            .ok_or(ProfileError::MalformedFrontmatter {
                line: usize::MAX,
                reason: "line count overflow".to_owned(),
            })?;
        offset = offset
            .checked_add(raw_line.len())
            .ok_or(ProfileError::TooLarge {
                what: "agent profile file",
                size: content.len(),
                limit: MAX_PROFILE_FILE_BYTES,
            })?;
        let line = raw_line.trim_end_matches('\n').trim_end_matches('\r');

        if !saw_opening {
            if line.trim_end_matches([' ', '\t']) == "---" {
                saw_opening = true;
                continue;
            }
            return Err(ProfileError::MissingFrontmatter);
        }

        let trimmed_end = line.trim_end_matches([' ', '\t']);
        if trimmed_end == "---" || trimmed_end == "..." {
            let body = content.get(offset..).unwrap_or_default();
            return Ok(SplitFrontmatter {
                lines: frontmatter_lines,
                body,
            });
        }

        if frontmatter_lines.len() >= MAX_FRONTMATTER_LINES {
            return Err(ProfileError::LimitReached {
                what: "frontmatter lines",
                limit: MAX_FRONTMATTER_LINES,
            });
        }
        frontmatter_bytes = frontmatter_bytes.saturating_add(raw_line.len());
        if frontmatter_bytes > MAX_FRONTMATTER_BYTES {
            return Err(ProfileError::TooLarge {
                what: "YAML frontmatter",
                size: frontmatter_bytes,
                limit: MAX_FRONTMATTER_BYTES,
            });
        }
        frontmatter_lines.push((line_no, line));
    }

    if saw_opening {
        Err(ProfileError::UnterminatedFrontmatter)
    } else {
        Err(ProfileError::MissingFrontmatter)
    }
}

fn decode_fields(entries: Vec<(usize, String, YamlValue)>) -> Result<ParsedFields, ProfileError> {
    let mut fields = ParsedFields::default();

    for (line_no, key, value) in entries {
        match key.as_str() {
            "name" => {
                if fields.name.is_some() {
                    return Err(ProfileError::DuplicateField("name"));
                }
                let raw = expect_string(line_no, "name", value)?;
                fields.name = Some(AgentProfileName::parse(&raw)?);
            }
            "description" => {
                if fields.description.is_some() {
                    return Err(ProfileError::DuplicateField("description"));
                }
                let raw = expect_string(line_no, "description", value)?;
                validate_description(&raw)?;
                fields.description = Some(raw.trim().to_owned());
            }
            "model_role" | "model-role" => {
                if fields.model.is_some() {
                    return Err(ProfileError::DuplicateField("model"));
                }
                let raw = expect_string(line_no, "model_role", value)?;
                let role_text = raw.strip_prefix('@').unwrap_or(&raw);
                let role =
                    ModelRole::parse(role_text).map_err(|error| ProfileError::InvalidField {
                        field: "model_role",
                        reason: error.to_string(),
                    })?;
                fields.model = Some(ModelSelection::Role(role));
            }
            "model_override" | "model-override" => {
                if fields.model.is_some() {
                    return Err(ProfileError::DuplicateField("model"));
                }
                let raw = expect_string(line_no, "model_override", value)?;
                fields.model = Some(ModelSelection::Model(ModelOverride::parse(&raw)?));
            }
            "model" => {
                if fields.model.is_some() {
                    return Err(ProfileError::DuplicateField("model"));
                }
                let raw = expect_string(line_no, "model", value)?;
                fields.model = Some(ModelSelection::parse(&raw)?);
            }
            "tool_allowlist" | "tool-allowlist" | "tools" => {
                if fields.tool_allowlist.is_some() {
                    return Err(ProfileError::DuplicateField("tool_allowlist"));
                }
                fields.tool_allowlist = Some(parse_allowlist(
                    line_no,
                    "tool_allowlist",
                    value,
                    false,
                    ToolName::parse,
                )?);
            }
            "read_only" | "read-only" => {
                if fields.read_only.is_some() {
                    return Err(ProfileError::DuplicateField("read_only"));
                }
                fields.read_only = Some(expect_bool(line_no, "read_only", value)?);
            }
            "max_generations_below"
            | "max-generations-below"
            | "max_spawn_depth"
            | "max-spawn-depth" => {
                if fields.max_generations_below.is_some() {
                    return Err(ProfileError::DuplicateField("max_generations_below"));
                }
                fields.max_generations_below = Some(parse_max_generations_below(line_no, value)?);
            }
            "allowed_spawn_targets" | "allowed-spawn-targets" | "spawns" => {
                if fields.allowed_spawn_targets.is_some() {
                    return Err(ProfileError::DuplicateField("allowed_spawn_targets"));
                }
                fields.allowed_spawn_targets = Some(parse_allowlist(
                    line_no,
                    "allowed_spawn_targets",
                    value,
                    true,
                    AgentProfileName::parse,
                )?);
            }
            "skill_allowlist" | "skill-allowlist" | "skills" => {
                if fields.skill_allowlist.is_some() {
                    return Err(ProfileError::DuplicateField("skill_allowlist"));
                }
                fields.skill_allowlist = Some(parse_allowlist(
                    line_no,
                    "skill_allowlist",
                    value,
                    false,
                    SkillSelector::parse,
                )?);
            }
            other => {
                return Err(ProfileError::UnknownField(printable(other)));
            }
        }
    }

    Ok(fields)
}

fn expect_string(
    line_no: usize,
    field: &'static str,
    value: YamlValue,
) -> Result<String, ProfileError> {
    match value {
        YamlValue::Scalar { text, .. } => Ok(text),
        YamlValue::Null => Err(ProfileError::InvalidField {
            field,
            reason: format!("line {line_no}: expected string value, got null/empty"),
        }),
        YamlValue::List(_) => Err(ProfileError::InvalidField {
            field,
            reason: format!("line {line_no}: expected string value, got list"),
        }),
    }
}

fn expect_bool(
    line_no: usize,
    field: &'static str,
    value: YamlValue,
) -> Result<bool, ProfileError> {
    match value {
        YamlValue::Scalar {
            text,
            quoted: false,
        } if text == "true" => Ok(true),
        YamlValue::Scalar {
            text,
            quoted: false,
        } if text == "false" => Ok(false),
        YamlValue::Scalar { .. } | YamlValue::Null | YamlValue::List(_) => {
            Err(ProfileError::InvalidField {
                field,
                reason: format!("line {line_no}: expected boolean `true` or `false`"),
            })
        }
    }
}

fn parse_max_generations_below(line_no: usize, value: YamlValue) -> Result<u8, ProfileError> {
    let text = match value {
        YamlValue::Scalar {
            text,
            quoted: false,
        } => text,
        YamlValue::Scalar { quoted: true, .. } | YamlValue::Null | YamlValue::List(_) => {
            return Err(ProfileError::InvalidField {
                field: "max_generations_below",
                reason: format!("line {line_no}: expected integer in 0..={MAX_SPAWN_DEPTH_CAP}"),
            });
        }
    };
    let parsed = text.parse::<u8>().map_err(|_| ProfileError::InvalidField {
        field: "max_generations_below",
        reason: format!(
            "line {line_no}: `{}` is not a valid integer in 0..={MAX_SPAWN_DEPTH_CAP}",
            printable(&text)
        ),
    })?;
    if parsed > MAX_SPAWN_DEPTH_CAP {
        return Err(ProfileError::InvalidField {
            field: "max_generations_below",
            reason: format!(
                "line {line_no}: {parsed} exceeds maximum allowed depth {MAX_SPAWN_DEPTH_CAP}"
            ),
        });
    }
    Ok(parsed)
}

fn parse_allowlist<T, const MAX: usize>(
    line_no: usize,
    field: &'static str,
    value: YamlValue,
    allow_bool_shorthand: bool,
    parse_item: fn(&str) -> Result<T, ProfileError>,
) -> Result<Allowlist<T, MAX>, ProfileError>
where
    T: Ord,
{
    match value {
        // Explicit empty/null restriction fails closed to zero entries rather than widening.
        YamlValue::Null => Ok(Allowlist::none()),
        YamlValue::Scalar { text, quoted } => {
            if !quoted && matches!(text.as_str(), "true" | "false") {
                if allow_bool_shorthand {
                    return Ok(if text == "true" {
                        Allowlist::All
                    } else {
                        Allowlist::none()
                    });
                }
                return Err(ProfileError::InvalidField {
                    field,
                    reason: format!("line {line_no}: expected list, `*`, or `none`"),
                });
            }
            if text == "*" {
                return Ok(Allowlist::All);
            }
            if text == "none" {
                return Ok(Allowlist::none());
            }
            if !quoted && text.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(ProfileError::InvalidField {
                    field,
                    reason: format!("line {line_no}: numeric literal is not a valid list"),
                });
            }
            let raw_items = split_csv_items(line_no, field, &text, MAX)?;
            let mut parsed = Vec::with_capacity(raw_items.len());
            for item in raw_items {
                parsed.push(parse_item(item)?);
            }
            Allowlist::only_for(field, parsed)
        }
        YamlValue::List(items) => {
            if items.len() > MAX {
                return Err(ProfileError::LimitReached {
                    what: field,
                    limit: MAX,
                });
            }
            let mut parsed = Vec::with_capacity(items.len());
            for item in items {
                parsed.push(parse_item(&item.text)?);
            }
            Allowlist::only_for(field, parsed)
        }
    }
}

fn split_csv_items<'a>(
    line_no: usize,
    field: &'static str,
    text: &'a str,
    limit: usize,
) -> Result<Vec<&'a str>, ProfileError> {
    let mut out = Vec::new();
    for segment in text.split(',') {
        let item = segment.trim();
        if item.is_empty() {
            return Err(ProfileError::InvalidField {
                field,
                reason: format!("line {line_no}: empty entry in comma-separated list"),
            });
        }
        if out.len() >= limit {
            return Err(ProfileError::LimitReached { what: field, limit });
        }
        out.push(item);
    }
    Ok(out)
}
