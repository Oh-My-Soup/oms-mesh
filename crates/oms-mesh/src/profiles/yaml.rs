//! Bounded, fail-closed YAML subset parser for OMS profile frontmatter.
//!
//! Intentionally zero-dependency (`CS-31`): handles top-level `key: value` mappings, quoted and
//! unquoted scalars, comments, inline flow lists (`[a, b]`), and block lists (`- item`, indented
//! or zero-indented) while rejecting anchors, aliases, tags, merge keys, tabs, nested mappings,
//! and malformed quotes/escapes fail closed (`CS-34`).

use crate::{
    address::printable,
    profiles::{MAX_TOOL_ALLOWLIST_LEN, ProfileError},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum YamlValue {
    Null,
    Scalar { text: String, quoted: bool },
    List(Vec<YamlScalar>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct YamlScalar {
    pub(super) text: String,
    quoted: bool,
}

pub(super) fn parse_yaml_entries(
    lines: &[(usize, &str)],
) -> Result<Vec<(usize, String, YamlValue)>, ProfileError> {
    let mut entries = Vec::new();
    let mut idx: usize = 0;

    while let Some(&(line_no, line)) = lines.get(idx) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            idx = idx.saturating_add(1);
            continue;
        }
        if line.starts_with('\t') {
            return Err(ProfileError::MalformedFrontmatter {
                line: line_no,
                reason: "tabs are not permitted for YAML indentation".to_owned(),
            });
        }
        if line.starts_with(' ') {
            return Err(ProfileError::MalformedFrontmatter {
                line: line_no,
                reason: "unexpected indentation outside a block sequence".to_owned(),
            });
        }

        let (raw_key, raw_rest) =
            line.split_once(':')
                .ok_or_else(|| ProfileError::MalformedFrontmatter {
                    line: line_no,
                    reason: "expected `key: value` mapping entry".to_owned(),
                })?;
        let key = raw_key.trim();
        validate_yaml_key(line_no, key)?;

        if !raw_rest.is_empty() && !raw_rest.starts_with([' ', '\t']) {
            return Err(ProfileError::MalformedFrontmatter {
                line: line_no,
                reason: "mapping colon must be followed by whitespace or end of line".to_owned(),
            });
        }

        let rest = strip_inline_comment(raw_rest.trim());
        if rest.is_empty() {
            let (value, next_idx) = parse_block_value(lines, idx.saturating_add(1))?;
            entries.push((line_no, key.to_owned(), value));
            idx = next_idx;
        } else {
            let value = parse_inline_value(line_no, rest)?;
            entries.push((line_no, key.to_owned(), value));
            idx = idx.saturating_add(1);
        }
    }

    Ok(entries)
}

fn validate_yaml_key(line_no: usize, key: &str) -> Result<(), ProfileError> {
    if key == "<<" {
        return Err(ProfileError::MalformedFrontmatter {
            line: line_no,
            reason: "YAML merge keys (`<<`) are forbidden".to_owned(),
        });
    }
    if key.is_empty()
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(ProfileError::MalformedFrontmatter {
            line: line_no,
            reason: format!("invalid frontmatter key `{}`", printable(key)),
        });
    }
    Ok(())
}

fn parse_block_value(
    lines: &[(usize, &str)],
    start_idx: usize,
) -> Result<(YamlValue, usize), ProfileError> {
    let mut items = Vec::new();
    let mut expected_indent: Option<usize> = None;
    let mut idx = start_idx;

    while let Some(&(line_no, line)) = lines.get(idx) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            idx = idx.saturating_add(1);
            continue;
        }
        if line.starts_with('\t') {
            return Err(ProfileError::MalformedFrontmatter {
                line: line_no,
                reason: "tabs are not permitted for YAML indentation".to_owned(),
            });
        }
        let indent = line.bytes().take_while(|byte| *byte == b' ').count();
        let content = line.get(indent..).unwrap_or_default();
        if indent == 0 && !content.starts_with('-') {
            break;
        }
        if content.starts_with('\t') {
            return Err(ProfileError::MalformedFrontmatter {
                line: line_no,
                reason: "tabs are not permitted for YAML indentation".to_owned(),
            });
        }
        if let Some(prev_indent) = expected_indent {
            if indent != prev_indent {
                return Err(ProfileError::MalformedFrontmatter {
                    line: line_no,
                    reason: "inconsistent indentation inside YAML block list".to_owned(),
                });
            }
        } else {
            expected_indent = Some(indent);
        }

        let Some(after_dash) = content.strip_prefix('-') else {
            return Err(ProfileError::MalformedFrontmatter {
                line: line_no,
                reason: "nested YAML mappings are not supported; expected `- item` list entry"
                    .to_owned(),
            });
        };
        if !after_dash.is_empty() && !after_dash.starts_with(' ') {
            return Err(ProfileError::MalformedFrontmatter {
                line: line_no,
                reason: "YAML list item `-` must be followed by a space".to_owned(),
            });
        }
        let raw_item = strip_inline_comment(after_dash.trim());
        if raw_item.is_empty() {
            return Err(ProfileError::MalformedFrontmatter {
                line: line_no,
                reason: "empty YAML list item is not allowed".to_owned(),
            });
        }
        if items.len() >= MAX_TOOL_ALLOWLIST_LEN {
            return Err(ProfileError::LimitReached {
                what: "frontmatter list items",
                limit: MAX_TOOL_ALLOWLIST_LEN,
            });
        }
        items.push(parse_scalar(line_no, raw_item)?);
        idx = idx.saturating_add(1);
    }

    if expected_indent.is_none() {
        Ok((YamlValue::Null, idx))
    } else {
        Ok((YamlValue::List(items), idx))
    }
}

fn parse_inline_value(line_no: usize, raw: &str) -> Result<YamlValue, ProfileError> {
    reject_unsafe_yaml_constructs(line_no, raw)?;
    if matches!(raw, "|" | ">" | "|-" | ">-" | "|+" | ">+") {
        return Err(ProfileError::MalformedFrontmatter {
            line: line_no,
            reason: "multiline block scalars are not supported in profile frontmatter".to_owned(),
        });
    }
    if raw.starts_with('{') {
        return Err(ProfileError::MalformedFrontmatter {
            line: line_no,
            reason: "inline YAML mappings (`{...}`) are not supported".to_owned(),
        });
    }
    if let Some(after_open) = raw.strip_prefix('[') {
        let Some(inner) = after_open.strip_suffix(']') else {
            return Err(ProfileError::MalformedFrontmatter {
                line: line_no,
                reason: "unterminated inline YAML list `[...]`".to_owned(),
            });
        };
        let items = parse_flow_list(line_no, inner)?;
        return Ok(YamlValue::List(items));
    }
    if matches!(raw, "null" | "Null" | "NULL" | "~") {
        return Ok(YamlValue::Null);
    }
    let scalar = parse_scalar(line_no, raw)?;
    Ok(YamlValue::Scalar {
        text: scalar.text,
        quoted: scalar.quoted,
    })
}

fn parse_flow_list(line_no: usize, inner: &str) -> Result<Vec<YamlScalar>, ProfileError> {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    let mut current = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escape_next = false;
    let mut chars = trimmed.chars().peekable();

    while let Some(ch) = chars.next() {
        if escape_next {
            current.push(ch);
            escape_next = false;
            continue;
        }
        if in_double {
            current.push(ch);
            if ch == '\\' {
                escape_next = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            current.push(ch);
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    if let Some(escaped_quote) = chars.next() {
                        current.push(escaped_quote);
                    }
                } else {
                    in_single = false;
                }
            }
            continue;
        }
        match ch {
            '"' if current.trim().is_empty() => {
                in_double = true;
                current.push(ch);
            }
            '\'' if current.trim().is_empty() => {
                in_single = true;
                current.push(ch);
            }
            '[' | ']' | '{' | '}' => {
                return Err(ProfileError::MalformedFrontmatter {
                    line: line_no,
                    reason: "nested collections inside inline YAML list are not supported"
                        .to_owned(),
                });
            }
            ',' => {
                let piece = current.trim();
                if piece.is_empty() {
                    return Err(ProfileError::MalformedFrontmatter {
                        line: line_no,
                        reason: "empty element in inline YAML list".to_owned(),
                    });
                }
                if items.len() >= MAX_TOOL_ALLOWLIST_LEN {
                    return Err(ProfileError::LimitReached {
                        what: "frontmatter list items",
                        limit: MAX_TOOL_ALLOWLIST_LEN,
                    });
                }
                items.push(parse_scalar(line_no, piece)?);
                current.clear();
            }
            other => current.push(other),
        }
    }

    if in_double || in_single || escape_next {
        return Err(ProfileError::MalformedFrontmatter {
            line: line_no,
            reason: "unterminated quoted string inside inline YAML list".to_owned(),
        });
    }
    let piece = current.trim();
    if piece.is_empty() {
        return Err(ProfileError::MalformedFrontmatter {
            line: line_no,
            reason: "trailing comma in inline YAML list".to_owned(),
        });
    }
    if items.len() >= MAX_TOOL_ALLOWLIST_LEN {
        return Err(ProfileError::LimitReached {
            what: "frontmatter list items",
            limit: MAX_TOOL_ALLOWLIST_LEN,
        });
    }
    items.push(parse_scalar(line_no, piece)?);
    Ok(items)
}

fn parse_scalar(line_no: usize, raw: &str) -> Result<YamlScalar, ProfileError> {
    if raw.starts_with('"') {
        let text = parse_double_quoted(line_no, raw)?;
        return Ok(YamlScalar { text, quoted: true });
    }
    if raw.starts_with('\'') {
        let text = parse_single_quoted(line_no, raw)?;
        return Ok(YamlScalar { text, quoted: true });
    }
    reject_unsafe_yaml_constructs(line_no, raw)?;
    if raw.contains(['[', ']', '{', '}']) {
        return Err(ProfileError::MalformedFrontmatter {
            line: line_no,
            reason: "unquoted scalar contains YAML flow indicator characters".to_owned(),
        });
    }
    Ok(YamlScalar {
        text: raw.to_owned(),
        quoted: false,
    })
}

fn parse_double_quoted(line_no: usize, raw: &str) -> Result<String, ProfileError> {
    let Some(inner) = raw.strip_prefix('"') else {
        return Err(ProfileError::MalformedFrontmatter {
            line: line_no,
            reason: "expected opening double quote".to_owned(),
        });
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    let mut closed = false;

    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                closed = true;
                break;
            }
            '\\' => {
                let escaped = chars
                    .next()
                    .ok_or_else(|| ProfileError::MalformedFrontmatter {
                        line: line_no,
                        reason: "unterminated escape sequence in double-quoted string".to_owned(),
                    })?;
                match escaped {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => out.push(parse_hex_escape(line_no, &mut chars)?),
                    other => {
                        return Err(ProfileError::MalformedFrontmatter {
                            line: line_no,
                            reason: format!("unsupported escape sequence `\\{other}`"),
                        });
                    }
                }
            }
            other => out.push(other),
        }
    }

    if !closed {
        return Err(ProfileError::MalformedFrontmatter {
            line: line_no,
            reason: "unterminated double-quoted string".to_owned(),
        });
    }
    if chars.next().is_some() {
        return Err(ProfileError::MalformedFrontmatter {
            line: line_no,
            reason: "unexpected trailing characters after closing double quote".to_owned(),
        });
    }
    Ok(out)
}

fn parse_hex_escape(line_no: usize, chars: &mut std::str::Chars<'_>) -> Result<char, ProfileError> {
    let mut hex = String::with_capacity(4);
    for _ in 0..4 {
        let digit = chars
            .next()
            .ok_or_else(|| ProfileError::MalformedFrontmatter {
                line: line_no,
                reason: "truncated `\\uXXXX` unicode escape".to_owned(),
            })?;
        hex.push(digit);
    }
    let value = u32::from_str_radix(&hex, 16).map_err(|_| ProfileError::MalformedFrontmatter {
        line: line_no,
        reason: format!("invalid hex digits `{hex}` in `\\u` escape"),
    })?;
    if value == 0 {
        return Err(ProfileError::MalformedFrontmatter {
            line: line_no,
            reason: "NUL unicode escape (`\\u0000`) is forbidden".to_owned(),
        });
    }
    char::from_u32(value).ok_or_else(|| ProfileError::MalformedFrontmatter {
        line: line_no,
        reason: format!("invalid unicode scalar `\\u{hex}`"),
    })
}

fn parse_single_quoted(line_no: usize, raw: &str) -> Result<String, ProfileError> {
    let Some(inner) = raw.strip_prefix('\'') else {
        return Err(ProfileError::MalformedFrontmatter {
            line: line_no,
            reason: "expected opening single quote".to_owned(),
        });
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars().peekable();
    let mut closed = false;

    while let Some(ch) = chars.next() {
        if ch == '\'' {
            if chars.peek() == Some(&'\'') {
                let _ = chars.next();
                out.push('\'');
            } else {
                closed = true;
                break;
            }
        } else {
            out.push(ch);
        }
    }

    if !closed {
        return Err(ProfileError::MalformedFrontmatter {
            line: line_no,
            reason: "unterminated single-quoted string".to_owned(),
        });
    }
    if chars.next().is_some() {
        return Err(ProfileError::MalformedFrontmatter {
            line: line_no,
            reason: "unexpected trailing characters after closing single quote".to_owned(),
        });
    }
    Ok(out)
}

fn strip_inline_comment(raw: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escape_next = false;
    let mut prev_was_space = true;
    let mut in_flow_list = false;
    let mut can_open_quote = true;
    let mut chars = raw.char_indices().peekable();

    while let Some((byte_idx, ch)) = chars.next() {
        if escape_next {
            escape_next = false;
            prev_was_space = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escape_next = true;
            } else if ch == '"' {
                in_double = false;
            }
            prev_was_space = false;
            continue;
        }
        if in_single {
            if ch == '\'' {
                if chars.peek().is_some_and(|&(_, next_ch)| next_ch == '\'') {
                    let _ = chars.next();
                } else {
                    in_single = false;
                }
            }
            prev_was_space = false;
            continue;
        }
        match ch {
            '"' if can_open_quote => {
                in_double = true;
                can_open_quote = false;
                prev_was_space = false;
            }
            '\'' if can_open_quote => {
                in_single = true;
                can_open_quote = false;
                prev_was_space = false;
            }
            '[' if byte_idx == 0 => {
                in_flow_list = true;
                can_open_quote = true;
                prev_was_space = false;
            }
            ',' if in_flow_list => {
                can_open_quote = true;
                prev_was_space = false;
            }
            ']' if in_flow_list => {
                in_flow_list = false;
                can_open_quote = false;
                prev_was_space = false;
            }
            '#' if prev_was_space => {
                return raw.get(..byte_idx).unwrap_or_default().trim_end();
            }
            other if other.is_ascii_whitespace() => {
                prev_was_space = true;
            }
            _ => {
                can_open_quote = false;
                prev_was_space = false;
            }
        }
    }
    raw
}

fn reject_unsafe_yaml_constructs(line_no: usize, raw: &str) -> Result<(), ProfileError> {
    if raw.starts_with('&') {
        return Err(ProfileError::MalformedFrontmatter {
            line: line_no,
            reason: "YAML anchors (`&...`) are forbidden".to_owned(),
        });
    }
    if raw.starts_with('*') && raw != "*" {
        return Err(ProfileError::MalformedFrontmatter {
            line: line_no,
            reason: "YAML aliases (`*...`) are forbidden".to_owned(),
        });
    }
    if raw.starts_with('!') {
        return Err(ProfileError::MalformedFrontmatter {
            line: line_no,
            reason: "YAML tags (`!...`) are forbidden".to_owned(),
        });
    }
    Ok(())
}
