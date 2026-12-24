//! Reads the arguments of a command from a line of text or from a tool call.

use std::{collections::BTreeMap, str::FromStr};

use serde_json::Value;

use super::grammar::{Operation, Parameter, Shape};
use crate::{address::printable, error::MeshError, invite::redact};

/// The values of the parameters of one operation, still as text.
#[derive(Debug)]
pub(super) struct Arguments {
    operation: &'static Operation,
    values: BTreeMap<&'static str, Vec<String>>,
}

/// Most of these errors quote what was typed, which can be an invitation in the wrong place.
fn invalid(reason: impl AsRef<str>) -> MeshError {
    MeshError::invalid("command", redact(reason.as_ref()))
}

fn unknown(word: &str) -> MeshError {
    invalid(format!(
        "there is no `{}`, `help` shows all commands",
        printable(word)
    ))
}

impl Arguments {
    pub(super) fn from_text(text: &str) -> Result<Self, MeshError> {
        let mut words = Words(text.trim());
        let first = words.next()?.unwrap_or_else(|| "status".into());
        let operation = if let Some(operation) = Operation::find(&first) {
            operation
        } else {
            let shown_alone = Operation::group(&first).ok_or_else(|| unknown(&first))?;
            match words.next()? {
                Some(second) => {
                    Operation::find(&format!("{first} {second}")).ok_or_else(|| unknown(&second))?
                }
                None => shown_alone,
            }
        };
        let mut arguments = Self {
            operation,
            values: BTreeMap::new(),
        };
        arguments.read(words)?;
        Ok(arguments)
    }

    fn read(&mut self, mut words: Words<'_>) -> Result<(), MeshError> {
        let mut positional = self
            .operation
            .parameters
            .iter()
            .filter(|parameter| parameter.shape.is_positional())
            .peekable();
        let mut takes_options = true;
        while !words.is_empty() {
            if takes_options {
                if let Some(option) = words.option() {
                    if option.is_empty() {
                        takes_options = false;
                        continue;
                    }
                    let parameter = self.option(option)?;
                    let value = if parameter.shape == Shape::Flag {
                        "true".to_owned()
                    } else if words.rest().starts_with("--") {
                        return Err(invalid(format!(
                            "`--{option}` needs a value, and one that begins with `--` has to \
                             stand between double quotes"
                        )));
                    } else {
                        words
                            .next()?
                            .ok_or_else(|| invalid(format!("`--{option}` needs a value")))?
                    };
                    self.add(parameter, value)?;
                    continue;
                }
            }
            match positional.next() {
                Some(parameter) if matches!(parameter.shape, Shape::Text | Shape::OptionalText) => {
                    self.add(parameter, words.rest().to_owned())?;
                    break;
                }
                Some(parameter) => {
                    if let Some(word) = words.next()? {
                        self.add(parameter, word)?;
                    }
                }
                None => {
                    let extra = words.next()?.unwrap_or_default();
                    return Err(invalid(format!(
                        "`{}` is not expected after `{}`",
                        printable(&extra),
                        self.operation.name
                    )));
                }
            }
        }
        Ok(())
    }

    pub(super) fn from_json(arguments: &Value) -> Result<Self, MeshError> {
        let fields = arguments
            .as_object()
            .ok_or_else(|| invalid("the arguments have to be an object"))?;
        let name = fields
            .get("op")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("`op` is missing"))?;
        let operation = Operation::find(name).ok_or_else(|| unknown(name))?;
        let mut arguments = Self {
            operation,
            values: BTreeMap::new(),
        };
        for (name, value) in fields {
            // Models often fill parameters that they do not need with null.
            if name == "op" || value.is_null() {
                continue;
            }
            let parameter = operation
                .parameters
                .iter()
                .find(|parameter| parameter.name == name)
                .ok_or_else(|| {
                    invalid(format!(
                        "`{}` is no parameter of `{}`",
                        printable(name),
                        operation.name
                    ))
                })?;
            match value {
                Value::Array(items) if parameter.name != "payload" => {
                    if parameter.shape != Shape::List {
                        return Err(invalid(format!(
                            "`{}` can be given only once, not as a list",
                            parameter.name
                        )));
                    }
                    // Without the parameter, the operation can mean everything.
                    if items.is_empty() {
                        return Err(invalid(format!("`{}` is an empty list", parameter.name)));
                    }
                    for item in items {
                        arguments.add(parameter, as_text(item))?;
                    }
                }
                Value::Bool(false) if parameter.shape == Shape::Flag => {}
                value => arguments.add(parameter, as_text(value))?,
            }
        }
        Ok(arguments)
    }

    fn option(&self, name: &str) -> Result<&'static Parameter, MeshError> {
        self.operation
            .parameters
            .iter()
            .find(|parameter| parameter.name == name && !parameter.shape.is_positional())
            .ok_or_else(|| {
                invalid(format!(
                    "`{}` has no option `--{}`",
                    self.operation.name,
                    printable(name)
                ))
            })
    }

    fn add(&mut self, parameter: &'static Parameter, value: String) -> Result<(), MeshError> {
        let values = self.values.entry(parameter.name).or_default();
        if !values.is_empty() && parameter.shape != Shape::List {
            return Err(invalid(format!(
                "`{}` can be given only once, not twice",
                parameter.name
            )));
        }
        values.push(value);
        Ok(())
    }

    // --- Values ---

    pub(super) fn operation(&self) -> &'static str {
        self.operation.name
    }

    pub(super) fn missing(&self, name: &str) -> MeshError {
        invalid(format!(
            "`{name}` is missing after `{}`",
            self.operation.name
        ))
    }

    fn first(&self, name: &str) -> Option<&str> {
        self.values
            .get(name)
            .and_then(|values| values.first())
            .map(String::as_str)
    }

    pub(super) fn optional<T: FromStr<Err: ToString>>(
        &self,
        name: &str,
    ) -> Result<Option<T>, MeshError> {
        self.first(name).map(|text| parse(name, text)).transpose()
    }

    pub(super) fn required<T: FromStr<Err: ToString>>(&self, name: &str) -> Result<T, MeshError> {
        self.optional(name)?.ok_or_else(|| self.missing(name))
    }

    pub(super) fn list<T: FromStr<Err: ToString>>(&self, name: &str) -> Result<Vec<T>, MeshError> {
        self.values
            .get(name)
            .into_iter()
            .flatten()
            .map(|text| parse(name, text))
            .collect()
    }

    pub(super) fn flag(&self, name: &str) -> Result<bool, MeshError> {
        self.first(name)
            .map(|text| parse(name, text))
            .transpose()
            .map(|value| value.unwrap_or(false))
    }

    /// A parameter that is written as JSON. It is null if it is missing.
    pub(super) fn json(&self, name: &str) -> Result<Value, MeshError> {
        match self.first(name) {
            Some(text) => serde_json::from_str(text)
                .map_err(|error| invalid(format!("`{name}` is no JSON: {error}"))),
            None => Ok(Value::Null),
        }
    }
}

fn parse<T: FromStr<Err: ToString>>(name: &str, text: &str) -> Result<T, MeshError> {
    text.parse()
        .map_err(|error: T::Err| invalid(format!("`{name}`: {}", error.to_string())))
}

fn as_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// The words of a line. The rest of the line stays as it is written.
struct Words<'a>(&'a str);

impl<'a> Words<'a> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn rest(&self) -> &'a str {
        self.0
    }

    /// Takes a word that begins with two dashes, without them.
    fn option(&mut self) -> Option<&'a str> {
        let rest = self.0.strip_prefix("--")?;
        let (name, rest) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        self.0 = rest.trim_start();
        Some(name)
    }

    /// Takes the next word. It can contain spaces if it stands between double quotes.
    fn next(&mut self) -> Result<Option<String>, MeshError> {
        if self.0.is_empty() {
            return Ok(None);
        }
        if self.0.starts_with('\'') {
            return Err(invalid(
                "only double quotes keep several words together, not single ones",
            ));
        }
        let (word, rest) = if let Some(quoted) = self.0.strip_prefix('"') {
            quoted
                .split_once('"')
                .ok_or_else(|| invalid("the closing quote is missing"))?
        } else {
            self.0
                .split_once(char::is_whitespace)
                .unwrap_or((self.0, ""))
        };
        self.0 = rest.trim_start();
        Ok(Some(word.to_owned()))
    }
}
