//! Free text of bounded length.

use std::{fmt, str::FromStr};

use crate::{address::serde_as_text, error::MeshError};

/// Longest text of a message.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;

/// One line of text for people: a role, a model, a topic or a description.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Label(String);

impl Label {
    /// Longest label.
    pub const MAX_BYTES: usize = 200;

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Makes one line out of any text and cuts it off where it becomes too long.
    pub(crate) fn shortened(text: &str) -> Self {
        let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
        let line: String = line.chars().filter(|ch| !ch.is_control()).collect();
        let end = line.floor_char_boundary(Self::MAX_BYTES);
        Self(line.get(..end).unwrap_or_default().to_owned())
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.0)
    }
}

impl FromStr for Label {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        let text = text.trim();
        if text.len() > Self::MAX_BYTES {
            return Err(MeshError::TooLarge {
                what: "label",
                size: text.len(),
                limit: Self::MAX_BYTES,
            });
        }
        if text.chars().any(char::is_control) {
            return Err(MeshError::invalid(
                "label",
                "it contains control characters",
            ));
        }
        Ok(Self(text.to_owned()))
    }
}

serde_as_text!(Label);

/// The text of a message. It is never empty and never longer than [`MAX_MESSAGE_BYTES`].
///
/// It can contain any characters, so it has to be cleaned before it is printed to a terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Body(String);

impl Body {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Takes as much of a text as a message can hold, or `None` if nothing is left of it.
    pub(crate) fn shortened(text: &str) -> Option<Self> {
        const NOTE: &str = "\n[shortened]";
        let text = text.trim();
        if text.is_empty() {
            return None;
        }
        if text.len() <= MAX_MESSAGE_BYTES {
            return Some(Self(text.to_owned()));
        }
        let end = text.floor_char_boundary(MAX_MESSAGE_BYTES.saturating_sub(NOTE.len()));
        let mut kept = text.get(..end)?.to_owned();
        kept.push_str(NOTE);
        Some(Self(kept))
    }

    /// Tells whoever waits for the output of a turn that there is none.
    pub(crate) fn no_answer() -> Self {
        Self("[the turn ended without an answer]".to_owned())
    }
}

impl fmt::Display for Body {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Body {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        if text.trim().is_empty() {
            return Err(MeshError::invalid("message", "it is empty"));
        }
        if text.len() > MAX_MESSAGE_BYTES {
            return Err(MeshError::TooLarge {
                what: "message",
                size: text.len(),
                limit: MAX_MESSAGE_BYTES,
            });
        }
        Ok(Self(text.to_owned()))
    }
}

serde_as_text!(Body);

/// A point in time for people.
pub(crate) fn utc(unix_ms: u64) -> String {
    const DAY_SECONDS: u64 = 24 * 60 * 60;
    /// The calendar repeats after 400 years.
    const CYCLE_DAYS: u64 = 146_097;
    let (days, seconds) = (unix_ms / 1000 / DAY_SECONDS, unix_ms / 1000 % DAY_SECONDS);
    let mut year = (days / CYCLE_DAYS).saturating_mul(400).saturating_add(1970);
    let mut day = days % CYCLE_DAYS;
    let february = |year: u64| -> u64 {
        let is_leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        if is_leap { 29 } else { 28 }
    };
    while let Some(rest) = day.checked_sub(february(year).saturating_add(337)) {
        day = rest;
        year = year.saturating_add(1);
    }
    let mut month = 1_u64;
    for length in [31, february(year), 31, 30, 31, 30, 31, 31, 30, 31, 30] {
        let Some(rest) = day.checked_sub(length) else {
            break;
        };
        day = rest;
        month = month.saturating_add(1);
    }
    format!(
        "{year}-{month:02}-{:02} {:02}:{:02}:{:02} UTC",
        day.saturating_add(1),
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_output_is_cut_at_a_character_and_says_so() {
        let long = "ä".repeat(MAX_MESSAGE_BYTES);
        let body = Body::shortened(&long).unwrap();
        assert!(body.as_str().len() <= MAX_MESSAGE_BYTES);
        assert!(body.as_str().ends_with("ä\n[shortened]"));
        assert_eq!(Body::shortened(" ok \n").unwrap().as_str(), "ok");
        assert!(Body::shortened(" \n").is_none());
    }

    #[test]
    fn a_label_is_one_line() {
        assert_eq!(" a role ".parse::<Label>().unwrap().as_str(), "a role");
        assert!("two\nlines".parse::<Label>().is_err());
        assert!("\u{1b}[31mred".parse::<Label>().is_err());
        assert!("x".repeat(Label::MAX_BYTES + 1).parse::<Label>().is_err());
    }

    #[test]
    fn times_are_calendar_dates() {
        for (unix_ms, expected) in [
            (0, "1970-01-01 00:00:00 UTC"),
            (951_827_696_789, "2000-02-29 12:34:56 UTC"),
            (1_798_675_199_000, "2026-12-30 23:59:59 UTC"),
            (4_107_542_400_000, "2100-03-01 00:00:00 UTC"),
        ] {
            assert_eq!(utc(unix_ms), expected);
        }
        // Nobody has checked the times in a credential that somebody wants to have explained.
        assert!(utc(u64::MAX).ends_with(" UTC"));
    }
}
