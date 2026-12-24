//! Finds `@name`, `@node/name`, `@all` and `@#channel` in the text of a message.

use std::fmt;

use crate::{
    address::{ChannelName, MemberRef},
    channels::MAX_MENTIONS,
};

/// A mention as it is written. It can name somebody who does not exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum WrittenMention {
    Everyone,
    Channel(ChannelName),
    Member(MemberRef),
}

impl fmt::Display for WrittenMention {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Everyone => f.write_str("all"),
            Self::Channel(channel) => channel.fmt(f),
            Self::Member(member) => member.fmt(f),
        }
    }
}

/// All mentions in the order of the text, each one once and at most [`MAX_MENTIONS`].
///
/// Code is skipped, so a decorator in a pasted program wakes nobody. An `@` inside a word, as in a
/// mail address, is no mention either.
pub(super) fn find(text: &str) -> Vec<WrittenMention> {
    let mut found = Vec::new();
    for piece in outside_code(text) {
        let mut before = None;
        let mut rest = piece;
        while let Some((head, tail)) = rest.split_once('@') {
            let previous = head.chars().next_back().or(before);
            before = Some('@');
            rest = tail;
            if previous.is_some_and(|ch| ch.is_alphanumeric() || "@._-/".contains(ch)) {
                continue;
            }
            let end = tail
                .find(|ch: char| !(ch.is_ascii_alphanumeric() || "-_./#".contains(ch)))
                .unwrap_or(tail.len());
            // A full stop after a name ends the sentence and does not belong to the name.
            let word = tail
                .get(..end)
                .unwrap_or_default()
                .trim_end_matches(['.', '/', '#']);
            if let Some(mention) = parse(word) {
                if !found.contains(&mention) {
                    found.push(mention);
                }
                if found.len() == MAX_MENTIONS {
                    return found;
                }
            }
        }
    }
    found
}

fn parse(word: &str) -> Option<WrittenMention> {
    if word.eq_ignore_ascii_case("all") {
        Some(WrittenMention::Everyone)
    } else if word.starts_with('#') {
        word.parse().ok().map(WrittenMention::Channel)
    } else {
        word.parse().ok().map(WrittenMention::Member)
    }
}

/// The parts of a text that are not between backticks.
fn outside_code(text: &str) -> impl Iterator<Item = &str> {
    text.split("```")
        .step_by(2)
        .flat_map(str::lines)
        .flat_map(|line| {
            let ticks = line.matches('`').count();
            // The last one of an odd number of backticks opens nothing.
            line.split('`')
                .enumerate()
                .filter_map(move |(index, part)| {
                    let is_code = index % 2 == 1 && index < ticks;
                    (!is_code).then_some(part)
                })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn written(text: &str) -> Vec<String> {
        find(text)
            .into_iter()
            .map(|mention| match mention {
                WrittenMention::Everyone => "all".to_owned(),
                WrittenMention::Channel(channel) => channel.to_string(),
                WrittenMention::Member(member) => member.to_string(),
            })
            .collect()
    }

    #[test]
    fn every_form_is_found_once_and_in_order() {
        assert_eq!(
            written("@Scout, ask @laptop/Scout. (@ALL in @#Ops!) @Scout"),
            ["agent://Scout", "agent://laptop/Scout", "all", "#ops"]
        );
        assert_eq!(written("@a.b."), ["agent://a.b"]);
        assert_eq!(written("@Scout@Other"), ["agent://Scout"]);
    }

    #[test]
    fn mail_addresses_and_code_are_no_mentions() {
        for text in [
            "mail me@example.com",
            "npm i left@1.0 x/@scope/pkg",
            "run `@all` now",
            "```\n@property\n@all\n```",
            "``` unclosed @all",
            "@ all",
            "@",
        ] {
            assert!(find(text).is_empty(), "{text:?}");
        }
        assert_eq!(written("`x` @Scout `y`"), ["agent://Scout"]);
        assert_eq!(written("it's ` odd, @Scout"), ["agent://Scout"]);
        assert_eq!(written("```\n@all\n``` @Scout"), ["agent://Scout"]);
    }

    #[test]
    fn a_text_full_of_names_is_cut_off() {
        let names: Vec<_> = (0..100).map(|index| format!("@m{index}")).collect();
        let text = names.join(" ");
        assert_eq!(find(&text).len(), MAX_MENTIONS);
    }
}
