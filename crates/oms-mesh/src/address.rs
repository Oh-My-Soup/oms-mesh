//! Names of members, nodes, channels and services, and the addresses that combine them.
//!
//! Every name is checked when it is created, also when it arrives over the network. A value of one
//! of these types therefore has a bounded length and no surprising characters.

use std::{fmt, str::FromStr};

use crate::{error::MeshError, identity::NodeId};

const MAX_MEMBER_BYTES: usize = 64;
const MAX_CHANNEL_BYTES: usize = 48;
const MAX_NODE_NAME_BYTES: usize = 32;
const MAX_SERVICE_BYTES: usize = 64;
const MAX_TASK_BYTES: usize = 64;

/// The scheme of member addresses.
pub const AGENT_SCHEME: &str = "agent://";

/// Serializes a type as its `Display` text and reads it back with `FromStr`.
///
/// Validates borrowed `&str` inputs directly before allocating so invalid or oversized text
/// fails closed without copying into an owned `String` first.
macro_rules! serde_as_text {
    ($name:ty) => {
        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct TextVisitor;

                impl serde::de::Visitor<'_> for TextVisitor {
                    type Value = $name;

                    fn expecting(
                        &self,
                        formatter: &mut std::fmt::Formatter<'_>,
                    ) -> std::fmt::Result {
                        write!(formatter, "a valid {} string", stringify!($name))
                    }

                    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                        value.parse().map_err(E::custom)
                    }
                }

                deserializer.deserialize_str(TextVisitor)
            }
        }
    };
}
pub(crate) use serde_as_text;

fn check_name(
    what: &'static str,
    text: &str,
    limit: usize,
    extra: &[char],
) -> Result<(), MeshError> {
    let reason = if text.is_empty() {
        "it is empty".to_owned()
    } else if text.len() > limit {
        format!("it is longer than {limit} characters")
    } else if !text.starts_with(|ch: char| ch.is_ascii_alphanumeric() || ch == '_') {
        format!("`{}` must begin with a letter or a digit", printable(text))
    } else if !text
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || extra.contains(&ch))
    {
        format!(
            "`{}` may only contain ASCII letters, digits and {extra:?}",
            printable(text)
        )
    } else {
        return Ok(());
    };
    Err(MeshError::Invalid { what, reason })
}

/// Text from outside in a form that is safe to show: short, and without control characters.
pub(crate) fn printable(text: &str) -> String {
    const SHOWN: usize = 80;
    let mut shown: String = text
        .chars()
        .take(SHOWN)
        .map(|ch| if ch.is_control() { '\u{fffd}' } else { ch })
        .collect();
    if text.chars().nth(SHOWN).is_some() {
        shown.push('…');
    }
    shown
}

/// The name of an agent within its node, such as `main` or `Scout`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MemberId(String);

impl MemberId {
    const OPERATOR: &'static str = "operator";

    /// The main agent of a node.
    pub fn main() -> Self {
        Self("main".to_owned())
    }

    /// The person at the keyboard of a node.
    pub fn operator() -> Self {
        Self(Self::OPERATOR.to_owned())
    }

    pub(crate) fn is_operator(&self) -> bool {
        self.0 == Self::OPERATOR
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MemberId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for MemberId {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        check_name("member name", text, MAX_MEMBER_BYTES, &['-', '_', '.'])?;
        if text.eq_ignore_ascii_case("all") {
            return Err(MeshError::invalid(
                "member name",
                "`all` stands for everybody",
            ));
        }
        Ok(Self(text.to_owned()))
    }
}

serde_as_text!(MemberId);

/// The name that the control plane gave a node, such as `laptop`. No two nodes of a mesh share one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeName(String);

impl NodeName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for NodeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for NodeName {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        let name = text.to_ascii_lowercase();
        check_name("node name", &name, MAX_NODE_NAME_BYTES, &['-', '_'])?;
        Ok(Self(name))
    }
}

serde_as_text!(NodeName);

/// The name of a channel. It is shown with a `#`, and upper and lower case are the same.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChannelName(String);

impl ChannelName {
    /// The channel that every member joins.
    pub fn main() -> Self {
        Self("main".to_owned())
    }

    /// The name without the `#`.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ChannelName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

impl FromStr for ChannelName {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        let name = text.strip_prefix('#').unwrap_or(text).to_ascii_lowercase();
        check_name("channel name", &name, MAX_CHANNEL_BYTES, &['-', '_'])?;
        Ok(Self(name))
    }
}

serde_as_text!(ChannelName);

/// A service that a node offers, such as `mcp://github` or `svc://build`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServiceName {
    scheme: ServiceScheme,
    name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServiceScheme {
    /// A server for the Model Context Protocol.
    Mcp,
    /// Any other service.
    Svc,
}

impl ServiceScheme {
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Mcp => "mcp://",
            Self::Svc => "svc://",
        }
    }
}

impl ServiceName {
    pub fn scheme(&self) -> ServiceScheme {
        self.scheme
    }

    /// The name without its scheme.
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl fmt::Display for ServiceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.scheme.prefix(), self.name)
    }
}

impl FromStr for ServiceName {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        let (scheme, rest) = [ServiceScheme::Mcp, ServiceScheme::Svc]
            .into_iter()
            .find_map(|scheme| Some((scheme, text.strip_prefix(scheme.prefix())?)))
            .ok_or_else(|| {
                MeshError::invalid(
                    "service name",
                    format!("`{}` must begin with `mcp://` or `svc://`", printable(text)),
                )
            })?;
        let name = rest.to_ascii_lowercase();
        check_name("service name", &name, MAX_SERVICE_BYTES, &['-', '_', '.'])?;
        Ok(Self { scheme, name })
    }
}

serde_as_text!(ServiceName);

/// The task that a credential was issued for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskId(String);

impl TaskId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TaskId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for TaskId {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        check_name("task ID", text, MAX_TASK_BYTES, &['-', '_', '.', ':'])?;
        Ok(Self(text.to_owned()))
    }
}

serde_as_text!(TaskId);

/// A member anywhere in the mesh. Its text is `agent://<64 hex digits>/<member>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MemberAddress {
    pub node: NodeId,
    pub member: MemberId,
}

impl MemberAddress {
    pub const fn new(node: NodeId, member: MemberId) -> Self {
        Self { node, member }
    }
}

impl fmt::Display for MemberAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{AGENT_SCHEME}{}/{}", self.node.to_hex(), self.member)
    }
}

impl FromStr for MemberAddress {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        text.strip_prefix(AGENT_SCHEME)
            .and_then(|rest| rest.split_once('/'))
            .ok_or_else(|| {
                MeshError::invalid(
                    "member address",
                    format!("`{}` is not `agent://<node>/<member>`", printable(text)),
                )
            })
            .and_then(|(node, member)| Ok(Self::new(node.parse()?, member.parse()?)))
    }
}

serde_as_text!(MemberAddress);

/// How a person or a model names a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeRef {
    Id(NodeId),
    Name(NodeName),
}

impl fmt::Display for NodeRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Id(id) => f.write_str(&id.to_hex()),
            Self::Name(name) => name.fmt(f),
        }
    }
}

impl FromStr for NodeRef {
    type Err = MeshError;

    /// A node ID is always written in full. A short form could be forged by trying many keys.
    fn from_str(text: &str) -> Result<Self, MeshError> {
        text.parse()
            .map(Self::Id)
            .or_else(|_| text.parse().map(Self::Name))
    }
}

serde_as_text!(NodeRef);

/// How a person or a model names a member: `Scout` on this node, or `laptop/Scout` on another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRef {
    /// `None` means this node, and never falls back to a member elsewhere.
    pub node: Option<NodeRef>,
    pub member: MemberId,
}

impl MemberRef {
    pub const fn local(member: MemberId) -> Self {
        Self { node: None, member }
    }
}

impl From<MemberAddress> for MemberRef {
    fn from(address: MemberAddress) -> Self {
        Self {
            node: Some(NodeRef::Id(address.node)),
            member: address.member,
        }
    }
}

impl fmt::Display for MemberRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(AGENT_SCHEME)?;
        if let Some(node) = &self.node {
            write!(f, "{node}/")?;
        }
        self.member.fmt(f)
    }
}

impl FromStr for MemberRef {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        let rest = text
            .strip_prefix(AGENT_SCHEME)
            .or_else(|| text.strip_prefix('@'))
            .unwrap_or(text);
        match rest.split_once('/') {
            Some((node, member)) => Ok(Self {
                node: Some(node.parse()?),
                member: member.parse()?,
            }),
            None => Ok(Self::local(rest.parse()?)),
        }
    }
}

serde_as_text!(MemberRef);

/// Where a message goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recipient {
    Channel(ChannelName),
    Member(MemberRef),
    /// Everybody in `#main`.
    Everyone,
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Channel(channel) => channel.fmt(f),
            Self::Member(member) => member.fmt(f),
            Self::Everyone => f.write_str("all"),
        }
    }
}

impl FromStr for Recipient {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        if text.starts_with('#') {
            text.parse().map(Self::Channel)
        } else if text.eq_ignore_ascii_case("all") || text.eq_ignore_ascii_case("@all") {
            Ok(Self::Everyone)
        } else {
            text.parse().map(Self::Member)
        }
    }
}

serde_as_text!(Recipient);

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff";

    #[test]
    fn recipients_are_told_apart_by_their_form() {
        assert_eq!(
            "#Ops".parse::<Recipient>().unwrap(),
            Recipient::Channel("ops".parse().unwrap())
        );
        assert_eq!("@ALL".parse::<Recipient>().unwrap(), Recipient::Everyone);
        let local = Recipient::Member(MemberRef::local("Scout".parse().unwrap()));
        for text in ["Scout", "@Scout", "agent://Scout"] {
            assert_eq!(text.parse::<Recipient>().unwrap(), local, "{text}");
        }
        let Recipient::Member(remote) = "agent://Laptop/Scout".parse().unwrap() else {
            panic!("an address with a node names a member");
        };
        assert_eq!(remote.node, Some(NodeRef::Name("laptop".parse().unwrap())));
    }

    #[test]
    fn a_full_node_id_is_an_id_and_everything_shorter_is_a_name() {
        let full: MemberRef = format!("agent://{HEX}/Scout").parse().unwrap();
        assert_eq!(full.node, Some(NodeRef::Id(HEX.parse().unwrap())));
        let digits = HEX.get(..16).unwrap();
        let short: MemberRef = format!("agent://{digits}/Scout").parse().unwrap();
        assert!(matches!(short.node, Some(NodeRef::Name(_))));
    }

    #[test]
    fn names_with_unusual_characters_or_lengths_are_refused() {
        for text in [
            "",
            "all",
            "a b",
            "ä",
            ".hidden",
            "../x",
            "a\n",
            &"x".repeat(65),
        ] {
            assert!(text.parse::<MemberId>().is_err(), "{text:?}");
        }
        assert!("x".repeat(64).parse::<MemberId>().is_ok());
        for text in ["#", "#a b", "##a", "#ä", &"x".repeat(49)] {
            assert!(text.parse::<ChannelName>().is_err(), "{text:?}");
        }
        for text in ["http://a", "mcp://", "mcp://a/b", "github"] {
            assert!(text.parse::<ServiceName>().is_err(), "{text:?}");
        }
    }

    #[test]
    fn names_from_the_network_are_checked_like_any_other() {
        assert!(serde_json::from_str::<MemberId>("\"Scout\"").is_ok());
        assert!(serde_json::from_str::<MemberId>("\"a\\u0000b\"").is_err());
        let address = format!("\"agent://{HEX}/Scout\"");
        let parsed: MemberAddress = serde_json::from_str(&address).unwrap();
        assert_eq!(serde_json::to_string(&parsed).unwrap(), address);
    }
}
