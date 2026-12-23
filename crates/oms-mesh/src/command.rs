//! The commands of a swarm: `/swarm`, `/mesh` and the tool that a model calls.
//!
//! All three are the same thing. A line of text and the arguments of a tool call are read with the
//! same table of operations, become the same [`MeshCommand`], and are carried out by the same
//! [`MeshNode::execute`](crate::node::MeshNode::execute). Whether the members run in this process or
//! on other machines makes no difference.
//!
//! ```
//! use oms_mesh::command::MeshCommand;
//!
//! let typed = MeshCommand::parse("post #ops --progress still looking")?;
//! let called = MeshCommand::from_tool(&serde_json::json!({
//!     "op": "post", "to": "#ops", "text": "still looking", "progress": true,
//! }))?;
//! assert_eq!(typed, called);
//! # Ok::<(), oms_mesh::error::MeshError>(())
//! ```

mod arguments;
mod execute;
mod grammar;
mod render;

use std::{collections::BTreeSet, fmt, time::Duration};

use serde::Serialize;
use serde_json::Value;

use self::arguments::Arguments;
pub use self::{
    grammar::{TOOL_NAMES, help, tool_schema},
    render::{message_text, policy_text},
};
use crate::{
    address::{ChannelName, MemberRef, NodeName, NodeRef, Recipient, ServiceName},
    caps::MeshCap,
    channels::{MAX_PAGE, MessageId},
    error::MeshError,
    identity::NodeId,
    invite::{InviteId, redact},
    policy::RuleEffect,
    text::{Body, Label},
    token::MeshToken,
};

/// How long `wait` waits if the command does not say it.
const DEFAULT_WAIT: Duration = Duration::from_secs(60);
/// How many messages `read` shows if the command does not say it.
const DEFAULT_PAGE: usize = 20;
/// How long an invitation or a delegated credential is good if the command does not say it.
const DEFAULT_MINUTES: u64 = 60;

/// Something that a person or a model wants the swarm to do.
#[derive(Debug, Clone, PartialEq)]
pub enum MeshCommand {
    Help,
    Status,
    Spawn {
        member: MemberRef,
        role: Label,
        model: Option<Label>,
        task: Body,
        channels: BTreeSet<ChannelName>,
        caps: MeshCap,
    },
    CreateChannel {
        name: ChannelName,
        topic: Label,
    },
    ListChannels,
    JoinChannel(ChannelName),
    LeaveChannel(ChannelName),
    ArchiveChannel(ChannelName),
    SetTopic {
        name: ChannelName,
        topic: Label,
    },
    Post {
        to: Recipient,
        text: Body,
        reply_to: Option<MessageId>,
        progress: bool,
    },
    /// The messages of a channel, or everything new for the member that asks.
    Read {
        channel: Option<ChannelName>,
        since: Option<u64>,
        limit: usize,
    },
    Wait {
        from: Option<MemberRef>,
        channel: Option<ChannelName>,
        timeout: Duration,
    },
    Steer {
        member: MemberRef,
        note: Body,
    },
    Kill {
        member: MemberRef,
        reason: Label,
    },
    Peers,
    /// Without a service, lists those of this node.
    Expose(Option<ServiceName>),
    Withdraw(ServiceName),
    Discover(String),
    Call {
        service: ServiceName,
        node: Option<NodeRef>,
        operation: Label,
        payload: Value,
    },
    ShowPolicy,
    AddRule {
        effect: RuleEffect,
        subject: String,
        caps: MeshCap,
        target: String,
    },
    RemoveRule(u64),
    Revoke {
        node: NodeRef,
        /// The node can fetch a new credential.
        only_credentials: bool,
    },
    BumpPolicyEpoch,
    ShowToken,
    InspectToken(Box<MeshToken>),
    Invite {
        name: Option<NodeName>,
        caps: MeshCap,
        scope: Vec<String>,
        lifetime: Duration,
    },
    WithdrawInvite(InviteId),
    RegisterNode {
        node: NodeId,
        name: NodeName,
    },
    Delegate {
        to: NodeId,
        caps: MeshCap,
        scope: Vec<String>,
        lifetime: Duration,
    },
}

/// The result of a command, for people and models as text and for programs as data.
///
/// The result of `token invite` contains the invitation. Whoever has it can join the mesh.
#[derive(Clone, PartialEq, Serialize)]
pub struct CommandOutput {
    /// It can contain messages of others, so it has to be cleaned before it goes to a terminal.
    pub text: String,
    pub data: Value,
}

impl fmt::Debug for CommandOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandOutput")
            .field("text", &redact(&self.text))
            .field("data", &format_args!("{}", redact(&self.data.to_string())))
            .finish()
    }
}

impl MeshCommand {
    /// Reads what stands after `/swarm` or `/mesh`. Without anything it is `status`.
    pub fn parse(text: &str) -> Result<Self, MeshError> {
        Arguments::from_text(text)?.try_into()
    }

    /// Reads the arguments of a tool call. [`tool_schema`] describes them.
    pub fn from_tool(arguments: &Value) -> Result<Self, MeshError> {
        Arguments::from_json(arguments)?.try_into()
    }
}

impl TryFrom<Arguments> for MeshCommand {
    type Error = MeshError;

    fn try_from(arguments: Arguments) -> Result<Self, MeshError> {
        let args = &arguments;
        Ok(match args.operation() {
            "help" => Self::Help,
            "status" => Self::Status,
            "add" => Self::Spawn {
                member: args.required("member")?,
                role: args.optional("role")?.unwrap_or_default(),
                model: args.optional("model")?,
                task: args.required("task")?,
                channels: args.list("channel")?.into_iter().collect(),
                caps: args.optional("caps")?.unwrap_or(MeshCap::worker()),
            },
            "channel create" => Self::CreateChannel {
                name: args.required("channel")?,
                topic: args.optional("topic")?.unwrap_or_default(),
            },
            "channel list" => Self::ListChannels,
            "channel join" => Self::JoinChannel(args.required("channel")?),
            "channel leave" => Self::LeaveChannel(args.required("channel")?),
            "channel archive" => Self::ArchiveChannel(args.required("channel")?),
            "channel topic" => Self::SetTopic {
                name: args.required("channel")?,
                topic: args.required("topic")?,
            },
            "post" => Self::Post {
                to: args.required("to")?,
                text: args.required("text")?,
                reply_to: args.optional("reply-to")?,
                progress: args.flag("progress")?,
            },
            "read" => args.reading()?,
            "wait" => Self::Wait {
                from: args.optional("from")?,
                channel: args.optional("channel")?,
                timeout: args
                    .optional("seconds")?
                    .map_or(DEFAULT_WAIT, Duration::from_secs),
            },
            "steer" => Self::Steer {
                member: args.required("member")?,
                note: args.required("note")?,
            },
            "kill" => Self::Kill {
                member: args.required("member")?,
                reason: args.optional("reason")?.unwrap_or_default(),
            },
            "peers" => Self::Peers,
            "expose" => match (args.optional("service")?, args.flag("withdraw")?) {
                (Some(service), true) => Self::Withdraw(service),
                (None, true) => return Err(args.missing("service")),
                (service, false) => Self::Expose(service),
            },
            "discover" => Self::Discover(args.optional("pattern")?.unwrap_or_else(|| "*".into())),
            "call" => Self::Call {
                service: args.required("service")?,
                node: args.optional("node")?,
                operation: args.required("operation")?,
                payload: args.json("payload")?,
            },
            "policy show" => Self::ShowPolicy,
            "policy allow" => args.rule(RuleEffect::Allow)?,
            "policy deny" => args.rule(RuleEffect::Deny)?,
            "policy remove" => Self::RemoveRule(args.required("rule")?),
            "policy revoke" => Self::Revoke {
                node: args.required("node")?,
                only_credentials: args.flag("credentials")?,
            },
            "policy bump" => Self::BumpPolicyEpoch,
            "token show" => Self::ShowToken,
            "token inspect" => Self::InspectToken(Box::new(args.required("token")?)),
            "token invite" => Self::Invite {
                name: args.optional("name")?,
                caps: args.optional("caps")?.unwrap_or(MeshCap::NONE),
                scope: args.list("scope")?,
                lifetime: args.minutes()?,
            },
            "token withdraw" => Self::WithdrawInvite(args.required("invitation")?),
            "token register" => Self::RegisterNode {
                node: args.required("node")?,
                name: args.required("name")?,
            },
            "token delegate" => Self::Delegate {
                to: args.required("node")?,
                caps: args.required("caps")?,
                scope: args.list("scope")?,
                lifetime: args.minutes()?,
            },
            other => return Err(MeshError::not_found("command", other)),
        })
    }
}

impl Arguments {
    fn rule(&self, effect: RuleEffect) -> Result<MeshCommand, MeshError> {
        Ok(MeshCommand::AddRule {
            effect,
            subject: self.required("subject")?,
            caps: self.required("caps")?,
            target: self.required("target")?,
        })
    }

    /// Without a channel the whole mailbox is emptied, so nothing may look like a limit for that.
    fn reading(&self) -> Result<MeshCommand, MeshError> {
        let channel = self.optional("channel")?;
        let since = self.optional("since")?;
        let limit = self.optional::<usize>("limit")?;
        if channel.is_none() && (since.is_some() || limit.is_some()) {
            return Err(MeshError::invalid(
                "command",
                "`since` and `limit` need a channel",
            ));
        }
        Ok(MeshCommand::Read {
            channel,
            since,
            limit: limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE),
        })
    }

    fn minutes(&self) -> Result<Duration, MeshError> {
        let minutes: u64 = self.optional("minutes")?.unwrap_or(DEFAULT_MINUTES);
        minutes
            .checked_mul(60)
            .map(Duration::from_secs)
            .ok_or_else(|| MeshError::invalid("minutes", "it is too long"))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn parse(text: &str) -> MeshCommand {
        MeshCommand::parse(text).unwrap_or_else(|error| panic!("{text:?}: {error}"))
    }

    #[test]
    fn a_line_and_a_tool_call_mean_the_same() {
        let pairs = [
            ("", json!({"op": "status"})),
            (
                "add Scout --role \"code reader\" --channel #ops --channel #dev find  the bug",
                json!({
                    "op": "add", "member": "Scout", "role": "code reader",
                    "channel": ["#ops", "#dev"], "task": "find  the bug",
                }),
            ),
            (
                "spawn laptop/Scout --caps discover -- --task starts with dashes",
                json!({
                    "op": "spawn", "member": "laptop/Scout", "caps": "discover",
                    "task": "--task starts with dashes",
                }),
            ),
            (
                "say all lunch?",
                json!({"op": "post", "to": "all", "text": "lunch?"}),
            ),
            (
                "read #Ops --since 4 --limit 1000",
                json!({"op": "read", "channel": "ops", "since": 4, "limit": MAX_PAGE}),
            ),
            (
                "wait Scout --seconds 5",
                json!({"op": "wait", "from": "Scout", "seconds": 5}),
            ),
            (
                "call mcp://github tools/call {\"name\": \"x\"}",
                json!({
                    "op": "call", "service": "mcp://github", "operation": "tools/call",
                    "payload": {"name": "x"},
                }),
            ),
            (
                "policy deny laptop send-a2a #ops",
                json!({
                    "op": "policy deny", "subject": "laptop", "caps": "send-a2a",
                    "target": "#ops",
                }),
            ),
            ("channel", json!({"op": "channel list"})),
            ("policy", json!({"op": "policy show"})),
            ("token", json!({"op": "token show"})),
        ];
        for (text, call) in pairs {
            assert_eq!(
                parse(text),
                MeshCommand::from_tool(&call).unwrap(),
                "{text}"
            );
        }
    }

    #[test]
    fn the_text_of_a_message_is_kept_as_it_is() {
        let MeshCommand::Post { text, .. } = parse("post #ops first line\n  - \"quoted\" --flag\n")
        else {
            panic!("a post was expected");
        };
        assert_eq!(text.as_str(), "first line\n  - \"quoted\" --flag");
    }

    #[test]
    fn mistakes_are_explained() {
        for (text, expected) in [
            ("fly", "`fly`"),
            ("channel fly", "`fly`"),
            ("post #ops", "`text` is missing"),
            ("add Scout --speed 9 task", "`--speed`"),
            ("add Scout --role", "`--role` needs a value"),
            ("add \"Scout", "quote"),
            ("status now", "`now`"),
            ("read #ops --limit many", "limit"),
            ("wait --seconds 5 --seconds 6", "twice"),
            ("read --limit 5", "need a channel"),
            ("read --since 9", "need a channel"),
            ("channel topic #ops", "`topic` is missing"),
            ("add Scout --role 'code reader' fix it", "double quotes"),
            ("add Scout --role --model gpt fix", "`--role` needs a value"),
        ] {
            let error = MeshCommand::parse(text).unwrap_err().to_string();
            assert!(error.contains(expected), "{text:?}: {error}");
        }
        for (call, expected) in [
            (json!("status"), "object"),
            (json!({"to": "#ops"}), "`op`"),
            (json!({"op": "status", "to": "#ops"}), "`to`"),
            (
                json!({"op": "post", "to": ["#a", "#b"], "text": "x"}),
                "once",
            ),
            // Both would otherwise mean far more than what was asked for.
            (
                json!({"op": "policy revoke", "node": "laptop", "credentials": []}),
                "`credentials`",
            ),
            (
                json!({"op": "token invite", "caps": "all", "scope": []}),
                "`scope`",
            ),
            (json!({"op": "read", "limit": 5}), "need a channel"),
        ] {
            let error = MeshCommand::from_tool(&call).unwrap_err().to_string();
            assert!(error.contains(expected), "{call}: {error}");
        }
        let error = MeshCommand::from_tool(&json!({
            "op": "policy revoke",
            "node": "laptop",
            "credentials": "yes",
        }))
        .unwrap_err()
        .to_string();
        assert!(error.contains("credentials"), "{error}");
    }

    #[test]
    fn a_topic_can_still_be_removed() {
        let call = json!({"op": "channel topic", "channel": "#ops", "topic": ""});
        let MeshCommand::SetTopic { topic, .. } = MeshCommand::from_tool(&call).unwrap() else {
            panic!("a new topic was expected");
        };
        assert_eq!(topic.as_str(), "");
    }

    #[test]
    fn an_option_value_can_begin_with_dashes_between_quotes() {
        let MeshCommand::Spawn { role, .. } = parse("add Scout --role \"--model\" fix it") else {
            panic!("a worker was expected");
        };
        assert_eq!(role.as_str(), "--model");
    }

    #[test]
    fn help_and_schema_say_what_a_delegation_needs() {
        let usage = help();
        assert!(
            usage.contains("token delegate <node> --caps <…> [--scope <…>]… [--minutes <…>]"),
            "{usage}"
        );
        let schema = tool_schema();
        let about = schema["properties"]["op"]["description"].as_str().unwrap();
        let line = about
            .lines()
            .find(|line| line.starts_with("token delegate:"))
            .unwrap();
        assert!(line.ends_with("Needs node, caps."), "{line}");
    }

    #[test]
    fn no_error_and_no_debug_output_shows_an_invitation() {
        let secret = "5e".repeat(32);
        let invitation = format!("omsmesh-invite1-ab-cd-{secret}");
        for text in [
            invitation.clone(),
            format!("status {invitation}"),
            format!("post {invitation} hello"),
            format!("token inspect {invitation}"),
        ] {
            let error = MeshCommand::parse(&text).unwrap_err().to_string();
            assert!(!error.contains("5e5e"), "{error}");
        }
        let output = CommandOutput {
            text: format!("Whoever has it can join:\n{invitation}"),
            data: json!({"invited": invitation}),
        };
        let shown = format!("{output:?} {output:#?}");
        assert!(!shown.contains("5e5e"), "{shown}");
        assert!(shown.contains("invited"), "{shown}");
    }

    /// A model only knows what the schema says, so everything in it has to be accepted.
    #[test]
    fn the_schema_names_exactly_what_a_tool_call_accepts() {
        let schema = tool_schema();
        let operations = schema["properties"]["op"]["enum"].as_array().unwrap();
        assert!(operations.len() > 20);
        for operation in operations {
            let error = match MeshCommand::from_tool(&json!({"op": operation})) {
                Ok(_) => continue,
                Err(error) => error.to_string(),
            };
            assert!(error.contains("is missing"), "{operation}: {error}");
        }
        let parameters: BTreeSet<_> = schema["properties"].as_object().unwrap().keys().collect();
        for parameter in ["member", "task", "to", "text", "channel", "payload"] {
            assert!(parameters.contains(&parameter.to_owned()), "{parameter}");
        }
    }
}
