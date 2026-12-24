//! The one table of all operations. The parser, the help and the schema of the tool come from it.

use std::fmt::Write as _;

use serde_json::{Map, Value, json};

/// The names of the tool. Both do the same.
pub const TOOL_NAMES: [&str; 2] = ["mesh", "swarm"];

/// Where a parameter stands in a line of text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Shape {
    /// One word.
    Word,
    OptionalWord,
    /// Everything up to the end.
    Text,
    OptionalText,
    /// `--name <value>`.
    Value,
    /// `--name <value>`, which cannot be left out.
    RequiredValue,
    /// `--name <value>`, any number of times.
    List,
    /// `--name`.
    Flag,
}

impl Shape {
    pub(super) const fn is_positional(self) -> bool {
        matches!(
            self,
            Self::Word | Self::OptionalWord | Self::Text | Self::OptionalText
        )
    }

    const fn is_required(self) -> bool {
        matches!(self, Self::Word | Self::Text | Self::RequiredValue)
    }
}

#[derive(Debug)]
pub(super) struct Parameter {
    pub(super) name: &'static str,
    pub(super) shape: Shape,
    about: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Operation {
    pub(super) name: &'static str,
    /// Another name for it.
    alias: Option<&'static str>,
    about: &'static str,
    pub(super) parameters: &'static [Parameter],
}

const fn param(name: &'static str, shape: Shape, about: &'static str) -> Parameter {
    Parameter { name, shape, about }
}

const fn operation(
    name: &'static str,
    about: &'static str,
    parameters: &'static [Parameter],
) -> Operation {
    Operation {
        name,
        alias: None,
        about,
        parameters,
    }
}

const fn also(alias: &'static str, operation: Operation) -> Operation {
    Operation {
        alias: Some(alias),
        ..operation
    }
}

const CHANNEL: Parameter = param("channel", Shape::Word, "a channel, such as `#ops`");
const TOPIC: &str = "what the channel is for";
const MEMBER: Parameter = param(
    "member",
    Shape::Word,
    "a member: `Scout` on this node, `laptop/Scout` on another",
);
const SUBJECT: Parameter = param(
    "subject",
    Shape::Word,
    "whom the rule is about: `*`, a node or `agent://<node>/<member>`",
);
const CAPS: Parameter = param(
    "caps",
    Shape::Word,
    "capabilities with commas between them: discover, invoke-tool, send-a2a, spawn-worker, \
     expose-service, route-relay, admin-policy, or all",
);
const TARGET: Parameter = param(
    "target",
    Shape::Word,
    "what the rule is about: `*`, `#channel`, `agent://<node>/*`, `mcp://name`, `svc://name`",
);
const SCOPE: Parameter = param(
    "scope",
    Shape::List,
    "what the capabilities are good for, such as `#ops` or `agent://laptop/*`; everything if \
     missing",
);
const MINUTES: Parameter = param(
    "minutes",
    Shape::Value,
    "how long it is valid; 60 if missing",
);
const NODE_ID: Parameter = param(
    "node",
    Shape::Word,
    "the full ID of a node, `node:<64 digits>`",
);

/// A name of two words can be shortened to its first word if the operation is the first one with it.
pub(super) const OPERATIONS: &[Operation] = &[
    operation(
        "status",
        "Shows this node, all members and all channels.",
        &[],
    ),
    also(
        "spawn",
        operation(
            "add",
            "Starts a worker with a task. Its result comes back as a message.",
            &[
                MEMBER,
                param("role", Shape::Value, "what the worker is, in a few words"),
                param("model", Shape::Value, "the model that the worker uses"),
                param("channel", Shape::List, "a channel that the worker joins"),
                param(
                    "caps",
                    Shape::Value,
                    "what the worker may do; discover,send-a2a if missing",
                ),
                param("task", Shape::Text, "what the worker has to do"),
            ],
        ),
    ),
    also(
        "say",
        operation(
            "post",
            "Sends a message. An idle member that it addresses starts a turn, a busy one is not \
             interrupted.",
            &[
                param(
                    "to",
                    Shape::Word,
                    "`#channel`, a member, or `all` for everybody in `#main`",
                ),
                param(
                    "reply-to",
                    Shape::Value,
                    "the ID of the message that this answers",
                ),
                param(
                    "progress",
                    Shape::Flag,
                    "the real answer comes later, so this wakes nobody",
                ),
                param(
                    "text",
                    Shape::Text,
                    "the message; `@name`, `@#channel` and `@all` call others",
                ),
            ],
        ),
    ),
    operation(
        "read",
        "Shows a channel, or without one everything new for you.",
        &[
            param("channel", Shape::OptionalWord, CHANNEL.about),
            param(
                "since",
                Shape::Value,
                "only messages of the channel after this number",
            ),
            param(
                "limit",
                Shape::Value,
                "at most so many messages of the channel; 20 if missing",
            ),
        ],
    ),
    operation(
        "wait",
        "Waits for a message to you. Fails at once if it could never arrive.",
        &[
            param(
                "from",
                Shape::OptionalWord,
                "only messages of this member count",
            ),
            param(
                "channel",
                Shape::Value,
                "any message in this channel counts, not only those to you",
            ),
            param("seconds", Shape::Value, "how long to wait; 60 if missing"),
        ],
    ),
    operation(
        "steer",
        "Interrupts a worker with an instruction.",
        &[
            MEMBER,
            param("note", Shape::Text, "what the worker has to do now"),
        ],
    ),
    operation(
        "kill",
        "Ends a worker for good.",
        &[
            MEMBER,
            param(
                "reason",
                Shape::OptionalText,
                "why, for whoever waits for it",
            ),
        ],
    ),
    operation("channel list", "Lists all channels.", &[]),
    operation(
        "channel create",
        "Creates a channel and joins it.",
        &[CHANNEL, param("topic", Shape::OptionalText, TOPIC)],
    ),
    operation(
        "channel join",
        "Receives the messages of a channel.",
        &[CHANNEL],
    ),
    operation("channel leave", "Stops receiving them.", &[CHANNEL]),
    operation(
        "channel topic",
        "Changes the topic of a channel.",
        &[CHANNEL, param("topic", Shape::Text, TOPIC)],
    ),
    operation(
        "channel archive",
        "Closes a channel for new messages. It can still be read.",
        &[CHANNEL],
    ),
    operation("peers", "Lists the other nodes of the mesh.", &[]),
    operation(
        "expose",
        "Lets other nodes use a service of this one. Without a service, lists those that you can \
         expose.",
        &[
            param(
                "service",
                Shape::OptionalWord,
                "a service, such as `mcp://github`",
            ),
            param("withdraw", Shape::Flag, "hides the service again"),
        ],
    ),
    operation(
        "discover",
        "Finds services on all nodes.",
        &[param(
            "pattern",
            Shape::OptionalWord,
            "such as `mcp://*`; everything if missing",
        )],
    ),
    operation(
        "call",
        "Calls a service.",
        &[
            param("service", Shape::Word, "a service, such as `mcp://github`"),
            param(
                "node",
                Shape::Value,
                "the node, if several offer the service",
            ),
            param("operation", Shape::Word, "the tool or method"),
            param("payload", Shape::OptionalText, "the arguments as JSON"),
        ],
    ),
    operation(
        "policy show",
        "Shows the rules and the nodes of the mesh.",
        &[],
    ),
    operation(
        "policy allow",
        "Allows something. Nothing is allowed without a rule.",
        &[SUBJECT, CAPS, TARGET],
    ),
    operation(
        "policy deny",
        "Denies something, whatever other rules allow.",
        &[SUBJECT, CAPS, TARGET],
    ),
    operation(
        "policy remove",
        "Removes a rule.",
        &[param("rule", Shape::Word, "the number of the rule")],
    ),
    operation(
        "policy revoke",
        "Shuts a node out for ever, with everything that it has passed on.",
        &[
            param("node", Shape::Word, "the name or the ID of a node"),
            param(
                "credentials",
                Shape::Flag,
                "refuses only the present credentials, so the node can get a new one",
            ),
        ],
    ),
    operation(
        "policy bump",
        "Refuses all present credentials, so every node has to get a new one.",
        &[],
    ),
    operation("token show", "Shows the credential that you act with.", &[]),
    operation(
        "token invite",
        "Creates an invitation that one new node can use once.",
        &[
            param("name", Shape::Value, "the name that the node gets"),
            param(
                "caps",
                Shape::Value,
                "what the node may do; if missing, it can connect and nothing else",
            ),
            SCOPE,
            MINUTES,
        ],
    ),
    operation(
        "token register",
        "Lets a node join without an invitation.",
        &[
            NODE_ID,
            param("name", Shape::Word, "the name that the node gets"),
        ],
    ),
    operation(
        "token withdraw",
        "Withdraws an unused invitation.",
        &[param(
            "invitation",
            Shape::Word,
            "the non-secret invitation ID shown by `policy show`",
        )],
    ),
    operation(
        "token delegate",
        "Passes a part of your rights on.",
        &[
            NODE_ID,
            param("caps", Shape::RequiredValue, "what may be done with it"),
            SCOPE,
            MINUTES,
        ],
    ),
    operation(
        "token inspect",
        "Explains a credential.",
        &[param("token", Shape::Word, "the credential as text")],
    ),
    operation("help", "Shows all commands.", &[]),
];

impl Operation {
    /// Finds an operation by the words of its name.
    pub(super) fn find(name: &str) -> Option<&'static Self> {
        OPERATIONS
            .iter()
            .find(|operation| operation.name == name || operation.alias == Some(name))
    }

    /// The operation that the first word of a two-word name stands for by itself.
    pub(super) fn group(word: &str) -> Option<&'static Self> {
        OPERATIONS.iter().find(|operation| {
            operation
                .name
                .split_once(' ')
                .is_some_and(|(first, _)| first == word)
        })
    }

    fn usage(&self) -> String {
        let mut words = vec![self.name.to_owned()];
        words.extend(
            self.parameters
                .iter()
                .map(|Parameter { name, shape, .. }| match shape {
                    Shape::Word => format!("<{name}>"),
                    Shape::Text => format!("<{name}…>"),
                    Shape::OptionalWord => format!("[{name}]"),
                    Shape::OptionalText => format!("[{name}…]"),
                    Shape::Value => format!("[--{name} <…>]"),
                    Shape::RequiredValue => format!("--{name} <…>"),
                    Shape::List => format!("[--{name} <…>]…"),
                    Shape::Flag => format!("[--{name}]"),
                }),
        );
        words.join(" ")
    }
}

/// All commands with their parameters.
pub fn help() -> String {
    let mut text = String::new();
    for operation in OPERATIONS {
        text.push_str(&operation.usage());
        if let Some(alias) = operation.alias {
            // Writing to a string cannot fail.
            write!(text, "  (or `{alias}`)").unwrap_or_default();
        }
        text.push_str("\n    ");
        text.push_str(operation.about);
        text.push('\n');
    }
    text
}

/// A parameter of the tool, which can belong to several operations.
struct Property {
    name: &'static str,
    shape: Shape,
    /// The operations, and what the parameter means for each.
    uses: Vec<(&'static str, &'static str)>,
    /// The operations that take several values.
    lists: Vec<&'static str>,
}

/// The JSON schema of the arguments of a tool call.
pub fn tool_schema() -> Value {
    let mut about: Vec<Property> = Vec::new();
    for operation in OPERATIONS {
        for parameter in operation.parameters {
            let entry = (operation.name, parameter.about);
            let is_list = parameter.shape == Shape::List;
            let known = about
                .iter_mut()
                .find(|property| property.name == parameter.name);
            if let Some(property) = known {
                property.uses.push(entry);
                if is_list {
                    property.lists.push(operation.name);
                }
            } else {
                about.push(Property {
                    name: parameter.name,
                    shape: parameter.shape,
                    uses: vec![entry],
                    lists: if is_list {
                        vec![operation.name]
                    } else {
                        Vec::new()
                    },
                });
            }
        }
    }
    let operations: Vec<_> = OPERATIONS.iter().map(|operation| operation.name).collect();
    let list: Vec<_> = OPERATIONS
        .iter()
        .map(|operation| {
            let required: Vec<_> = operation
                .parameters
                .iter()
                .filter(|parameter| parameter.shape.is_required())
                .map(|parameter| parameter.name)
                .collect();
            let needs = if required.is_empty() {
                String::new()
            } else {
                format!(" Needs {}.", required.join(", "))
            };
            format!("{}: {}{needs}", operation.name, operation.about)
        })
        .collect();
    let mut properties = Map::new();
    properties.insert(
        "op".into(),
        json!({"type": "string", "enum": operations, "description": list.join("\n")}),
    );
    for Property {
        name,
        shape,
        uses,
        lists,
    } in about
    {
        let description = describe(&uses);
        let schema = match (name, shape) {
            ("payload", _) => json!({"description": description}),
            (_, Shape::Flag) => json!({"type": "boolean", "description": description}),
            _ if !lists.is_empty() => json!({
                "type": ["string", "array"],
                "items": {"type": "string"},
                "minItems": 1,
                "description": format!(
                    "{description} Only {} can have several in an array.",
                    lists.join(", ")
                ),
            }),
            ("since" | "limit" | "seconds" | "minutes" | "rule", _) => {
                json!({"type": "integer", "minimum": 0, "description": description})
            }
            _ => json!({"type": "string", "description": description}),
        };
        properties.insert(name.into(), schema);
    }
    json!({
        "type": "object",
        "properties": properties,
        "required": ["op"],
        "additionalProperties": false,
    })
}

/// Joins what several operations say about a parameter, each text once.
fn describe(uses: &[(&str, &str)]) -> String {
    let mut texts: Vec<(&str, Vec<&str>)> = Vec::new();
    for (operation, about) in uses {
        match texts.iter_mut().find(|(text, _)| text == about) {
            Some((_, operations)) => operations.push(operation),
            None => texts.push((about, vec![operation])),
        }
    }
    let parts: Vec<_> = texts
        .into_iter()
        .map(|(text, operations)| format!("For {}: {text}.", operations.join(", ")))
        .collect();
    parts.join(" ")
}
