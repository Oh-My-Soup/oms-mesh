//! Shows results as text.
//!
//! What members write is indented below a line with its sender, so no message can look like another
//! one.

use std::sync::Arc;

use crate::{
    address::NodeName,
    channels::{BusMessage, ChannelBus, ChannelPage, PostReceipt, RemoteDelivery},
    control_plane::{AdminReply, ControlPlaneStatus},
    identity::NodeId,
    node::NodeStatus,
    roster::{ChannelRecord, MemberRecord, ServiceRecord, WaitTarget},
};

const DAY_SECONDS: u64 = 24 * 60 * 60;

/// The time of day in UTC.
fn time(unix_ms: u64) -> String {
    let seconds = (unix_ms / 1000) % DAY_SECONDS;
    format!("{:02}:{:02}", seconds / 3600, (seconds / 60) % 60)
}

/// Puts the lines of a table below each other. The last column is not filled up.
fn table<const N: usize>(rows: &[[String; N]]) -> String {
    let mut widths = [0; N];
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = cell.chars().count().max(*width);
        }
    }
    let lines: Vec<_> = rows
        .iter()
        .map(|row| {
            let cells: Vec<_> = row
                .iter()
                .zip(widths)
                .map(|(cell, width)| format!("{cell:width$}"))
                .collect();
            format!("  {}", cells.join("  ").trim_end())
        })
        .collect();
    lines.join("\n")
}

fn or(text: String, empty: &str) -> String {
    if text.is_empty() {
        empty.to_owned()
    } else {
        text
    }
}

pub(super) fn status(
    bus: &ChannelBus,
    status: &NodeStatus,
    records: &[MemberRecord],
    channels: &[ChannelRecord],
) -> String {
    let router = status.router.map_or_else(
        || "not connected to a router".to_owned(),
        |router| format!("connected to the router {}", router.short()),
    );
    let mut members =
        vec![["member", "state", "unread", "role", "model", "channels"].map(String::from)];
    members.extend(records.iter().map(|record| {
        let address = record.address();
        let state = match &record.waiting_for {
            Some(WaitTarget::Member(member)) => format!("waiting for {}", bus.display(member)),
            _ => record.state.to_string(),
        };
        let unread = if address.node == bus.node() {
            bus.unread_count(&record.member_id).to_string()
        } else {
            "-".into()
        };
        let joined: Vec<_> = record.channels.iter().map(ToString::to_string).collect();
        [
            bus.display(&address),
            state,
            unread,
            record.role.to_string(),
            record.model.as_ref().map_or_default(ToString::to_string),
            joined.join(" "),
        ]
    }));
    format!(
        "node {} ({})\n{router}, policy {}, epoch {}\n\n{}\n\n{}",
        status.name,
        status.node,
        status.policy_revision,
        status.policy_epoch,
        table(&members),
        self::channels(channels)
    )
}

pub(super) fn peers(nodes: &[(NodeId, NodeName, usize)]) -> String {
    let rows: Vec<_> = nodes
        .iter()
        .map(|(node, name, members)| {
            let unit = if *members == 1 { "member" } else { "members" };
            [
                name.to_string(),
                node.to_string(),
                format!("{members} {unit}"),
            ]
        })
        .collect();
    or(table(&rows), "no other node is visible")
}

pub(super) fn channels(channels: &[ChannelRecord]) -> String {
    let rows: Vec<_> = channels
        .iter()
        .map(|channel| {
            let state = if channel.archived { "archived" } else { "open" };
            [
                channel.name.to_string(),
                state.into(),
                channel.topic.to_string(),
            ]
        })
        .collect();
    table(&rows)
}

/// A message below a line that says where it was sent, when and by whom. It is not safe to print
/// to a terminal as it is.
pub fn message_text(bus: &ChannelBus, message: &BusMessage) -> String {
    let place = match (message.channel(), message.channel_seq) {
        (Some(channel), Some(seq)) => format!("{channel} {seq}"),
        (Some(channel), None) => channel.to_string(),
        (None, _) => "direct".into(),
    };
    let mut header = vec![
        place,
        time(message.sent_at_ms),
        bus.display(&message.from),
        format!("id {}", message.id),
    ];
    if let Some(question) = message.reply_to {
        header.push(format!("answers {question}"));
    }
    if message.flags.progress {
        header.push("not the final answer".into());
    }
    let body: Vec<_> = message
        .body
        .as_str()
        .lines()
        .map(|line| format!("    {line}"))
        .collect();
    format!("{}\n{}", header.join(" | "), body.join("\n"))
}

fn messages(bus: &ChannelBus, list: &[Arc<BusMessage>]) -> String {
    let texts: Vec<_> = list.iter().map(|item| message_text(bus, item)).collect();
    texts.join("\n")
}

pub(super) fn page(bus: &ChannelBus, page: &ChannelPage) -> String {
    let last = page.messages.last().and_then(|message| message.channel_seq);
    let more = match last {
        Some(last) if last < page.last_seq => format!(
            "\n{} more, continue with `--since {last}`",
            page.last_seq.saturating_sub(last)
        ),
        _ => String::new(),
    };
    let text = or(messages(bus, &page.messages), "no messages");
    format!("{text}{more}")
}

pub(super) fn unread(bus: &ChannelBus, list: &[Arc<BusMessage>], missed: u64) -> String {
    let text = or(messages(bus, list), "nothing new");
    if missed == 0 {
        text
    } else {
        format!(
            "{text}\n{missed} messages are missing here, because the mailbox was full or the \
             credential out of date"
        )
    }
}

/// What a change of a channel means for other nodes.
pub(super) fn beyond(remote: &RemoteDelivery) -> String {
    match remote {
        RemoteDelivery::None | RemoteDelivery::Relayed => String::new(),
        RemoteDelivery::Failed { reason } => format!(", but not on other nodes: {reason}"),
    }
}

pub(super) fn receipt(bus: &ChannelBus, receipt: &PostReceipt) -> String {
    let mut lines = vec![format!(
        "sent as {}{}",
        receipt.message,
        beyond(&receipt.remote)
    )];
    lines.extend(
        receipt
            .deliveries
            .iter()
            .map(|delivery| format!("  {}: {}", bus.display(&delivery.to), delivery.outcome)),
    );
    if !receipt.unreached.is_empty() {
        lines.push(format!(
            "  nobody here has the name {}",
            receipt.unreached.join(", ")
        ));
    }
    lines.join("\n")
}

pub(super) fn offers(offers: &[(ServiceRecord, bool)]) -> String {
    let rows: Vec<_> = offers
        .iter()
        .map(|(service, is_exposed)| {
            let state = if *is_exposed { "exposed" } else { "hidden" };
            [
                service.name.to_string(),
                state.into(),
                service.description.to_string(),
            ]
        })
        .collect();
    or(table(&rows), "this node provides no services")
}

pub(super) fn services(bus: &ChannelBus, services: &[ServiceRecord]) -> String {
    let names = bus.nodes();
    let rows: Vec<_> = services
        .iter()
        .map(|service| {
            let node = if service.node == bus.node() {
                "this node".to_owned()
            } else {
                names
                    .iter()
                    .find(|(node, ..)| *node == service.node)
                    .map_or_else(|| service.node.to_string(), |(_, name, _)| name.to_string())
            };
            [
                service.name.to_string(),
                node,
                service.description.to_string(),
            ]
        })
        .collect();
    or(table(&rows), "no service matches")
}

/// The name of a node, or its ID if it has none, like the control plane itself.
fn known_as(status: &ControlPlaneStatus, node: &NodeId) -> String {
    status
        .nodes
        .iter()
        .find(|entry| entry.node == *node)
        .map_or_else(|| node.to_string(), |entry| entry.name.to_string())
}

/// The rules, nodes and invitations that a control plane knows.
pub fn policy_text(status: &ControlPlaneStatus) -> String {
    let policy = &status.policy;
    let rules: Vec<_> = policy
        .rules
        .iter()
        .map(|entry| [entry.id.to_string(), entry.rule.to_string()])
        .collect();
    let nodes: Vec<_> = status
        .nodes
        .iter()
        .map(|entry| {
            let state = if entry.is_revoked { "revoked" } else { "" };
            [
                entry.name.to_string(),
                entry.node.to_string(),
                format!("registered by {}", known_as(status, &entry.registered_by)),
                state.into(),
            ]
        })
        .collect();
    let invitations: Vec<_> = status
        .invitations
        .iter()
        .map(|invite| {
            [
                invite.id.to_string(),
                invite
                    .name
                    .as_ref()
                    .map_or_else(|| "(any name)".to_owned(), ToString::to_string),
                invite.issuer.to_string(),
                invite.expires_at_ms.to_string(),
            ]
        })
        .collect();
    format!(
        "policy {}, epoch {}, revocation epoch {}\n\nrules\n{}\n\nnodes\n{}\n\nopen invitations (expiry in Unix milliseconds)\n{}",
        policy.revision,
        policy.policy_epoch,
        policy.revocation_epoch,
        or(table(&rules), "  none, so nothing is allowed"),
        or(table(&nodes), "  none"),
        or(table(&invitations), "  none"),
    )
}

pub(super) fn admin_reply(reply: &AdminReply) -> String {
    match reply {
        AdminReply::Done => "done".into(),
        AdminReply::RuleAdded(rule) => format!("rule {rule} is in force"),
        AdminReply::Revoked(node) if node.is_revoked => {
            format!("{} ({}) is shut out for ever", node.name, node.node)
        }
        AdminReply::Revoked(node) => {
            format!("{} ({}) needs a new credential", node.name, node.node)
        }
        AdminReply::PolicyEpoch(epoch) => format!("epoch {epoch}: all nodes need new credentials"),
        AdminReply::Invited(invite) => format!(
            "This invitation works once. Whoever has it can join as the new node:\n{}",
            invite.reveal()
        ),
        AdminReply::Status(status) => policy_text(status),
    }
}
