//! Carries out commands.

use serde::Serialize;
use serde_json::{Value, json};

use super::{CommandOutput, MeshCommand, help, render};
use crate::{
    address::{AGENT_SCHEME, MemberId, MemberRef, NodeRef},
    caps::MeshCap,
    channels::{ChannelBus, ChannelChange, OutgoingMessage, SpawnRequest, Unread, WaitRequest},
    control_plane::{AdminCommand, AdminReply, ControlPlaneStatus, Grant, InviteOptions},
    error::MeshError,
    identity::NodeId,
    node::MeshNode,
    policy::{PolicyRule, RuleEffect, SubjectPattern, Target, TargetPattern},
    protocol::ServiceResponse,
    token::{Attenuation, MeshToken},
};

fn output(text: impl Into<String>, data: &impl Serialize) -> Result<CommandOutput, MeshError> {
    Ok(CommandOutput {
        text: text.into(),
        data: serde_json::to_value(data).map_err(|error| MeshError::malformed("result", &error))?,
    })
}

fn unexpected() -> MeshError {
    MeshError::malformed("answer", "it does not fit the command")
}

/// Finds nodes by the names that the control plane gave them, also those that are not connected.
struct Names<'a> {
    bus: &'a ChannelBus,
    registry: Option<&'a ControlPlaneStatus>,
    viewer: Option<&'a MemberId>,
}

impl Names<'_> {
    fn node(&self, node: &NodeRef) -> Result<NodeId, MeshError> {
        let registered = self.registry.and_then(|registry| {
            registry
                .nodes
                .iter()
                .filter(|entry| matches!(node, NodeRef::Name(name) if *name == entry.name))
                .min_by_key(|entry| entry.is_revoked)
        });
        match registered {
            Some(entry) => Ok(entry.node),
            None => match self.viewer {
                Some(viewer) => self.bus.resolve_node_for_now(viewer, node),
                None => self.bus.resolve_node(node),
            },
        }
    }

    fn subject(&self, text: &str) -> Result<SubjectPattern, MeshError> {
        if text == "*" {
            return Ok(SubjectPattern::Any);
        }
        if text.starts_with(AGENT_SCHEME) || text.contains('/') {
            let member: MemberRef = text.parse()?;
            let node = match &member.node {
                Some(node) => self.node(node)?,
                None => self.bus.node(),
            };
            let address = crate::address::MemberAddress::new(node, member.member);
            return Ok(SubjectPattern::Member(address));
        }
        self.node(&text.parse()?).map(SubjectPattern::Node)
    }

    /// Reads a pattern in which a node can stand with its name.
    fn target(&self, text: &str) -> Result<TargetPattern, MeshError> {
        let named = text
            .strip_prefix(AGENT_SCHEME)
            .and_then(|rest| rest.split_once('/'));
        match named {
            Some((node, member)) => {
                let node = self.node(&node.parse()?)?;
                format!("{AGENT_SCHEME}{}/{member}", node.to_hex()).parse()
            }
            None => text.parse(),
        }
    }

    /// Reads several patterns. None at all means everything.
    fn scope(&self, texts: &[String]) -> Result<Vec<TargetPattern>, MeshError> {
        if texts.is_empty() {
            return Ok(vec![TargetPattern::Any]);
        }
        texts.iter().map(|text| self.target(text)).collect()
    }
}

impl MeshNode {
    /// Carries out a command for a member of this node.
    pub async fn execute(
        &self,
        by: &MemberId,
        command: MeshCommand,
    ) -> Result<CommandOutput, MeshError> {
        match command {
            MeshCommand::Help => output(help(), &Value::Null),
            MeshCommand::Status => self.show_status(by).await,
            MeshCommand::Peers => {
                let nodes = self.bus().visible_nodes(by).await?;
                let data: Vec<_> = nodes
                    .iter()
                    .map(|(node, name, members)| {
                        json!({"node": node, "name": name, "members": members})
                    })
                    .collect();
                output(render::peers(&nodes), &data)
            }
            command @ (MeshCommand::Spawn { .. }
            | MeshCommand::Steer { .. }
            | MeshCommand::Kill { .. }) => self.control_workers(by, command).await,
            command @ (MeshCommand::CreateChannel { .. }
            | MeshCommand::ListChannels
            | MeshCommand::JoinChannel(_)
            | MeshCommand::LeaveChannel(_)
            | MeshCommand::ArchiveChannel(_)
            | MeshCommand::SetTopic { .. }) => self.change_channels(by, command).await,
            command @ (MeshCommand::Post { .. }
            | MeshCommand::Read { .. }
            | MeshCommand::Wait { .. }) => self.talk(by, command).await,
            command @ (MeshCommand::Expose(_)
            | MeshCommand::Withdraw(_)
            | MeshCommand::Discover(_)
            | MeshCommand::Call { .. }) => self.use_services(by, command).await,
            command @ (MeshCommand::ShowPolicy
            | MeshCommand::AddRule { .. }
            | MeshCommand::RemoveRule(_)
            | MeshCommand::Revoke { .. }
            | MeshCommand::WithdrawInvite(_)
            | MeshCommand::BumpPolicyEpoch) => self.change_policy(by, command).await,
            command @ (MeshCommand::ShowToken
            | MeshCommand::InspectToken(_)
            | MeshCommand::Invite { .. }
            | MeshCommand::RegisterNode { .. }
            | MeshCommand::Delegate { .. }) => self.handle_tokens(by, command).await,
        }
    }

    async fn show_status(&self, by: &MemberId) -> Result<CommandOutput, MeshError> {
        let bus = self.bus();
        let status = self.status();
        let members = bus.visible_members(by).await?;
        let channels = bus.visible_channels(by).await?;
        let data = json!({
            "node": status.node,
            "name": status.name,
            "router": status.router,
            "policy_revision": status.policy_revision,
            "policy_epoch": status.policy_epoch,
            "credential_expires_at_ms": status.credential_expires_at_ms,
            "members": members,
            "channels": channels,
        });
        output(render::status(bus, &status, &members, &channels), &data)
    }

    async fn control_workers(
        &self,
        by: &MemberId,
        command: MeshCommand,
    ) -> Result<CommandOutput, MeshError> {
        let bus = self.bus();
        let (address, what) = match command {
            MeshCommand::Spawn {
                member,
                role,
                model,
                task,
                channels,
                caps,
            } => {
                let request = SpawnRequest {
                    member,
                    role,
                    model,
                    task,
                    channels,
                    capabilities: caps,
                };
                (bus.spawn(by, request).await?, "has started")
            }
            MeshCommand::Steer { member, note } => {
                (bus.steer(by, &member, note).await?, "has the instruction")
            }
            MeshCommand::Kill { member, reason } => {
                (bus.kill(by, &member, reason).await?, "has ended")
            }
            _ => return Err(unexpected()),
        };
        output(
            format!("{} {what}", bus.display(&address)),
            &json!({"member": address}),
        )
    }

    async fn change_channels(
        &self,
        by: &MemberId,
        command: MeshCommand,
    ) -> Result<CommandOutput, MeshError> {
        let bus = self.bus();
        let changed = |what: &str, change: ChannelChange| {
            let text = format!(
                "{} {what}{}",
                change.channel.name,
                render::beyond(&change.remote)
            );
            output(text, &change)
        };
        match command {
            MeshCommand::ListChannels => {
                let channels = bus.visible_channels(by).await?;
                output(render::channels(&channels), &channels)
            }
            MeshCommand::CreateChannel { name, topic } => {
                changed("is open", bus.create_channel(by, name, topic).await?)
            }
            MeshCommand::ArchiveChannel(name) => {
                changed("is archived", bus.archive_channel(by, &name).await?)
            }
            MeshCommand::SetTopic { name, topic } => {
                changed("has a new topic", bus.set_topic(by, &name, topic).await?)
            }
            MeshCommand::JoinChannel(name) => {
                bus.await_credential(by).await?;
                let is_new = bus.join(by, &name)?;
                let text = if is_new { "joined" } else { "was already in" };
                output(format!("{by} {text} {name}"), &json!({"changed": is_new}))
            }
            MeshCommand::LeaveChannel(name) => {
                let was_in = bus.part(by, &name)?;
                let text = if was_in { "left" } else { "was not in" };
                output(format!("{by} {text} {name}"), &json!({"changed": was_in}))
            }
            _ => Err(unexpected()),
        }
    }

    async fn talk(&self, by: &MemberId, command: MeshCommand) -> Result<CommandOutput, MeshError> {
        let bus = self.bus();
        match command {
            MeshCommand::Post {
                to,
                text,
                reply_to,
                progress,
            } => {
                let message = OutgoingMessage {
                    to,
                    body: text,
                    reply_to,
                    progress,
                };
                let receipt = bus.send(by, message).await?;
                output(render::receipt(bus, &receipt), &receipt)
            }
            MeshCommand::Read {
                channel: Some(channel),
                since,
                limit,
            } => {
                let target = Target::Channel(channel.clone());
                bus.check(by, &target, MeshCap::SEND_A2A).await?;
                let page = bus.read(&channel, since, limit).await?;
                output(render::page(bus, &page), &page)
            }
            MeshCommand::Read { channel: None, .. } => {
                let Unread { messages, missed } = bus.take_unread(by)?;
                let text = render::unread(bus, &messages, missed);
                output(text, &json!({"messages": messages, "missed": missed}))
            }
            MeshCommand::Wait {
                from,
                channel,
                timeout,
            } => {
                let from = match from {
                    Some(member) => Some(bus.resolve_for_wait(by, &member).await?),
                    None => None,
                };
                let request = WaitRequest {
                    from,
                    channel,
                    timeout,
                    independent: false,
                };
                let message = bus.wait(by, request).await?;
                let text = match &message {
                    Some(message) => render::message_text(bus, message),
                    None => "no message has arrived in this time".into(),
                };
                output(text, &json!({"message": message}))
            }
            _ => Err(unexpected()),
        }
    }

    async fn use_services(
        &self,
        by: &MemberId,
        command: MeshCommand,
    ) -> Result<CommandOutput, MeshError> {
        match command {
            MeshCommand::Expose(None) => {
                let offers = self.offers_for(by)?;
                output(render::offers(&offers), &offers)
            }
            MeshCommand::Expose(Some(service)) => {
                self.expose(by, &service).await?;
                output(
                    format!("{service} is exposed"),
                    &json!({"service": service}),
                )
            }
            MeshCommand::Withdraw(service) => {
                self.withdraw(by, &service).await?;
                output(format!("{service} is hidden"), &json!({"service": service}))
            }
            MeshCommand::Discover(pattern) => {
                let services = self.discover(by, pattern.parse()?).await?;
                output(render::services(self.bus(), &services), &services)
            }
            MeshCommand::Call {
                service,
                node,
                operation,
                payload,
            } => {
                let response = self
                    .call(by, node.as_ref(), &service, operation, payload)
                    .await?;
                let text = match &response {
                    ServiceResponse::Result(Value::String(text)) => text.clone(),
                    ServiceResponse::Result(value) => format!("{value:#}"),
                    ServiceResponse::Failed(reason) => format!("{service} failed: {reason}"),
                };
                output(text, &response)
            }
            _ => Err(unexpected()),
        }
    }

    async fn registry(&self, by: &MemberId) -> Result<ControlPlaneStatus, MeshError> {
        match self.admin(by, AdminCommand::Status).await? {
            AdminReply::Status(status) => Ok(status),
            _ => Err(unexpected()),
        }
    }

    async fn change_policy(
        &self,
        by: &MemberId,
        command: MeshCommand,
    ) -> Result<CommandOutput, MeshError> {
        let command = match command {
            MeshCommand::ShowPolicy => {
                let registry = self.registry(by).await?;
                return output(render::policy_text(&registry), &registry);
            }
            MeshCommand::AddRule {
                effect,
                subject,
                caps,
                target,
            } => {
                let registry = self.registry(by).await?;
                let names = Names {
                    bus: self.bus(),
                    registry: Some(&registry),
                    viewer: Some(by),
                };
                let (subject, target) = (names.subject(&subject)?, names.target(&target)?);
                AdminCommand::AddRule(match effect {
                    RuleEffect::Allow => PolicyRule::allow(subject, target, caps),
                    RuleEffect::Deny => PolicyRule::deny(subject, target, caps),
                })
            }
            MeshCommand::RemoveRule(rule) => AdminCommand::RemoveRule(rule),
            MeshCommand::Revoke {
                node,
                only_credentials: true,
            } => AdminCommand::RevokeCredentials(node),
            MeshCommand::Revoke { node, .. } => AdminCommand::RevokeNode(node),
            MeshCommand::WithdrawInvite(id) => AdminCommand::WithdrawInvite(id),
            MeshCommand::BumpPolicyEpoch => AdminCommand::BumpPolicyEpoch,
            _ => return Err(unexpected()),
        };
        let reply = self.admin(by, command).await?;
        output(render::admin_reply(&reply), &reply)
    }

    async fn handle_tokens(
        &self,
        by: &MemberId,
        command: MeshCommand,
    ) -> Result<CommandOutput, MeshError> {
        let command = match command {
            MeshCommand::ShowToken => {
                let token = self.credential_of(by);
                return output(token.to_string(), &token.grant());
            }
            MeshCommand::InspectToken(token) => {
                return output(self.explain(&token), &token.grant());
            }
            MeshCommand::Delegate {
                to,
                caps,
                scope,
                lifetime,
            } => {
                self.bus().await_credential(by).await?;
                let names = Names {
                    bus: self.bus(),
                    registry: None,
                    viewer: Some(by),
                };
                let own_end = self.credential_of(by).not_after_ms();
                let lifetime_ms = u64::try_from(lifetime.as_millis()).unwrap_or(u64::MAX);
                let rights = Attenuation {
                    delegate: to,
                    agent: None,
                    caps,
                    scope: names.scope(&scope)?,
                    not_after_ms: own_end.min(self.bus().now_ms().saturating_add(lifetime_ms)),
                };
                let token = self.delegate(by, rights)?.encode()?;
                return output(token.clone(), &json!({"token": token}));
            }
            MeshCommand::Invite {
                name,
                caps,
                scope,
                lifetime,
            } => {
                let grants = if caps.is_empty() {
                    Vec::new()
                } else {
                    let registry = self.registry(by).await?;
                    let names = Names {
                        bus: self.bus(),
                        registry: Some(&registry),
                        viewer: Some(by),
                    };
                    names
                        .scope(&scope)?
                        .into_iter()
                        .map(|target| Grant { target, caps })
                        .collect()
                };
                AdminCommand::Invite(InviteOptions {
                    name,
                    lifetime_ms: u64::try_from(lifetime.as_millis())
                        .map_err(|_| MeshError::invalid("minutes", "it is too long"))?,
                    grants,
                })
            }
            MeshCommand::RegisterNode { node, name } => AdminCommand::RegisterNode { node, name },
            _ => return Err(unexpected()),
        };
        let reply = self.admin(by, command).await?;
        output(render::admin_reply(&reply), &reply)
    }

    fn explain(&self, token: &MeshToken) -> String {
        let verdict = match token.verify(&self.trust_root()) {
            Ok(_) => "the signatures are valid in this mesh".to_owned(),
            Err(error) => format!("this mesh refuses it: {error}"),
        };
        format!("{token}\n{verdict}")
    }
}
