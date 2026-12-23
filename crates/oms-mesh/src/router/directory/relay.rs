//! Passing envelopes and their answers on.

use std::{collections::btree_map::Entry, sync::Arc};

use super::Directory;
use crate::{
    address::ChannelName,
    caps::MeshCap,
    error::{ErrorCode, MeshError},
    identity::NodeId,
    policy::{Access, Target},
    protocol::{
        ChannelEvent, EnvelopeBody, EnvelopeTarget, Frame, OpenedEnvelope, RelayEnvelope,
        RelayReply,
    },
    roster::{ChannelRecord, MAX_CHANNELS},
};

/// Most envelopes of one node that wait for an answer.
const MAX_PENDING: usize = 256;
/// Most channel events that are kept for a node until it has renewed its credential.
const MAX_HELD: usize = 256;

/// The answer to an envelope that has not arrived yet.
#[derive(Debug)]
pub(super) struct PendingReply {
    /// The only node that may answer.
    pub(super) to: NodeId,
    pub(super) expires_at_ms: u64,
}

/// A channel event for a node whose credential is out of date.
#[derive(Debug, Clone)]
pub(super) struct Held {
    channel: ChannelName,
    audience: Audience,
    frame: Arc<[u8]>,
}

/// Which nodes a channel event is for. All of them also have to be allowed to use the channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Audience {
    /// Nodes with a member in the channel.
    Members,
    /// All nodes, because a member can only join a channel that its node knows.
    Everyone,
    /// The event changes nothing.
    Nobody,
}

impl Directory {
    /// Passes an envelope on if the policy allows its sender to do what it asks for. `opened` is the
    /// result of checking its signatures.
    pub(in crate::router) fn relay(
        &mut self,
        node: NodeId,
        generation: u64,
        envelope: Box<RelayEnvelope>,
        opened: Result<OpenedEnvelope, MeshError>,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        let peer = self.peer(node, generation)?;
        let header = &envelope.header;
        // The number identifies the request, so it has to be from this run of this node.
        if header.from.node != node || header.session != peer.session {
            return Err(MeshError::malformed(
                "envelope",
                "it was not made by this run of the node",
            ));
        }
        let seq = header.seq;
        let passed = opened.and_then(|opened| self.pass(node, envelope, &opened, now_ms));
        match passed {
            // The receiving node answers.
            Ok(Passed::ToNode) => self.remove_overrun(),
            Ok(Passed::ToChannel) => self.answer(node, seq, Ok(())),
            Err(error) => self.answer(node, seq, Err(error)),
        }
        Ok(())
    }

    fn pass(
        &mut self,
        node: NodeId,
        envelope: Box<RelayEnvelope>,
        opened: &OpenedEnvelope,
        now_ms: u64,
    ) -> Result<Passed, MeshError> {
        let header = &opened.header;
        self.policy.authorize(
            &opened.token,
            &Access {
                member: Some(&header.from.member),
                target: &header.to.policy_target(),
                caps: opened.body.capability(),
                task: None,
            },
            now_ms,
        )?;
        let to = match &header.to {
            EnvelopeTarget::Channel(channel) => {
                let audience = self.note_event(opened, channel, now_ms)?;
                let channel = channel.clone();
                let frame = Frame::RelayEnvelope(envelope).encode()?.into();
                self.publish(node, channel, audience, frame, now_ms);
                return Ok(Passed::ToChannel);
            }
            EnvelopeTarget::Member(member) => member.node,
            EnvelopeTarget::Service { node, service } => {
                let is_offered = self
                    .peers
                    .get(node)
                    .is_some_and(|peer| peer.services.contains_key(service));
                let target = Target::Service(service.clone());
                if !is_offered || !self.permits(node, &target, MeshCap::EXPOSE_SERVICE, now_ms) {
                    return Err(MeshError::not_found("service", service));
                }
                *node
            }
        };
        if to == node {
            return Err(MeshError::malformed(
                "envelope",
                "it goes to the node that it comes from",
            ));
        }
        if !self.peers.contains_key(&to) {
            return Err(MeshError::NotFound {
                what: "connected node",
                name: to.to_string(),
            });
        }
        let origin = self.peers.get_mut(&node).ok_or(MeshError::Closed)?;
        if origin.pending.len() >= MAX_PENDING {
            return Err(MeshError::Busy("the router".into()));
        }
        let Entry::Vacant(slot) = origin.pending.entry(header.seq) else {
            return Err(MeshError::malformed(
                "envelope",
                "its number was used already",
            ));
        };
        let deadline = u64::try_from(opened.body.deadline().as_millis()).unwrap_or(u64::MAX);
        slot.insert(PendingReply {
            to,
            expires_at_ms: now_ms.saturating_add(deadline),
        });
        let frame = Frame::RelayEnvelope(envelope).encode()?;
        self.send_encoded(to, frame.into());
        Ok(Passed::ToNode)
    }

    /// Forgets the oldest archived channel if there is no room for one more.
    fn make_room_for_channel(&mut self) -> Result<(), MeshError> {
        if self.channels.len() >= MAX_CHANNELS {
            let oldest = ChannelRecord::oldest_archived(self.channels.values()).ok_or(
                MeshError::LimitReached {
                    what: "channels",
                    limit: MAX_CHANNELS,
                },
            )?;
            self.channels.remove(&oldest);
        }
        Ok(())
    }

    /// Brings the list of channels up to date and finds out who has to know about an event.
    fn note_event(
        &mut self,
        opened: &OpenedEnvelope,
        name: &ChannelName,
        now_ms: u64,
    ) -> Result<Audience, MeshError> {
        let EnvelopeBody::ChannelEvent(event) = &opened.body else {
            return Err(MeshError::malformed("envelope", "it is no channel event"));
        };
        match (event, self.channels.get_mut(name)) {
            (ChannelEvent::Create { .. }, Some(_)) => Ok(Audience::Nobody),
            (ChannelEvent::Create { topic, created_by }, None) => {
                self.make_room_for_channel()?;
                let channel = ChannelRecord {
                    name: name.clone(),
                    topic: topic.clone(),
                    created_by: created_by.clone(),
                    created_at_ms: now_ms,
                    archived: false,
                };
                self.channels.insert(name.clone(), channel);
                Ok(Audience::Everyone)
            }
            (_, None) => Err(MeshError::not_found("channel", name)),
            (_, Some(channel)) if channel.archived => Err(MeshError::Archived(name.clone())),
            (ChannelEvent::Post(_), Some(_)) => Ok(Audience::Members),
            (ChannelEvent::Topic { topic }, Some(channel)) => {
                channel.topic = topic.clone();
                Ok(Audience::Everyone)
            }
            (ChannelEvent::Archive, Some(channel)) => {
                if *name == ChannelName::main() {
                    return Err(MeshError::invalid(
                        "channel",
                        format!("{name} cannot be archived"),
                    ));
                }
                if channel.created_by != opened.header.from {
                    self.policy.authorize(
                        &opened.token,
                        &Access {
                            member: Some(&opened.header.from.member),
                            target: &Target::Policy,
                            caps: MeshCap::ADMIN_POLICY,
                            task: None,
                        },
                        now_ms,
                    )?;
                }
                channel.archived = true;
                Ok(Audience::Everyone)
            }
        }
    }

    fn publish(
        &mut self,
        from: NodeId,
        channel: ChannelName,
        audience: Audience,
        frame: Arc<[u8]>,
        now_ms: u64,
    ) {
        if audience == Audience::Nobody {
            return;
        }
        let event = Held {
            channel,
            audience,
            frame,
        };
        for node in self.connected_nodes() {
            if node != from {
                self.pass_event(node, event.clone(), now_ms);
            }
        }
    }

    /// Passes a channel event on to one node, or keeps it until the node has a valid credential.
    pub(super) fn pass_event(&mut self, node: NodeId, event: Held, now_ms: u64) {
        let target = Target::Channel(event.channel.clone());
        let allowed = self.authorize(&node, &target, MeshCap::SEND_A2A, now_ms);
        let Some(peer) = self.peers.get_mut(&node) else {
            return;
        };
        match allowed {
            Ok(()) => {
                let has_member = peer.members.values().any(|member| {
                    !member.state.has_ended() && member.channels.contains(&event.channel)
                });
                if has_member || event.audience == Audience::Everyone {
                    self.send_encoded(node, event.frame);
                }
            }
            Err(error) if error.code() == ErrorCode::StaleCredential => {
                peer.stale_since_ms.get_or_insert(now_ms);
                if peer.held.len() < MAX_HELD {
                    peer.held.push(event);
                } else {
                    self.overrun.insert(node);
                }
            }
            Err(_) => {}
        }
    }

    /// Passes an answer on to the node that asked. An answer that nobody waits for is dropped.
    pub(in crate::router) fn pass_reply(
        &mut self,
        node: NodeId,
        generation: u64,
        reply: Box<RelayReply>,
    ) -> Result<(), MeshError> {
        self.peer(node, generation)?;
        // Refuse a forged or malformed reply at the peer that sent it. The origin must stay
        // connected and keep waiting for a valid answer from this node.
        reply.open(node)?;
        let request = reply.request;
        let is_awaited = self.peers.get_mut(&request.node).is_some_and(|origin| {
            let is_asked = origin.session == request.session
                && origin
                    .pending
                    .get(&request.seq)
                    .is_some_and(|pending| pending.to == node);
            is_asked && origin.pending.remove(&request.seq).is_some()
        });
        if is_awaited {
            self.send(request.node, &Frame::RelayReply(reply));
            self.remove_overrun();
        }
        Ok(())
    }
}

enum Passed {
    ToNode,
    ToChannel,
}
