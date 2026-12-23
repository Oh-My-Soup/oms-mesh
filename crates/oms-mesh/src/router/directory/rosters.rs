//! Which node learns about which members, and waits that cannot end.

use std::collections::{BTreeMap, BTreeSet};

use super::{Directory, Peer};
use crate::{
    address::{ChannelName, MemberAddress, MemberId},
    caps::MeshCap,
    error::MeshError,
    identity::NodeId,
    policy::Target,
    protocol::{Frame, RosterSync, WaitRefusal},
    roster::{MAX_CHANNELS_PER_MEMBER, MAX_MEMBERS_PER_NODE, MemberRecord},
    waiting::{LEFT_OUT, WaitView},
};

/// Stands for a member that the reader must not know about.
const HIDDEN: &str = "a hidden member";

impl Directory {
    fn sees(&self, viewer: &NodeId, member: MemberAddress, now_ms: u64) -> bool {
        self.permits(viewer, &Target::Member(member), MeshCap::DISCOVER, now_ms)
    }

    /// What a node may know about a member of another node.
    fn record_for(
        &self,
        viewer: &NodeId,
        record: &MemberRecord,
        now_ms: u64,
    ) -> Option<MemberRecord> {
        let knows = |member: &MemberAddress| {
            member.node == *viewer || self.sees(viewer, member.clone(), now_ms)
        };
        let uses = |channel: &ChannelName| {
            let target = Target::Channel(channel.clone());
            self.permits(viewer, &target, MeshCap::SEND_A2A, now_ms)
        };
        knows(&record.address()).then(|| record.shown_to(knows, uses))
    }

    fn visible_members(&self, viewer: &NodeId, node: &Peer, now_ms: u64) -> Vec<MemberRecord> {
        node.members
            .values()
            .filter_map(|record| self.record_for(viewer, record, now_ms))
            .collect()
    }

    /// Tells a node about the members of all others, and which nodes it does not see any more.
    pub(super) fn show_rosters(&mut self, viewer: NodeId, now_ms: u64) {
        let known = match self.peers.get_mut(&viewer) {
            Some(peer) => std::mem::take(&mut peer.shown),
            None => return,
        };
        let mut shown = BTreeSet::new();
        let mut frames = Vec::new();
        for (node, peer) in self.peers.iter().filter(|(node, _)| **node != viewer) {
            let members = self.visible_members(&viewer, peer, now_ms);
            if members.is_empty() && !known.contains(node) {
                continue;
            }
            let left = members.is_empty();
            if !left {
                shown.insert(*node);
            }
            frames.push(RosterSync {
                node: peer.certificate.clone(),
                session: peer.session,
                complete: true,
                members,
                removed: Vec::new(),
                left,
            });
        }
        if let Some(peer) = self.peers.get_mut(&viewer) {
            peer.shown = shown;
        }
        for sync in frames {
            self.send(viewer, &Frame::RosterSync(Box::new(sync)));
        }
    }

    /// Tells everybody who knows a node that it is gone.
    pub(super) fn hide_roster(&mut self, gone: &Peer) {
        let node = gone.certificate.node;
        let sync = RosterSync {
            node: gone.certificate.clone(),
            session: gone.session,
            complete: true,
            members: Vec::new(),
            removed: Vec::new(),
            left: true,
        };
        let frame = Frame::RosterSync(Box::new(sync));
        for viewer in self.connected_nodes() {
            let knew = self
                .peers
                .get_mut(&viewer)
                .is_some_and(|peer| peer.shown.remove(&node));
            if knew {
                self.send(viewer, &frame);
            }
        }
    }

    /// Takes over what a node reports about its members, and passes the changes on.
    pub(in crate::router) fn update_roster(
        &mut self,
        node: NodeId,
        generation: u64,
        sync: RosterSync,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        let peer = self.peer(node, generation)?;
        let mut members = if sync.complete {
            BTreeMap::new()
        } else {
            peer.members.clone()
        };
        for member in &sync.removed {
            members.remove(member);
        }
        for record in sync.members {
            if record.node_id != node {
                return Err(MeshError::malformed(
                    "roster",
                    "it contains a member of another node",
                ));
            }
            if record.channels.len() > MAX_CHANNELS_PER_MEMBER {
                return Err(MeshError::LimitReached {
                    what: "channels of one member",
                    limit: MAX_CHANNELS_PER_MEMBER,
                });
            }
            members.insert(record.member_id.clone(), record);
        }
        if members.len() > MAX_MEMBERS_PER_NODE {
            return Err(MeshError::LimitReached {
                what: "members on one node",
                limit: MAX_MEMBERS_PER_NODE,
            });
        }
        let changed: Vec<_> = members
            .values()
            .filter(|record| peer.members.get(&record.member_id) != Some(*record))
            .cloned()
            .collect();
        let removed: Vec<_> = peer
            .members
            .keys()
            .filter(|member| !members.contains_key(*member))
            .cloned()
            .collect();
        peer.members = members;
        self.announce(node, &changed, &removed, now_ms);
        self.remove_overrun();
        Ok(())
    }

    fn announce(
        &mut self,
        node: NodeId,
        changed: &[MemberRecord],
        removed: &[MemberId],
        now_ms: u64,
    ) {
        let Some(peer) = self.peers.get(&node) else {
            return;
        };
        let (certificate, session) = (peer.certificate.clone(), peer.session);
        for viewer in self.connected_nodes() {
            if viewer == node {
                continue;
            }
            let members: Vec<_> = changed
                .iter()
                .filter_map(|record| self.record_for(&viewer, record, now_ms))
                .collect();
            let removed: Vec<_> = removed
                .iter()
                .filter(|member| {
                    self.sees(&viewer, MemberAddress::new(node, (*member).clone()), now_ms)
                })
                .cloned()
                .collect();
            if members.is_empty() && removed.is_empty() {
                continue;
            }
            if let Some(peer) = self.peers.get_mut(&viewer) {
                peer.shown.insert(node);
            }
            let sync = RosterSync {
                node: certificate.clone(),
                session,
                complete: false,
                members,
                removed,
                left: false,
            };
            self.send(viewer, &Frame::RosterSync(Box::new(sync)));
        }
    }

    /// Ends waits that no node can judge on its own, because it does not see all members.
    ///
    /// A message that ends such a wait can be on its way. A wait therefore has to look hopeless at
    /// two checks in a row.
    pub(super) fn check_waits(&mut self, now_ms: u64) {
        let records = self.peers.values().flat_map(|peer| peer.members.values());
        let hopeless = WaitView::complete(records).hopeless();
        let suspects = std::mem::take(&mut self.suspects);
        for (address, error) in hopeless {
            let waits_since = self
                .peers
                .get(&address.node)
                .and_then(|peer| peer.members.get(&address.member))
                .map_or(0, |record| record.updated_at_ms);
            if suspects.get(&address) != Some(&waits_since) {
                self.suspects.insert(address, waits_since);
                continue;
            }
            let refusal = match WaitRefusal::of(&error) {
                Some(WaitRefusal::Cycle(cycle)) => WaitRefusal::Cycle(
                    cycle
                        .into_iter()
                        .map(|member| self.name_for(&address.node, member, now_ms))
                        .collect(),
                ),
                // The waiting node named this member itself.
                Some(other) => other,
                None => continue,
            };
            let frame = Frame::WaitRefused {
                member: address.member,
                updated_at_ms: waits_since,
                refusal,
            };
            self.send(address.node, &frame);
        }
    }

    fn name_for(&self, viewer: &NodeId, member: String, now_ms: u64) -> String {
        let is_known = member
            .parse::<MemberAddress>()
            .is_ok_and(|address| address.node == *viewer || self.sees(viewer, address, now_ms));
        if is_known || member == LEFT_OUT {
            member
        } else {
            HIDDEN.to_owned()
        }
    }
}
