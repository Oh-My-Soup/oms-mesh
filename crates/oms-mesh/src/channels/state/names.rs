//! Finding members and nodes by name, and formatting addresses for people.

use super::BusState;
use crate::{
    address::{MemberAddress, MemberId, MemberRef, NodeRef},
    channels::message::same_name,
    error::MeshError,
    identity::NodeId,
    roster::MemberRecord,
};

impl BusState {
    /// Finds the member that a person or a model means, however they write its name.
    ///
    /// A name without a node always means this node. It never reaches somebody who has the same name
    /// elsewhere, but the error mentions them.
    pub(in crate::channels) fn resolve(
        &self,
        member: &MemberRef,
    ) -> Result<MemberAddress, MeshError> {
        let node = self.resolve_node(member.node.as_ref())?;
        if node != self.node {
            let known = self
                .remote
                .get(&node)
                .and_then(|node| find_name(node.members.values(), &member.member));
            // The policy can hide a member that is there. Its node knows better.
            let id = known.unwrap_or(&member.member);
            return Ok(MemberAddress::new(node, id.clone()));
        }
        let own = self.members.values().map(|member| &member.record);
        if let Some(id) = find_name(own, &member.member) {
            return Ok(MemberAddress::new(node, id.clone()));
        }
        let elsewhere: Vec<_> = self
            .remote
            .values()
            .filter(|node| node.members.keys().any(|id| same_name(id, &member.member)))
            .map(|node| format!("{}/{}", node.name, member.member))
            .collect();
        let name = if elsewhere.is_empty() {
            member.member.to_string()
        } else {
            format!(
                "{}` on this node, only `{}",
                member.member,
                elsewhere.join("`, `")
            )
        };
        Err(MeshError::NotFound {
            what: "member",
            name,
        })
    }

    /// Finds the member that a person or a model means, however they write its name, restricted to
    /// what `viewer` is permitted to `DISCOVER`.
    pub(in crate::channels) fn resolve_for(
        &self,
        viewer: &MemberId,
        member: &MemberRef,
        now_ms: u64,
    ) -> Result<MemberAddress, MeshError> {
        let node = self.resolve_node_for(viewer, member.node.as_ref(), now_ms)?;
        if node != self.node {
            let known = self.remote.get(&node).and_then(|remote| {
                let visible = remote
                    .members
                    .values()
                    .filter(|record| self.can_discover(viewer, &record.address(), now_ms));
                find_name(visible, &member.member)
            });
            // The policy can hide a member that is there. Its node knows better.
            let id = known.unwrap_or(&member.member);
            return Ok(MemberAddress::new(node, id.clone()));
        }
        let own = self
            .members
            .values()
            .map(|member| &member.record)
            .filter(|record| self.can_discover(viewer, &record.address(), now_ms));
        if let Some(id) = find_name(own, &member.member) {
            return Ok(MemberAddress::new(node, id.clone()));
        }
        Err(self.not_found_member_for(viewer, &member.member, now_ms))
    }

    /// Resolves a member name for `wait <member>`: anyone permitted to `DISCOVER` or `SEND_A2A`
    /// to the member (matching `post`) may resolve and wait for it; hidden remote node names and
    /// unauthorized targets fail with `NotFound` without leaking existence.
    pub(in crate::channels) fn resolve_for_wait(
        &self,
        viewer: &MemberId,
        member: &MemberRef,
        now_ms: u64,
    ) -> Result<MemberAddress, MeshError> {
        let candidate = self.target_for_auth(viewer, member, now_ms)?;
        if !self.can_wait_for(viewer, &candidate, now_ms) {
            return Err(self.not_found_member_for(viewer, &member.member, now_ms));
        }
        self.resolve_authorized(viewer, member, now_ms)
    }

    /// Resolves a local member after the caller has already been authorized to target it (for
    /// example with `SEND_A2A` without `DISCOVER`), keeping `elsewhere` hints filtered by what
    /// `viewer` may `DISCOVER`.
    pub(in crate::channels) fn resolve_authorized(
        &self,
        viewer: &MemberId,
        member: &MemberRef,
        now_ms: u64,
    ) -> Result<MemberAddress, MeshError> {
        let node = self.resolve_node_for(viewer, member.node.as_ref(), now_ms)?;
        if node != self.node {
            let known = self.remote.get(&node).and_then(|remote| {
                let visible = remote
                    .members
                    .values()
                    .filter(|record| self.can_discover(viewer, &record.address(), now_ms));
                find_name(visible, &member.member)
            });
            let id = known.unwrap_or(&member.member);
            return Ok(MemberAddress::new(node, id.clone()));
        }
        let own = self.members.values().map(|member| &member.record);
        if let Some(id) = find_name(own, &member.member) {
            return Ok(MemberAddress::new(node, id.clone()));
        }
        Err(self.not_found_member_for(viewer, &member.member, now_ms))
    }

    /// Resolves the target address to authorize before revealing whether a local member exists.
    /// Hidden remote node names still fail with `NotFound`.
    pub(in crate::channels) fn target_for_auth(
        &self,
        viewer: &MemberId,
        member: &MemberRef,
        now_ms: u64,
    ) -> Result<MemberAddress, MeshError> {
        let node = self.resolve_node_for(viewer, member.node.as_ref(), now_ms)?;
        if node != self.node {
            let known = self.remote.get(&node).and_then(|remote| {
                let visible = remote
                    .members
                    .values()
                    .filter(|record| self.can_discover(viewer, &record.address(), now_ms));
                find_name(visible, &member.member)
            });
            let id = known.unwrap_or(&member.member);
            return Ok(MemberAddress::new(node, id.clone()));
        }
        let own = self
            .members
            .values()
            .map(|member| &member.record)
            .filter(|record| self.can_discover(viewer, &record.address(), now_ms));
        let id = find_name(own, &member.member).unwrap_or(&member.member);
        Ok(MemberAddress::new(node, id.clone()))
    }

    fn not_found_member_for(&self, viewer: &MemberId, member: &MemberId, now_ms: u64) -> MeshError {
        let elsewhere: Vec<_> = self
            .remote
            .iter()
            .filter(|(remote_id, remote)| {
                self.can_discover_node(viewer, **remote_id, now_ms)
                    && remote.members.values().any(|record| {
                        same_name(&record.member_id, member)
                            && self.can_discover(viewer, &record.address(), now_ms)
                    })
            })
            .map(|(_, remote)| format!("{}/{}", remote.name, member))
            .collect();
        let name = if elsewhere.is_empty() {
            member.to_string()
        } else {
            format!("{member}` on this node, only `{}", elsewhere.join("`, `"))
        };
        MeshError::NotFound {
            what: "member",
            name,
        }
    }

    /// Finds a node by its name or ID, restricted to nodes that `viewer` may `DISCOVER`. Nothing
    /// means this node.
    pub(in crate::channels) fn resolve_node_for(
        &self,
        viewer: &MemberId,
        node: Option<&NodeRef>,
        now_ms: u64,
    ) -> Result<NodeId, MeshError> {
        match node {
            None => Ok(self.node),
            Some(NodeRef::Id(id)) => Ok(*id),
            Some(NodeRef::Name(name)) if self.node_name.as_ref() == Some(name) => Ok(self.node),
            Some(NodeRef::Name(name)) => self
                .remote
                .iter()
                .find(|(id, remote)| {
                    remote.name == *name && self.can_discover_node(viewer, **id, now_ms)
                })
                .map(|(id, _)| *id)
                .ok_or_else(|| MeshError::not_found("node", name)),
        }
    }

    /// Finds a node by its name or ID. Nothing means this node.
    pub(in crate::channels) fn resolve_node(
        &self,
        node: Option<&NodeRef>,
    ) -> Result<NodeId, MeshError> {
        match node {
            None => Ok(self.node),
            Some(NodeRef::Id(id)) => Ok(*id),
            Some(NodeRef::Name(name)) if self.node_name.as_ref() == Some(name) => Ok(self.node),
            Some(NodeRef::Name(name)) => self
                .remote
                .iter()
                .find(|(_, node)| node.name == *name)
                .map(|(id, _)| *id)
                .ok_or_else(|| MeshError::not_found("node", name)),
        }
    }

    /// The short form of an address, as people write it.
    pub(in crate::channels) fn display(&self, address: &MemberAddress) -> String {
        if address.node == self.node {
            return address.member.to_string();
        }
        match self.remote.get(&address.node) {
            Some(node) => format!("{}/{}", node.name, address.member),
            None => format!("{}…/{}", address.node.short(), address.member),
        }
    }
}

/// Finds the member with a name. One that has ended counts only if its name was not used again.
fn find_name<'a>(
    records: impl Iterator<Item = &'a MemberRecord>,
    name: &MemberId,
) -> Option<&'a MemberId> {
    records
        .filter(|record| same_name(&record.member_id, name))
        .min_by_key(|record| (record.state.has_ended(), record.member_id != *name))
        .map(|record| &record.member_id)
}
