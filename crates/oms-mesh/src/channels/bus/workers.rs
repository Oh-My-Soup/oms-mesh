//! Starting, steering and ending workers, on this node and on others.

use tokio::time::timeout;

use super::{ChannelBus, RemoteSpawn, SpawnRequest, WorkerRights, unexpected};
use crate::{
    address::{MemberAddress, MemberId, MemberRef, Recipient},
    caps::MeshCap,
    channels::{
        MemberSpec, OutgoingMessage, SteerNote,
        message::same_name,
        state::{MemberAuthority, MemberKey},
    },
    error::MeshError,
    policy::Target,
    protocol::{EnvelopeBody, EnvelopeTarget, ReplyBody, SteerMember, StopMember, WORK_DEADLINE},
    text::{Body, Label},
};

impl ChannelBus {
    /// Starts a worker and gives it its task. The result comes back to `by` as a message.
    pub async fn spawn(
        &self,
        by: &MemberId,
        request: SpawnRequest,
    ) -> Result<MemberAddress, MeshError> {
        let by = &self.key(by)?;
        self.with_member(by, |state, _| state.require(&by.id, request.capabilities))?;
        self.await_credential(&by.id).await?;
        let node = self.with_member(by, |state, now_ms| {
            state.resolve_node_for(&by.id, request.member.node.as_ref(), now_ms)
        })?;
        let worker = MemberAddress::new(node, request.member.member);
        let target = Target::Member(worker.clone());
        self.check_as(by, &target, MeshCap::SPAWN_WORKER).await?;
        if request.capabilities.contains(MeshCap::SEND_A2A) {
            for channel in &request.channels {
                self.check_as(by, &Target::Channel(channel.clone()), MeshCap::SEND_A2A)
                    .await?;
            }
        }
        let authority = self.with_state(|state, _| state.authority_of(by))?;
        if node != self.0.node {
            let uplink = self.uplink().ok_or(MeshError::NotConnected)?;
            if authority.credential.is_none() {
                uplink.await_credential().await?;
                self.with_state(|state, _| state.ensure_current(by))?;
            }
            let rights = WorkerRights {
                spawner: by.id.clone(),
                giver: authority.credential.as_ref().map(|_| by.id.clone()),
                local_ancestors: authority.local_ancestors.clone(),
                delegators: authority.delegators(&by.id),
                caps: request.capabilities,
                channels: request.channels,
            };
            let spawn = RemoteSpawn {
                from: by.id.clone(),
                credential: authority.credential,
                local_ancestors: authority.local_ancestors,
                worker,
                role: request.role,
                model: request.model,
                task: request.task,
                rights,
            };
            return match uplink.spawn_worker(spawn)?.outcome().await? {
                Some(ReplyBody::Spawned(member)) => Ok(MemberAddress::new(node, member)),
                _ => Err(unexpected()),
            };
        }
        let credential = authority
            .credential
            .map(|own| own.for_worker(node))
            .transpose()?;
        let spec = MemberSpec {
            model: request.model,
            channels: request.channels,
            capabilities: request.capabilities,
            spawned_by: Some(self.address(&by.id)),
            credential,
            ..MemberSpec::worker(worker.member.clone(), request.role)
        };
        let started = self.start_worker(spec, Some(by)).await?;
        let task = OutgoingMessage::new(Recipient::Member(worker.clone().into()), request.task);
        let undelivered = match self.send_as(by, task).await {
            Ok(receipt) => receipt.undelivered(),
            Err(error) => Some(error.to_string()),
        };
        match undelivered {
            None => Ok(worker),
            Some(reason) => {
                self.stop_unused(&started, &reason).await;
                Err(MeshError::invalid("task", reason))
            }
        }
    }

    pub(super) async fn start_worker(
        &self,
        spec: MemberSpec,
        spawner: Option<&MemberKey>,
    ) -> Result<MemberKey, MeshError> {
        let host = self.0.host.as_ref().ok_or_else(|| {
            MeshError::invalid("node", "this one has no program that runs workers")
        })?;
        // These two may control all others, and they are not always there to keep their names.
        let is_reserved = [MemberId::main(), MemberId::operator()]
            .iter()
            .any(|name| same_name(name, &spec.id));
        if is_reserved {
            return Err(MeshError::invalid(
                "member",
                format!("a worker cannot have the name `{}`", spec.id),
            ));
        }
        let worker = self.register_with_spawner(spec, spawner)?;
        let key = worker.key().clone();
        timeout(WORK_DEADLINE, host.start(worker))
            .await
            .map_err(|_| MeshError::Timeout("the start of the worker"))??;
        Ok(key)
    }

    /// Ends a worker that never got its task.
    pub(super) async fn stop_unused(&self, worker: &MemberKey, reason: &str) {
        // It may have ended by itself, which is what this is for.
        self.end(worker, Label::shortened(reason)).await.ok();
    }

    async fn end(&self, member: &MemberKey, reason: Label) -> Result<(), MeshError> {
        let owed = self.with_member(member, |state, now_ms| {
            state.kill(&member.id, reason, now_ms)
        })?;
        self.0.credential_renewed.notify_waiters();
        self.send_replies(member, owed).await;
        Ok(())
    }

    /// Interrupts a member with an instruction that it has to follow at once.
    pub async fn steer(
        &self,
        by: &MemberId,
        target: &MemberRef,
        note: Body,
    ) -> Result<MemberAddress, MeshError> {
        let by = &self.key(by)?;
        let (target, own, authority) = self.may_control(by, target).await?;
        let Some(member) = own else {
            let body = EnvelopeBody::SteerMember(SteerMember { note });
            return self.control(by, authority, target, body).await;
        };
        let from = self.address(&by.id);
        let note = SteerNote { from, note };
        self.with_member(&member, |state, now_ms| {
            state.steer(&member.id, note, None, now_ms)
        })?;
        Ok(target)
    }

    /// Ends a member for good.
    pub async fn kill(
        &self,
        by: &MemberId,
        target: &MemberRef,
        reason: Label,
    ) -> Result<MemberAddress, MeshError> {
        let by = &self.key(by)?;
        let (target, own, authority) = self.may_control(by, target).await?;
        let Some(member) = own else {
            let body = EnvelopeBody::StopMember(StopMember { reason });
            return self.control(by, authority, target, body).await;
        };
        self.end(&member, reason).await?;
        Ok(target)
    }

    /// Members of this node can be controlled by whoever started them, by the main agent and by the
    /// operator. A member of another node is not looked up here, because its node decides about it.
    async fn may_control(
        &self,
        by: &MemberKey,
        target: &MemberRef,
    ) -> Result<(MemberAddress, Option<MemberKey>, MemberAuthority), MeshError> {
        self.await_credential(&by.id).await?;
        let address = self.with_member(by, |state, now_ms| {
            state.require(&by.id, MeshCap::SPAWN_WORKER)?;
            state.target_for_auth(&by.id, target, now_ms)
        })?;
        self.check_as(by, &Target::Member(address.clone()), MeshCap::SPAWN_WORKER)
            .await?;
        let actor = self.address(&by.id);
        let (address, own, authority) = self.with_member(by, |state, now_ms| {
            let authority = state.authority_of(by)?;
            if address.node != self.0.node {
                return Ok((address, None, authority));
            }
            let address = state.resolve_authorized(&by.id, target, now_ms)?;
            let leads = [MemberId::main(), MemberId::operator()].contains(&by.id);
            let is_other = address != actor && address.member != MemberId::operator();
            if !(is_other && (leads || state.is_controlled_by_local(&address.member, by))) {
                return Err(MeshError::NotItsWorker {
                    member: by.id.to_string(),
                    target: address.member.to_string(),
                });
            }
            let key = state.key(&address.member)?;
            Ok((address, Some(key), authority))
        })?;
        Ok((address, own, authority))
    }

    async fn control(
        &self,
        by: &MemberKey,
        authority: MemberAuthority,
        target: MemberAddress,
        body: EnvelopeBody,
    ) -> Result<MemberAddress, MeshError> {
        let to = EnvelopeTarget::Member(target.clone());
        match self.relay(&by.id, authority, to, body)?.outcome().await? {
            Some(ReplyBody::Done) => Ok(target),
            _ => Err(unexpected()),
        }
    }
}
