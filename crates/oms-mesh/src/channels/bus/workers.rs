//! Starting, steering and ending workers, on this node and on others.

use tokio::time::timeout;

use super::{ChannelBus, SpawnRequest, WorkerRights, unexpected};
use crate::{
    address::{MemberAddress, MemberId, MemberRef, Recipient},
    caps::MeshCap,
    channels::{MemberSpec, OutgoingMessage, SteerNote, message::same_name},
    error::MeshError,
    policy::Target,
    protocol::{
        EnvelopeBody, EnvelopeTarget, ReplyBody, SpawnWorker, SteerMember, StopMember,
        WORK_DEADLINE,
    },
    text::{Body, Label},
};

impl ChannelBus {
    /// Starts a worker and gives it its task. The result comes back to `by` as a message.
    pub async fn spawn(
        &self,
        by: &MemberId,
        request: SpawnRequest,
    ) -> Result<MemberAddress, MeshError> {
        self.require(by, request.capabilities)?;
        let node = self.with_state(|state, _| state.resolve_node(request.member.node.as_ref()))?;
        let worker = MemberAddress::new(node, request.member.member);
        let target = Target::Member(worker.clone());
        self.check(by, &target, MeshCap::SPAWN_WORKER).await?;
        let own = self.credential(by);
        if node != self.0.node {
            let uplink = self.uplink().ok_or(MeshError::NotConnected)?;
            let rights = WorkerRights {
                giver: own.map(|_| by.clone()),
                caps: request.capabilities,
                channels: request.channels.clone(),
            };
            let body = EnvelopeBody::SpawnWorker(Box::new(SpawnWorker {
                role: request.role,
                model: request.model,
                task: request.task,
                channels: request.channels.into_iter().collect(),
                capabilities: request.capabilities,
                credential: uplink.delegate(&worker, rights)?,
            }));
            let to = EnvelopeTarget::Member(worker);
            return match self.relay(by, to, body)?.outcome().await? {
                Some(ReplyBody::Spawned(member)) => Ok(MemberAddress::new(node, member)),
                _ => Err(unexpected()),
            };
        }
        let credential = own.map(|own| own.for_worker(node)).transpose()?;
        let spec = MemberSpec {
            model: request.model,
            channels: request.channels,
            capabilities: request.capabilities,
            spawned_by: Some(self.address(by)),
            credential,
            ..MemberSpec::worker(worker.member.clone(), request.role)
        };
        self.start_worker(spec).await?;
        let task = OutgoingMessage::new(Recipient::Member(worker.clone().into()), request.task);
        let undelivered = match self.send(by, task).await {
            Ok(receipt) => receipt.undelivered(),
            Err(error) => Some(error.to_string()),
        };
        match undelivered {
            None => Ok(worker),
            Some(reason) => {
                self.stop_unused(&worker.member, &reason).await;
                Err(MeshError::invalid("task", reason))
            }
        }
    }

    pub(super) async fn start_worker(&self, spec: MemberSpec) -> Result<(), MeshError> {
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
        let worker = self.register(spec)?;
        timeout(WORK_DEADLINE, host.start(worker))
            .await
            .map_err(|_| MeshError::Timeout("the start of the worker"))?
    }

    /// Ends a worker that never got its task.
    pub(super) async fn stop_unused(&self, worker: &MemberId, reason: &str) {
        let reason = Label::shortened(reason);
        // It may have ended by itself, which is what this is for.
        if let Ok(owed) = self.with_state(|state, now_ms| state.kill(worker, reason, now_ms)) {
            self.send_replies(worker, owed).await;
        }
    }

    /// Interrupts a member with an instruction that it has to follow at once.
    pub async fn steer(
        &self,
        by: &MemberId,
        target: &MemberRef,
        note: Body,
    ) -> Result<MemberAddress, MeshError> {
        let target = self.may_control(by, target).await?;
        if target.node != self.0.node {
            let body = EnvelopeBody::SteerMember(SteerMember { note });
            return self.control(by, target, body).await;
        }
        let from = self.address(by);
        let note = SteerNote { from, note };
        self.with_state(|state, now_ms| state.steer(&target.member, note, now_ms))?;
        Ok(target)
    }

    /// Ends a member for good.
    pub async fn kill(
        &self,
        by: &MemberId,
        target: &MemberRef,
        reason: Label,
    ) -> Result<MemberAddress, MeshError> {
        let target = self.may_control(by, target).await?;
        if target.node != self.0.node {
            let body = EnvelopeBody::StopMember(StopMember { reason });
            return self.control(by, target, body).await;
        }
        let owed = self.with_state(|state, now_ms| state.kill(&target.member, reason, now_ms))?;
        self.send_replies(&target.member, owed).await;
        Ok(target)
    }

    /// Members of this node can be controlled by whoever started them, by the main agent and by the
    /// operator. For members of other nodes, only the policy decides.
    async fn may_control(
        &self,
        by: &MemberId,
        target: &MemberRef,
    ) -> Result<MemberAddress, MeshError> {
        let actor = self.address(by);
        let address = self.with_state(|state, _| {
            state.require(by, MeshCap::SPAWN_WORKER)?;
            let address = state.resolve(target)?;
            let leads = [MemberId::main(), MemberId::operator()].contains(by);
            let is_other = address != actor && address.member != MemberId::operator();
            if address.node != self.0.node
                || (is_other && (leads || state.descends_from(&address.member, &actor)))
            {
                Ok(address)
            } else {
                Err(MeshError::NotItsWorker {
                    member: by.to_string(),
                    target: address.member.to_string(),
                })
            }
        })?;
        let target = Target::Member(address.clone());
        self.check(by, &target, MeshCap::SPAWN_WORKER).await?;
        Ok(address)
    }

    async fn control(
        &self,
        by: &MemberId,
        target: MemberAddress,
        body: EnvelopeBody,
    ) -> Result<MemberAddress, MeshError> {
        let to = EnvelopeTarget::Member(target.clone());
        match self.relay(by, to, body)?.outcome().await? {
            Some(ReplyBody::Done) => Ok(target),
            _ => Err(unexpected()),
        }
    }
}
