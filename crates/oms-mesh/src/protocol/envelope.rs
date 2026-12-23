//! Signed messages that a router passes from one node to another.
//!
//! A router decides whether it relays an envelope, but it cannot forge one. The envelope carries
//! the credential of its sender and is signed by the holder of that credential, so the receiving
//! node checks everything again on its own. An answer names the envelope that it answers. It carries
//! the credential of the node that gives it and is signed by that node, so a router cannot answer
//! for somebody who is not part of the mesh.

use std::time::Duration;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

use super::{MAX_CLOCK_SKEW_MS, MAX_ENVELOPE_AGE_MS, REPLY_DEADLINE, WORK_DEADLINE};
use crate::{
    address::{ChannelName, MemberAddress, MemberId, ServiceName},
    canonical::Canonical,
    caps::MeshCap,
    channels::{DeliveryOutcome, Mention, MessageId},
    error::{ErrorCode, MeshError},
    identity::{MeshIdentity, MeshSignature, NodeId, PublicKey},
    policy::Target,
    text::{Body, Label},
    token::{MeshToken, VerifiedToken},
};

/// Identifies an envelope, also after a restart of its sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeId {
    pub node: NodeId,
    /// Rises each time the node starts.
    pub session: u64,
    /// Rises with each envelope of the session.
    pub seq: u64,
}

/// Where an envelope goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum EnvelopeTarget {
    /// Every node with a member in this channel.
    Channel(ChannelName),
    Member(MemberAddress),
    Service {
        node: NodeId,
        service: ServiceName,
    },
}

impl EnvelopeTarget {
    /// What the policy says yes or no to.
    pub fn policy_target(&self) -> Target {
        match self {
            Self::Channel(channel) => Target::Channel(channel.clone()),
            Self::Member(member) => Target::Member(member.clone()),
            Self::Service { service, .. } => Target::Service(service.clone()),
        }
    }

    /// The node that receives the envelope, unless it goes to a channel.
    pub fn node(&self) -> Option<NodeId> {
        match self {
            Self::Channel(_) => None,
            Self::Member(member) => Some(member.node),
            Self::Service { node, .. } => Some(*node),
        }
    }
}

/// What a message is for, apart from its text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MessageFlags {
    /// It goes to everybody, so nobody in particular has to answer.
    pub broadcast: bool,
    /// It is the automatic answer of a member that a message woke. It never causes another one.
    pub wake_relay: bool,
    /// It says that the real answer comes later, so it ends no wait.
    pub progress: bool,
}

/// A message to one member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectMessage {
    pub id: MessageId,
    pub body: Body,
    pub reply_to: Option<MessageId>,
    pub flags: MessageFlags,
}

/// A message to a channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostMessage {
    pub id: MessageId,
    pub body: Body,
    pub reply_to: Option<MessageId>,
    pub flags: MessageFlags,
    /// Whom the message wakes.
    pub mentions: Vec<Mention>,
}

/// Something that happens in a channel. Who is in it is part of the [roster](super::RosterSync).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ChannelEvent {
    /// A channel that others may not know.
    Create {
        topic: Label,
        /// The member that created it. This is not the sender if a node tells a new router about
        /// the channel of another node. Nobody can check it then, but it only decides who may
        /// archive the channel.
        created_by: MemberAddress,
    },
    Topic {
        topic: Label,
    },
    Archive,
    Post(PostMessage),
}

/// A call of a service on another node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvokeService {
    /// The tool or method, such as `tools/call`.
    pub operation: Label,
    pub payload: Value,
}

/// The result of an [`InvokeService`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ServiceResponse {
    Result(Value),
    /// The service ran and reports a failure.
    Failed(String),
}

/// Asks a node to start a worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpawnWorker {
    pub role: Label,
    pub model: Option<Label>,
    pub task: Body,
    pub channels: Vec<ChannelName>,
    pub capabilities: MeshCap,
    /// A credential that the sender has narrowed for the worker. The worker acts with it, and not
    /// with the rights of the node that runs it.
    pub credential: MeshToken,
}

/// Interrupts a member with an instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SteerMember {
    pub note: Body,
}

/// Ends a member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopMember {
    pub reason: Label,
}

/// The content of an envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum EnvelopeBody {
    DirectMessage(DirectMessage),
    ChannelEvent(ChannelEvent),
    InvokeService(InvokeService),
    SpawnWorker(Box<SpawnWorker>),
    /// Gives a worker a new credential before that from its [`SpawnWorker`] expires.
    RenewCredential(Box<MeshToken>),
    SteerMember(SteerMember),
    StopMember(StopMember),
}

impl EnvelopeBody {
    /// The capability that the sender needs for this.
    pub fn capability(&self) -> MeshCap {
        match self {
            Self::DirectMessage(_) | Self::ChannelEvent(_) => MeshCap::SEND_A2A,
            Self::InvokeService(_) => MeshCap::INVOKE_TOOL,
            Self::SpawnWorker(_)
            | Self::RenewCredential(_)
            | Self::SteerMember(_)
            | Self::StopMember(_) => MeshCap::SPAWN_WORKER,
        }
    }

    /// How long the answer may take.
    pub fn deadline(&self) -> Duration {
        match self {
            Self::InvokeService(_) | Self::SpawnWorker(_) => WORK_DEADLINE,
            Self::DirectMessage(_)
            | Self::ChannelEvent(_)
            | Self::RenewCredential(_)
            | Self::SteerMember(_)
            | Self::StopMember(_) => REPLY_DEADLINE,
        }
    }

    /// Whether the receiving node has to work for this. Work must never be done twice, so it is not
    /// asked for again unless it is certain that it has not begun.
    pub(crate) fn is_work(&self) -> bool {
        matches!(self, Self::InvokeService(_) | Self::SpawnWorker(_))
    }

    /// Whether this content makes sense for this target. A message to a channel must not reach a
    /// single member that the sender may not write to, and the other way round.
    fn fits(&self, target: &EnvelopeTarget) -> bool {
        match self {
            Self::ChannelEvent(_) => matches!(target, EnvelopeTarget::Channel(_)),
            Self::InvokeService(_) => matches!(target, EnvelopeTarget::Service { .. }),
            Self::DirectMessage(_)
            | Self::SpawnWorker(_)
            | Self::RenewCredential(_)
            | Self::SteerMember(_)
            | Self::StopMember(_) => matches!(target, EnvelopeTarget::Member(_)),
        }
    }
}

/// Who sends an envelope to whom, and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeHeader {
    pub from: MemberAddress,
    pub to: EnvelopeTarget,
    pub session: u64,
    pub seq: u64,
    /// The session of the receiving node, so the envelope is worthless after its restart. Missing
    /// for a channel, and as long as the sender does not know it.
    pub to_session: Option<u64>,
    pub sent_at_ms: u64,
}

impl EnvelopeHeader {
    pub fn id(&self) -> EnvelopeId {
        EnvelopeId {
            node: self.from.node,
            session: self.session,
            seq: self.seq,
        }
    }
}

/// A signed message for another node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayEnvelope {
    pub header: EnvelopeHeader,
    pub token: MeshToken,
    /// An [`EnvelopeBody`] as JSON. The signature covers exactly these bytes.
    body: String,
    signer: PublicKey,
    signature: MeshSignature,
}

/// An envelope whose signatures are valid. The policy still has to allow it.
#[derive(Debug)]
pub struct OpenedEnvelope {
    pub header: EnvelopeHeader,
    pub token: VerifiedToken,
    pub body: EnvelopeBody,
}

impl RelayEnvelope {
    /// Signs a message. `signer` has to be the holder of `token`.
    pub(crate) fn seal(
        header: EnvelopeHeader,
        token: MeshToken,
        body: &EnvelopeBody,
        signer: &MeshIdentity,
    ) -> Result<Self, MeshError> {
        let body = to_json("envelope", body)?;
        let signature = signer.sign(&Self::canonical(&header, &token, &body));
        Ok(Self {
            header,
            token,
            body,
            signer: signer.public_key(),
            signature,
        })
    }

    /// Contains the digest of the credential. A relay could otherwise replace it by a wider one of
    /// the same holder, which it knows from another envelope.
    fn canonical(header: &EnvelopeHeader, token: &MeshToken, body: &str) -> Canonical {
        let start = Canonical::new("envelope").display(&header.from);
        let target = match &header.to {
            EnvelopeTarget::Channel(channel) => start.text("channel").display(channel),
            EnvelopeTarget::Member(member) => start.text("member").display(member),
            EnvelopeTarget::Service { node, service } => {
                start.text("service").display(node).display(service)
            }
        };
        target
            .number(header.session)
            .number(header.seq)
            .optional(
                header
                    .to_session
                    .map(|session| session.to_string())
                    .as_deref(),
            )
            .number(header.sent_at_ms)
            .bytes(&token.digest())
            .text(body)
    }

    /// Checks the signatures of the envelope and of its credential, its age and its structure, and
    /// that the holder of the credential may speak for the member that it names as the sender.
    pub fn open(&self, trust_root: &PublicKey, now_ms: u64) -> Result<OpenedEnvelope, MeshError> {
        let token = self.token.verify(trust_root)?;
        let actual = self.signer.node_id();
        if actual != token.holder() {
            return Err(MeshError::WrongPeer {
                expected: token.holder(),
                actual,
            });
        }
        self.signer.verify(
            "envelope",
            &Self::canonical(&self.header, &self.token, &self.body),
            &self.signature,
        )?;
        let header = &self.header;
        if !token.speaks_for(&header.from) {
            return Err(MeshError::malformed(
                "envelope",
                "the signer may not speak for its sender",
            ));
        }
        if header.sent_at_ms > now_ms.saturating_add(MAX_CLOCK_SKEW_MS)
            || header.sent_at_ms.saturating_add(MAX_ENVELOPE_AGE_MS) < now_ms
        {
            return Err(MeshError::malformed(
                "envelope",
                "it is too old, or the clocks of the nodes differ too much",
            ));
        }
        let body: EnvelopeBody = from_json("envelope", &self.body)?;
        if !body.fits(&header.to) {
            return Err(MeshError::malformed(
                "envelope",
                "its content does not fit its target",
            ));
        }
        Ok(OpenedEnvelope {
            header: header.clone(),
            token,
            body,
        })
    }
}

/// How a node answers an envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ReplyBody {
    /// What became of a [`DirectMessage`].
    Delivered(DeliveryOutcome),
    ServiceResponse(ServiceResponse),
    Spawned(MemberId),
    /// A [`SteerMember`], a [`StopMember`] or a new credential has taken effect.
    Done,
    /// The envelope was made for another run of this node. Send it again for this one.
    WrongSession {
        session: u64,
    },
    Refused {
        code: ErrorCode,
        message: String,
    },
}

/// The signed answer to one envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayReply {
    /// The envelope that this answers.
    pub request: EnvelopeId,
    /// What the control plane issued to the node that answers.
    token: MeshToken,
    /// A [`ReplyBody`] as JSON. The signature covers exactly these bytes.
    body: String,
    signer: PublicKey,
    signature: MeshSignature,
}

/// An answer whose signatures are valid. The policy still has to say whether the node may give it.
#[derive(Debug)]
pub struct OpenedReply {
    pub token: VerifiedToken,
    pub body: ReplyBody,
}

impl RelayReply {
    /// Signs an answer. `token` has to be the credential that the control plane issued to `signer`.
    pub(crate) fn seal(
        request: EnvelopeId,
        token: MeshToken,
        body: &ReplyBody,
        signer: &MeshIdentity,
    ) -> Result<Self, MeshError> {
        let body = to_json("reply", body)?;
        let signature = signer.sign(&Self::canonical(request, &token, &body));
        Ok(Self {
            request,
            token,
            body,
            signer: signer.public_key(),
            signature,
        })
    }

    fn canonical(request: EnvelopeId, token: &MeshToken, body: &str) -> Canonical {
        Canonical::new("reply")
            .display(&request.node)
            .number(request.session)
            .number(request.seq)
            .bytes(&token.digest())
            .text(body)
    }

    /// Checks that `expected` is a node of the mesh, that it wrote the answer, and wrote it for this
    /// request.
    pub fn open(&self, trust_root: &PublicKey, expected: NodeId) -> Result<OpenedReply, MeshError> {
        for actual in [self.signer.node_id(), self.token.holder()] {
            if actual != expected {
                return Err(MeshError::WrongPeer { expected, actual });
            }
        }
        if !self.token.blocks().is_empty() {
            return Err(MeshError::malformed(
                "reply",
                "its credential was not issued to the node itself",
            ));
        }
        let token = self.token.verify(trust_root)?;
        self.signer.verify(
            "reply",
            &Self::canonical(self.request, &self.token, &self.body),
            &self.signature,
        )?;
        let mut reply: ReplyBody = from_json("reply", &self.body)?;
        match &mut reply {
            ReplyBody::Delivered(DeliveryOutcome::Failed { reason })
            | ReplyBody::ServiceResponse(ServiceResponse::Failed(reason))
            | ReplyBody::Refused {
                message: reason, ..
            } => *reason = Label::shortened(reason).to_string(),
            ReplyBody::Delivered(_)
            | ReplyBody::ServiceResponse(ServiceResponse::Result(_))
            | ReplyBody::Spawned(_)
            | ReplyBody::Done
            | ReplyBody::WrongSession { .. } => {}
        }
        Ok(OpenedReply { token, body: reply })
    }
}

fn to_json<T: Serialize>(what: &'static str, value: &T) -> Result<String, MeshError> {
    serde_json::to_string(value).map_err(|error| MeshError::malformed(what, &error))
}

fn from_json<T: DeserializeOwned>(what: &'static str, text: &str) -> Result<T, MeshError> {
    serde_json::from_str(text).map_err(|error| MeshError::malformed(what, &error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::{Attenuation, RootGrant};

    const NOW: u64 = 1_000_000;

    fn identity(byte: u8) -> MeshIdentity {
        MeshIdentity::from_secret_bytes(&[byte; 32])
    }

    fn token_for(control_plane: &MeshIdentity, subject: &MeshIdentity) -> MeshToken {
        MeshToken::issue(
            RootGrant {
                issuer: control_plane.node_id(),
                subject: subject.node_id(),
                name: "alice".parse().unwrap(),
                caps: MeshCap::ALL,
                scope: vec!["*".parse().unwrap()],
                not_before_ms: 0,
                not_after_ms: u64::MAX,
                policy_epoch: 1,
                revocation_epoch: 1,
                max_hops: 2,
            },
            control_plane,
        )
    }

    fn header(from: &MeshIdentity, to: EnvelopeTarget) -> EnvelopeHeader {
        EnvelopeHeader {
            from: MemberAddress::new(from.node_id(), MemberId::main()),
            to,
            session: 1,
            seq: 1,
            to_session: Some(7),
            sent_at_ms: NOW,
        }
    }

    fn stop() -> EnvelopeBody {
        EnvelopeBody::StopMember(StopMember {
            reason: "done".parse().unwrap(),
        })
    }

    fn scout(node: &MeshIdentity) -> EnvelopeTarget {
        EnvelopeTarget::Member(MemberAddress::new(node.node_id(), "Scout".parse().unwrap()))
    }

    #[test]
    fn a_relay_can_change_nothing_about_an_envelope() {
        let (control_plane, alice, bob) = (identity(1), identity(2), identity(3));
        let trust_root = control_plane.public_key();
        let wide = token_for(&control_plane, &alice);
        let narrow = wide
            .attenuate(
                &alice,
                Attenuation {
                    delegate: alice.node_id(),
                    agent: None,
                    caps: MeshCap::SPAWN_WORKER,
                    scope: wide.scope().to_vec(),
                    not_after_ms: u64::MAX,
                },
            )
            .unwrap();
        let sealed =
            RelayEnvelope::seal(header(&alice, scout(&bob)), narrow, &stop(), &alice).unwrap();
        sealed.open(&trust_root, NOW).unwrap();

        let changes: [fn(&mut RelayEnvelope, &MeshToken); 5] = [
            |envelope, wide| envelope.token = wide.clone(),
            |envelope, _| envelope.body = envelope.body.replace("done", "gone"),
            |envelope, _| envelope.header.seq = 2,
            |envelope, _| envelope.header.to_session = Some(8),
            |envelope, _| envelope.header.from.member = "Scout".parse().unwrap(),
        ];
        for change in changes {
            let mut tampered = sealed.clone();
            change(&mut tampered, &wide);
            assert!(matches!(
                tampered.open(&trust_root, NOW),
                Err(MeshError::BadSignature("envelope"))
            ));
        }
    }

    #[test]
    fn a_sender_can_only_speak_for_its_own_members() {
        let (control_plane, alice, bob) = (identity(1), identity(2), identity(3));
        let token = token_for(&control_plane, &alice);
        let mut pretending = header(&alice, scout(&bob));
        pretending.from.node = bob.node_id();
        let sealed = RelayEnvelope::seal(pretending, token, &stop(), &alice).unwrap();
        let error = sealed.open(&control_plane.public_key(), NOW).unwrap_err();
        assert!(error.to_string().contains("may not speak"), "{error}");
    }

    #[test]
    fn an_envelope_expires_and_its_content_has_to_fit_its_target() {
        let (control_plane, alice) = (identity(1), identity(2));
        let trust_root = control_plane.public_key();
        let token = token_for(&control_plane, &alice);
        let seal =
            |to| RelayEnvelope::seal(header(&alice, to), token.clone(), &stop(), &alice).unwrap();
        let good = seal(scout(&alice));
        for now in [NOW - MAX_CLOCK_SKEW_MS, NOW + MAX_ENVELOPE_AGE_MS] {
            good.open(&trust_root, now).unwrap();
        }
        for now in [NOW - MAX_CLOCK_SKEW_MS - 1, NOW + MAX_ENVELOPE_AGE_MS + 1] {
            assert!(good.open(&trust_root, now).is_err());
        }
        let misdirected = seal(EnvelopeTarget::Channel(ChannelName::main()));
        let error = misdirected.open(&trust_root, NOW).unwrap_err();
        assert!(error.to_string().contains("does not fit"), "{error}");
    }

    #[test]
    fn an_answer_counts_only_from_the_node_that_was_asked_and_for_that_question() {
        let (control_plane, alice, bob) = (identity(1), identity(2), identity(3));
        let trust_root = control_plane.public_key();
        let token = token_for(&control_plane, &bob);
        let request = EnvelopeId {
            node: alice.node_id(),
            session: 1,
            seq: 1,
        };
        let body = ReplyBody::WrongSession { session: 9 };
        let reply = RelayReply::seal(request, token.clone(), &body, &bob).unwrap();
        let opened = reply.open(&trust_root, bob.node_id()).unwrap();
        assert_eq!(opened.body, body);
        assert_eq!(opened.token.holder(), bob.node_id());
        assert!(matches!(
            reply.open(&trust_root, alice.node_id()),
            Err(MeshError::WrongPeer { .. })
        ));
        let mut later = token.grant().clone();
        later.not_after_ms -= 1;
        let mut moved = reply.clone();
        moved.request.seq = 2;
        let mut exchanged = reply;
        exchanged.token = MeshToken::issue(later, &control_plane);
        for tampered in [moved, exchanged] {
            assert!(matches!(
                tampered.open(&trust_root, bob.node_id()),
                Err(MeshError::BadSignature("reply"))
            ));
        }
    }

    #[test]
    fn nobody_outside_the_mesh_can_answer() {
        let (control_plane, alice, mallory) = (identity(1), identity(2), identity(3));
        let trust_root = control_plane.public_key();
        let request = EnvelopeId {
            node: alice.node_id(),
            session: 1,
            seq: 1,
        };
        let own = token_for(&control_plane, &alice);
        let passed_on = own
            .attenuate(
                &alice,
                Attenuation {
                    delegate: mallory.node_id(),
                    agent: None,
                    caps: own.caps(),
                    scope: own.scope().to_vec(),
                    not_after_ms: own.not_after_ms(),
                },
            )
            .unwrap();
        // A stolen credential, one that it has made itself, and one that a member passed on to it.
        for token in [own, token_for(&mallory, &mallory), passed_on] {
            let reply = RelayReply::seal(request, token, &ReplyBody::Done, &mallory).unwrap();
            assert!(reply.open(&trust_root, mallory.node_id()).is_err());
        }
    }
}
